"""
Tests for the command line pcap pipeline and PDF export
"""

import re
import struct
from datetime import datetime
from pathlib import Path

import pytest
from scapy.all import rdpcap, wrpcap
from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt, Dot11ProbeReq, RadioTap

from profiler import cli, pdf
from profiler.profiler import ClientProfile, Profiler, wps_model

PCAPS = Path(__file__).parent / "pcaps"
IPHONE_24 = PCAPS / "Apple_iPhone_SE_2020_PrivateMAC_76-32-e8-9e-27-da_2.4GHz.pcap"
PIXEL_6 = PCAPS / "wifi7" / "Pixel8_Android16.pcapng"
PDF_NAME = re.compile(r"^profiler-\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\.pdf$")


def wps_element(**attributes: bytes) -> Dot11Elt:
    ids = {"device_name": 0x1011, "model_name": 0x1023, "model_number": 0x1024}
    body = b"".join(
        struct.pack(">HH", ids[name], len(value)) + value
        for name, value in attributes.items()
    )
    return Dot11Elt(ID=221, info=b"\x00\x50\xf2\x04" + body)


def probe_request(mac: str, *elements: Dot11Elt):
    frame = (
        RadioTap()
        / Dot11(type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff", addr2=mac)
        / Dot11ProbeReq()
        / Dot11Elt(ID=0, info=b"")
    )
    for element in elements:
        frame = frame / element
    return frame


def make_client(index: int, **overrides) -> ClientProfile:
    fields = {
        "mac": f"02:00:00:00:00:{index:02x}",
        "manuf_label": "Apple",
        "chipset": "",
        "band": "5GHz",
        "channel": 36,
        "ssid": "lab",
    }
    return ClientProfile(**{**fields, **overrides})


def run(tmp_path, *argv):
    return cli.run([*argv, "--files_path", str(tmp_path)])


class TestParser:
    def test_pcap_is_required(self, capsys):
        with pytest.raises(SystemExit):
            cli.setup_parser().parse_args([])
        assert "--pcap" in capsys.readouterr().err

    def test_live_capture_options_are_gone(self):
        with pytest.raises(SystemExit):
            cli.setup_parser().parse_args(["--pcap", "x.pcap", "-i", "wlan0"])

    def test_pdf_defaults_off(self):
        args = cli.setup_parser().parse_args(["--pcap", "x.pcap"])
        assert args.pdf is False


class TestRun:
    def test_missing_file_fails(self, tmp_path):
        assert run(tmp_path, "--pcap", str(tmp_path / "nope.pcap")) == 1

    def test_wrong_extension_fails(self, tmp_path):
        bogus = tmp_path / "capture.txt"
        bogus.write_text("not a capture")
        assert run(tmp_path, "--pcap", str(bogus)) == 1

    def test_unreadable_capture_fails(self, tmp_path):
        bogus = tmp_path / "capture.pcap"
        bogus.write_bytes(b"definitely not a pcap header")
        assert run(tmp_path, "--pcap", str(bogus)) == 1

    def test_writes_client_reports_and_csv_without_pdf(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        assert run(tmp_path, "--pcap", str(IPHONE_24)) == 0

        client_dir = tmp_path / "clients" / "76-32-e8-9e-27-da"
        for suffix in ("txt", "json", "pcap"):
            assert (client_dir / f"76-32-e8-9e-27-da_2.4GHz.{suffix}").is_file()
        assert list((tmp_path / "reports").glob("profiler-*.csv"))
        assert not list(tmp_path.rglob("*.pdf"))

        text = (client_dir / "76-32-e8-9e-27-da_2.4GHz.txt").read_text(encoding="utf-8")
        assert " - Client MAC: 76:32:e8:9e:27:da" in text
        assert " - Frequency band: 2.4 GHz" in text

    def test_pdf_written_to_working_directory(self, tmp_path, monkeypatch):
        workdir = tmp_path / "launched_from"
        workdir.mkdir()
        monkeypatch.chdir(workdir)
        assert run(tmp_path / "out", "--pcap", str(PIXEL_6), "--pdf") == 0

        pdfs = list(tmp_path.rglob("*.pdf"))
        assert [p.parent for p in pdfs] == [workdir]
        assert PDF_NAME.match(pdfs[0].name)
        assert pdfs[0].read_bytes().startswith(b"%PDF-")

    def test_duplicate_frames_profile_once(self, tmp_path):
        frame = rdpcap(str(IPHONE_24))[0]
        twice = tmp_path / "twice.pcap"
        wrpcap(str(twice), [frame, frame])

        requests, _ = cli.read_capture(twice)
        profiler = Profiler(tmp_path)
        for parsed in requests:
            profiler.profile(parsed)
        assert len(profiler.profiles) == 1

    def test_model_from_probe_request_reaches_the_report(self, tmp_path):
        assoc = rdpcap(str(IPHONE_24))[0]
        probe = probe_request(
            assoc.addr2, wps_element(model_name=b"iPhone", model_number=b"A2275")
        )
        capture = tmp_path / "with_probe.pcap"
        wrpcap(str(capture), [assoc, probe])

        assert run(tmp_path, "--pcap", str(capture)) == 0

        text = next((tmp_path / "clients").rglob("*.txt")).read_text(encoding="utf-8")
        assert " - Model (WPS): iPhone A2275" in text

    def test_same_client_on_two_bands_profiles_both(self, tmp_path):
        """Back-to-back requests from one MAC on 2.4 and 5 GHz are both kept"""
        on_24 = rdpcap(str(IPHONE_24))[0]
        on_5 = on_24.copy()
        on_5[RadioTap].ChannelFrequency = 5180
        capture = tmp_path / "two_bands.pcap"
        wrpcap(str(capture), [on_24, on_5])

        assert run(tmp_path, "--pcap", str(capture)) == 0

        client_dir = tmp_path / "clients" / "76-32-e8-9e-27-da"
        assert (client_dir / "76-32-e8-9e-27-da_2.4GHz.txt").is_file()
        assert (client_dir / "76-32-e8-9e-27-da_5GHz.txt").is_file()

    def test_capture_without_association_requests(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        beacons = tmp_path / "beacons.pcap"
        wrpcap(
            str(beacons),
            [RadioTap() / Dot11(addr2="02:11:22:33:44:55") / Dot11Beacon()],
        )
        assert run(tmp_path, "--pcap", str(beacons), "--pdf") == 0
        assert not (tmp_path / "clients").exists()
        assert len(list(tmp_path.glob("*.pdf"))) == 1


class TestWpsModel:
    def test_model_name_and_number(self):
        frame = probe_request(
            "02:11:22:33:44:55",
            wps_element(model_name=b"RT40S", model_number=b"RT40S-01"),
        )
        assert wps_model(frame) == "RT40S RT40S-01"

    def test_number_already_in_name_is_not_repeated(self):
        frame = probe_request(
            "02:11:22:33:44:55",
            wps_element(model_name=b"Galaxy SM-G998U", model_number=b"SM-G998U"),
        )
        assert wps_model(frame) == "Galaxy SM-G998U"

    def test_device_name_when_no_model(self):
        frame = probe_request("02:11:22:33:44:55", wps_element(device_name=b"Laptop"))
        assert wps_model(frame) == "Laptop"

    def test_no_wps_element(self):
        assert wps_model(rdpcap(str(IPHONE_24))[0]) == ""

    def test_truncated_wps_element_does_not_raise(self):
        element = Dot11Elt(ID=221, info=b"\x00\x50\xf2\x04\x10\x23\x00\x20ab")
        assert wps_model(probe_request("02:11:22:33:44:55", element)) == "ab"


class TestPdf:
    def test_filename_starts_with_profiler_and_ends_with_datetime(self):
        when = datetime(2026, 12, 11, 9, 5, 7)
        assert pdf.pdf_filename(when) == "profiler-2026-12-11_09-05-07.pdf"

    def test_latin1_fallback_without_system_font(self, tmp_path, monkeypatch):
        monkeypatch.setattr(pdf, "_FONT_CANDIDATES", ())
        client = ClientProfile(
            mac="02:11:22:33:44:55",
            manuf_label="Randomized MAC",
            chipset="",
            band="5GHz",
            channel=36,
            ssid="Офис 5G",
        )
        out = pdf.write_pdf(
            [client], tmp_path / "out.pdf", Path("x.pcap"), datetime.now()
        )
        assert out.read_bytes().startswith(b"%PDF-")

    def test_toc_entry_is_mac_device_band(self):
        client = make_client(
            1, manuf_label="UrovoTechnol", model="RT40S", band="2.4GHz"
        )
        assert (
            pdf.toc_entry(client) == "02:00:00:00:00:01 - UrovoTechnol RT40S - 2.4 GHz"
        )

    def test_toc_entry_without_model_or_manufacturer(self):
        assert pdf.toc_entry(make_client(1, manuf_label="")) == (
            "02:00:00:00:00:01 - Unknown - 5 GHz"
        )

    def test_toc_title_names_file_date_and_time(self):
        when = datetime(2026, 12, 11, 9, 5, 7)
        assert pdf.toc_title(Path("C:/temp/Urovo_rt40s.pcap"), when) == (
            "Анализ PCAP файла Urovo_rt40s.pcap, 11.12.2026 09:05:07"
        )

    @pytest.mark.parametrize("count", [0, 1, 28, 29, 95])
    def test_toc_reserves_enough_pages(self, tmp_path, count):
        clients = [
            make_client(i, manuf_label="Vendor " + "x" * 80) for i in range(count)
        ]
        out = pdf.write_pdf(
            clients, tmp_path / "toc.pdf", Path("x.pcap"), datetime.now()
        )
        data = out.read_bytes()
        assert data.startswith(b"%PDF-")
        assert data.count(b"/Subtype /Link") == 2 * count
