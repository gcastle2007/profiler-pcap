"""The Wireshark plugin reports what profiler reports, frame by frame.

Runs wireshark/profiler.lua through tshark; skipped when tshark is missing.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from scapy.layers.dot11 import Dot11, Dot11AssoReq, Dot11ReassoReq
from scapy.utils import PcapReader

from profiler import cli
from profiler.helpers import is_valid_mac
from profiler.profiler import Profiler

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "wireshark" / "profiler.lua"
PCAPS = sorted(
    p for p in (ROOT / "tests" / "pcaps").rglob("*") if p.suffix in (".pcap", ".pcapng")
)


def find_tshark() -> str | None:
    found = shutil.which("tshark")
    if found:
        return found
    for candidate in (
        Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        / "Wireshark"
        / "tshark.exe",
        Path("/Applications/Wireshark.app/Contents/MacOS/tshark"),
    ):
        if candidate.exists():
            return str(candidate)
    return None


TSHARK = find_tshark()
pytestmark = pytest.mark.skipif(TSHARK is None, reason="tshark not installed")


def tshark(*args: str) -> str:
    assert TSHARK
    return subprocess.run(
        [TSHARK, "-n", "-N", "m", "-X", f"lua_script:{PLUGIN}", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    ).stdout


def profiler_reports(pcap: Path) -> dict[int, str]:
    """Report per frame number, as profiler writes it for that frame alone"""
    reports = {}
    with PcapReader(str(pcap)) as reader:
        for number, frame in enumerate(reader, start=1):
            if not (frame.haslayer(Dot11AssoReq) or frame.haslayer(Dot11ReassoReq)):
                continue
            if not is_valid_mac(frame.addr2) or frame[Dot11].proto != 0:
                continue
            client = Profiler().profile(frame)
            if client:
                reports[number] = Profiler.generate_text_report(client)
    return reports


def plugin_trees(pcap: Path) -> dict[int, list[str]]:
    """Lines of the WLAN Pi Profiler tree per frame number"""
    trees: dict[int, list[str]] = {}
    number = 0
    in_tree = False
    for line in tshark("-r", str(pcap), "-V", "-O", "profiler").splitlines():
        frame = re.match(r"Frame (\d+):", line)
        if frame:
            number = int(frame.group(1))
            in_tree = False
        elif line.startswith("WLAN Pi Profiler: "):
            in_tree = True
            trees[number] = []
        elif in_tree and line.startswith("    "):
            trees[number].append(line[4:])
        else:
            in_tree = False
    return trees


def report_lines(report: str) -> list[str]:
    return [
        line.removeprefix(" - ")
        for line in report.splitlines()
        if line and not line.startswith("---")
    ]


@pytest.mark.parametrize("pcap", PCAPS, ids=lambda p: p.name)
def test_tree_matches_profiler_report(pcap):
    expected = profiler_reports(pcap)
    trees = plugin_trees(pcap)

    for number, report in expected.items():
        assert trees.get(number) == report_lines(report), f"frame {number}"
    for number, lines in trees.items():
        if number not in expected:
            assert lines[0].startswith("Not profiled: "), f"frame {number}"


def test_report_matches_profiler_pcap_files(tmp_path):
    pcap = ROOT / "tests" / "pcaps" / "Urovo_rt40s.pcap"
    assert cli.run(["--pcap", str(pcap), "--files_path", str(tmp_path)]) == 0
    written = sorted(
        p.read_text(encoding="utf-8") for p in tmp_path.rglob("clients/*/*.txt")
    )

    output = tshark("-q", "-X", "lua_script1:report", "-r", str(pcap))
    reports = sorted(
        block.strip("\n")
        for block in re.split(r"(?m)^Frame \d+\n", output)
        if block.strip()
    )

    assert len(written) == 2
    assert reports == written
