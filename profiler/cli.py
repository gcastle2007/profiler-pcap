# profiler : a Wi-Fi client capability analyzer tool
# Copyright : (c) 2024 Josh Schmelzle
# License : BSD-3-Clause
# Maintainer : josh@joshschmelzle.com

"""
profiler.cli
~~~~~~~~~~~~

command line interface: read a pcap, profile clients, write reports.
"""

import argparse
import logging
import platform
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from .__version__ import __version__
from .helpers import default_files_path, is_valid_mac

PCAP_EXTENSIONS = (".pcap", ".pcapng", ".cap")


def setup_parser() -> argparse.ArgumentParser:
    """Build the argument parser"""
    parser = argparse.ArgumentParser(
        prog="profiler",
        description=(
            "profiler-pcap analyzes 802.11 association requests in a pcap file "
            "and reports client capabilities."
        ),
    )
    parser.add_argument(
        "--pcap",
        metavar="PCAP",
        dest="pcap_analysis",
        type=Path,
        required=True,
        help="pcap or pcapng file with association request frames",
    )
    parser.add_argument(
        "--pdf",
        action="store_true",
        help="also export the results to profiler-<date>_<time>.pdf in the current directory",
    )
    parser.add_argument(
        "--files_path",
        metavar="PATH",
        type=Path,
        help=f"directory where reports are saved (default: {default_files_path()})",
    )
    parser.add_argument("--debug", action="store_true", help="enable debug logging")
    parser.add_argument("--version", "-V", action="version", version=__version__)
    return parser


def setup_logger(debug: bool) -> None:
    """Log INFO and above to stdout, DEBUG with --debug"""
    logging.basicConfig(
        level=logging.DEBUG if debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stdout,
        force=True,
    )
    # fpdf2 subsets fonts through fontTools, which logs every table at INFO.
    logging.getLogger("fontTools").setLevel(logging.WARNING)


def read_capture(pcap: Path) -> tuple[list[Any], dict[str, str]]:
    """Return the clients' (re)association requests and WPS models by MAC

    Models come from association and probe requests anywhere in the capture,
    since clients usually name their model only in probe requests.
    """
    from scapy.layers.dot11 import Dot11, Dot11AssoReq, Dot11ProbeReq, Dot11ReassoReq
    from scapy.utils import PcapReader

    from .profiler import wps_model

    requests: list[Any] = []
    models: dict[str, str] = {}
    with PcapReader(str(pcap)) as reader:
        for frame in reader:
            is_request = frame.haslayer(Dot11AssoReq) or frame.haslayer(Dot11ReassoReq)
            if not (is_request or frame.haslayer(Dot11ProbeReq)):
                continue
            if not is_valid_mac(frame.addr2) or frame[Dot11].proto != 0:
                continue
            model = wps_model(frame)
            if model:
                models.setdefault(frame.addr2, model)
            if is_request:
                requests.append(frame)
    return requests, models


def run(argv: list[str] | None = None) -> int:
    """Analyze the pcap named in argv and return the process exit code"""
    args = setup_parser().parse_args(argv)
    setup_logger(args.debug)
    log = logging.getLogger("profiler")
    started = datetime.now()

    log.info(
        "profiler-pcap v%s | Python %s | %s %s",
        __version__,
        platform.python_version(),
        platform.system(),
        platform.machine(),
    )

    pcap: Path = args.pcap_analysis
    if not pcap.is_file():
        log.error("pcap file not found: %s", pcap)
        return 1
    if pcap.suffix.lower() not in PCAP_EXTENSIONS:
        log.error(
            "invalid file extension: %s (must be one of %s)",
            pcap,
            ", ".join(PCAP_EXTENSIONS),
        )
        return 1

    files_path: Path = args.files_path or default_files_path()
    log.info("saving reports to %s", files_path)

    from scapy.error import Scapy_Exception

    from .profiler import Profiler

    profiler = Profiler(files_path)
    try:
        requests, models = read_capture(pcap)
    except (OSError, Scapy_Exception) as error:
        log.error("could not read %s: %s", pcap, error)
        return 1
    for frame in requests:
        profiler.profile(frame, models.get(frame.addr2, ""))

    log.info(
        "finished analyzing %s: %d client(s) profiled", pcap, len(profiler.profiles)
    )

    if args.pdf:
        from .pdf import pdf_filename, write_pdf

        pdf_path = Path.cwd() / pdf_filename(started)
        try:
            write_pdf(profiler.profiles, pdf_path, pcap, started)
        except OSError as error:
            log.error("could not write PDF report %s: %s", pdf_path, error)
            return 1
        log.info("PDF report saved to %s", pdf_path)

    return 0
