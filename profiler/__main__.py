# profiler : a Wi-Fi client capability analyzer tool
# Copyright : (c) 2024 Josh Schmelzle
# License : BSD-3-Clause
# Maintainer : josh@joshschmelzle.com

"""
profiler
~~~~~~~~

Wi-Fi client capabilities analyzer for association requests in pcap files
"""

import os
import platform
import sys
import warnings

# Suppress cryptography deprecation warnings from scapy's IPsec module
# (TripleDES moving to cryptography.hazmat.decrepit)
# Must filter before any scapy imports occur
try:
    from cryptography.utils import CryptographyDeprecationWarning

    warnings.filterwarnings(
        "ignore",
        message="TripleDES has been moved",
        category=CryptographyDeprecationWarning,
    )
except ImportError:
    pass


def handle_broken_pipe() -> None:
    """Install handler to suppress BrokenPipeError traceback"""
    import signal

    # SIGPIPE does not exist on Windows.
    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)


def main() -> None:
    """Parse args and run the pcap analysis"""
    handle_broken_pipe()

    from . import cli

    try:
        sys.exit(cli.run(sys.argv[1:]))
    except BrokenPipeError:
        sys.exit(0)


def init() -> None:
    """Handle main init"""

    if sys.version_info < (3, 13):  # noqa: UP036
        sys.exit(
            f"{os.path.basename(__file__)} requires Python version 3.13...\nyou are trying to run with Python version {platform.python_version()}...\nexiting..."
        )

    if __name__ == "__main__":
        main()


init()
