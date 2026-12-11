# profiler : a Wi-Fi client capability analyzer tool
# Copyright : (c) 2024 Josh Schmelzle
# License : BSD-3-Clause
# Maintainer : josh@joshschmelzle.com

"""
profiler.helpers
~~~~~~~~~~~~~~~~

shared helpers for pcap analysis and reporting.
"""

import json
import os
import platform
from base64 import b64encode
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

APP_NAME = "profiler-pcap"


def is_valid_mac(mac: str) -> bool:
    """Check if a MAC address is valid (not corrupted).

    Filters out:
    - All zeros (00:00:00:00:00:00)
    - Broadcast (ff:ff:ff:ff:ff:ff)
    - Zero OUI (00:00:00:xx:xx:xx)
    - MACs with 5+ zero octets (likely corrupted, e.g., 00:00:00:00:00:40)

    Returns:
        True if MAC is valid, False otherwise
    """
    if not mac:
        return False

    mac_lower = mac.lower()

    if mac_lower == "00:00:00:00:00:00":
        return False

    if mac_lower == "ff:ff:ff:ff:ff:ff":
        return False

    octets = mac_lower.split(":")
    if len(octets) != 6:
        return False

    if octets[0] == "00" and octets[1] == "00" and octets[2] == "00":
        return False

    zero_count = sum(1 for o in octets if o == "00")
    return zero_count < 5


def is_valid_ssid(ssid_str: str) -> bool:
    """Check if an SSID from a captured frame is valid (not corrupted).

    Filters out:
    - SSIDs longer than 32 bytes (802.11 max)
    - SSIDs with mostly non-printable characters (likely corrupted)

    Note: Empty SSIDs are valid (wildcard probes), so we allow them.

    Args:
        ssid_str: The decoded SSID string from a frame

    Returns:
        True if SSID appears valid, False if likely corrupted
    """
    if not ssid_str:
        return True

    # SSID max length is 32 bytes per 802.11 spec
    try:
        ssid_bytes = ssid_str.encode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return False

    if len(ssid_bytes) > 32:
        return False

    printable_count = sum(1 for c in ssid_str if 0x20 <= ord(c) <= 0x7E)

    if len(ssid_str) <= 2:
        return printable_count == len(ssid_str)

    return printable_count >= len(ssid_str) * 0.5


def is_randomized(mac: str) -> bool:
    """Check if MAC Address <format>:'00:00:00:00:00:00' is locally assigned"""
    if not mac or len(mac) < 2:
        return False
    return any(local == mac.lower()[1] for local in ["2", "6", "a", "e"])


def default_files_path() -> Path:
    """Return the per-user directory where reports are saved"""
    system = platform.system()
    if system == "Windows":
        local_app_data = os.environ.get("LOCALAPPDATA")
        base = (
            Path(local_app_data)
            if local_app_data
            else Path.home() / "AppData" / "Local"
        )
    elif system == "Darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        xdg_data_home = os.environ.get("XDG_DATA_HOME")
        base = (
            Path(xdg_data_home) if xdg_data_home else Path.home() / ".local" / "share"
        )
    return base / APP_NAME


class Base64Encoder(json.JSONEncoder):
    """A Base64 encoder for JSON"""

    def default(self, obj: Any) -> Any:
        """Perform default Base64 encode"""
        if isinstance(obj, bytes):
            return b64encode(obj).decode()
        return json.JSONEncoder.default(self, obj)


def flag_last_object(seq: Iterable[Any]) -> Iterator[tuple[Any, bool]]:
    """Treat the last object in an iterable differently.

    Yields (item, is_last) tuples where is_last is True for the final item.
    Handles empty sequences gracefully by yielding nothing.
    """
    seq = iter(seq)
    try:
        _a = next(seq)
    except StopIteration:
        return
    for _b in seq:
        yield _a, False
        _a = _b
    yield _a, True


@dataclass
class Capability:
    """Define custom fields for reporting"""

    name: str = ""
    value: str | int = ""
    db_key: str = ""
    db_value: int | str | list[str] = 0


def get_bit(byteval: int, index: int) -> bool:
    """Retrieve bit value from byte at provided index"""
    return (byteval & (1 << index)) != 0
