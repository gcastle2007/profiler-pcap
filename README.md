# profiler-pcap

Offline Wi-Fi client capability analyzer for pcap files.

profiler-pcap is a trimmed fork of [wlanpi-profiler](https://github.com/WLAN-Pi/wlanpi-profiler)
that keeps only its `--pcap` mode: it reads 802.11 (re)association requests
from a capture file and reports what each client supports. Live capture,
the fake AP, hostapd and the WLAN Pi integration are gone, so it runs on
Windows, macOS and Linux without a special Wi-Fi adapter or root.

## What capabilities are detected?

40+ client capabilities across Wi-Fi generations:

- 802.11n (Wi-Fi 4): HT capabilities, spatial streams
- 802.11ac (Wi-Fi 5): VHT capabilities, MCS, 160 MHz, beamforming
- 802.11ax (Wi-Fi 6/6E): HE capabilities, TWT, UORA, BSR, 6 GHz
- 802.11be (Wi-Fi 7): EHT capabilities, MLO, 320 MHz
- 802.11k/r/v/w, RSN/RSNX (WPA3, SAE H2E), power and supported channels

See [CAPABILITY_LOGIC.md](CAPABILITY_LOGIC.md) for how each one is derived.

## Install

Python 3.13 or newer:

```
pip install .
```

## Usage

```
profiler --pcap capture.pcapng
profiler --pcap capture.pcapng --pdf
profiler --pcap capture.pcap --files_path ./reports
```

| Option | Meaning |
| --- | --- |
| `--pcap PCAP` | `.pcap`, `.pcapng` or `.cap` file to analyze (required) |
| `--pdf` | also write all results of the run to one PDF file in the current directory |
| `--files_path PATH` | where reports are saved (default below) |
| `--debug` | debug logging |
| `--version`, `-V` | print the version |

The capture needs radiotap headers for the band and channel to be known;
without them both are reported as unknown.

## Output

Reports go to `--files_path`, or by default to:

- Windows: `%LOCALAPPDATA%\profiler-pcap`
- macOS: `~/Library/Application Support/profiler-pcap`
- Linux: `$XDG_DATA_HOME/profiler-pcap` or `~/.local/share/profiler-pcap`

```
clients/<mac>/<mac>_<band>.txt    text report (also printed to the console)
clients/<mac>/<mac>_<band>.json   schema v2 JSON, see CAPABILITY_LOGIC.md
clients/<mac>/<mac>_<band>.pcap   the analyzed association request
reports/profiler-YYYY-MM-DD.csv   one row per client, appended per day
```

With `--pdf`, `profiler-YYYY-MM-DD_HH-MM-SS.pdf` (one per run) is written
to the directory profiler is run from, not to `--files_path`.
It opens with a table of contents (capture file name, date and time; one
linked line per client: MAC - manufacturer and model - band ... page).

The model comes from the WPS element of the client's association or probe
requests in the same capture. Most clients do not send one; then only the
OUI manufacturer is shown.

A client is analyzed once per band and distinct set of capabilities:
repeated association requests on the same band with identical capabilities
are skipped.

The PDF uses Arial (Windows, macOS) or DejaVu Sans (Linux) from the system.
Without either, it falls back to a built-in font and replaces characters
outside Latin-1 with `?`.

## Development

```
pip install -r requirements.txt -r extras.txt
pip install -e . --no-deps
pytest -q
ruff check profiler tests && ruff format --check profiler tests && mypy profiler
```

`tests/pcaps` holds the sample captures the tests run against.

## Wireshark plugin

[`wireshark/profiler.lua`](wireshark/README.md) shows the same report in
Wireshark for every association request, with display filter fields such as
`profiler.dot11ax == "Supported"` and a report of all clients under
*Tools → WLAN Pi Profiler*.

## Standalone builds

`python packaging/build.py` builds a one-file `dist/profiler` (`dist\profiler.exe`
on Windows) with PyInstaller, in a venv that has `requirements.txt`, the
package and `pyinstaller` installed. PyInstaller cannot cross-compile: a build
runs only on the OS and CPU architecture it was made on.

The `Build` GitHub Actions workflow does this on every push to `main`, on
`v*` tags and on demand (Actions → Build → Run workflow), smoke-tests each
build with `--pdf`, and attaches them to the run:

| Artifact | For |
|---|---|
| `profiler-macos-arm64` | Macs with Apple silicon (M1 and later) |
| `profiler-macos-x86_64` | Intel Macs |
| `profiler-windows-x64` | Windows 10/11 x64 |

A `v*` tag that matches `profiler/__version__.py` also publishes the builds
as a GitHub release, downloadable without signing in:
https://github.com/gcastle2007/profiler-pcap/releases/latest

On macOS, unpack the `.tar.gz`. The build is not signed
with an Apple Developer ID or notarized, so Gatekeeper blocks a downloaded
copy; clear the quarantine flag once, then run it:

```sh
tar -xzf profiler-macos-arm64.tar.gz
xattr -d com.apple.quarantine profiler
./profiler --pcap capture.pcap --pdf
```

## License

BSD-3-Clause, see [LICENSE](LICENSE). Based on wlanpi-profiler by Josh
Schmelzle and contributors, see [AUTHORS.rst](AUTHORS.rst).
