# WLAN Pi Profiler for Wireshark

`profiler.lua` shows the profiler client capability report inside Wireshark
for every 802.11 Association and Reassociation Request:

- a **WLAN Pi Profiler** tree in the packet details, with the same lines as
  the profiler text report;
- display filter fields, for example `profiler.dot11ax == "Supported"`,
  `profiler.band == "6 GHz"`, `profiler.client_mac == "b4:29:3d:8a:04:76"`.
  Every report line has a field named after its JSON/CSV key
  (`profiler.dot11be_mle`, `profiler.akm`, ...). Right-click a line and choose
  *Apply as Column* to compare clients side by side;
- **Tools → WLAN Pi Profiler → Client reports**: the text report of every
  client in the capture, as profiler-pcap writes it to `clients/*/*.txt`
  (one report per client, band and capability set; WPS model taken from any
  request in the capture).

The analysis is a port of `profiler/profiler.py` and is tested against it
frame by frame on every capture in `tests/pcaps`
(`tests/test_wireshark_plugin.py`).

## Install

Requires Wireshark 4.4 or later (Lua 5.4+). Copy `profiler.lua` into the
personal Lua plugins folder and restart Wireshark (or press Ctrl+Shift+L):

| OS | Folder |
|---|---|
| Windows | `%APPDATA%\Wireshark\plugins` |
| macOS, Linux | `~/.local/lib/wireshark/plugins` |

Windows (PowerShell):

```powershell
New-Item -ItemType Directory -Force "$env:APPDATA\Wireshark\plugins"
Copy-Item profiler.lua "$env:APPDATA\Wireshark\plugins\"
```

macOS / Linux:

```sh
mkdir -p ~/.local/lib/wireshark/plugins
cp profiler.lua ~/.local/lib/wireshark/plugins/
```

*Help → About Wireshark → Plugins* then lists `profiler.lua`.

The manufacturer lookup uses Wireshark's own OUI database and needs
*View → Name Resolution → Resolve Physical Addresses* (on by default).
Without it the report says `Unknown`.

## tshark

Without installing the plugin:

```sh
# Report of every client
tshark -q -X lua_script:profiler.lua -X lua_script1:report -r capture.pcap

# Packet details of the requests only
tshark -X lua_script:profiler.lua -r capture.pcap -Y profiler -V -O profiler
```

Once the plugin is installed, drop `-X lua_script:profiler.lua`; the
`report` argument works only with `-X lua_script:`.

## Differences from profiler

- Reassociation Requests are parsed after their 10 bytes of fixed fields.
  profiler skips only 4, so for a Reassociation Request it reads the Current
  AP address as elements; the bundled captures happen to carry an all-zero
  address there, which parses as empty SSID elements.
- In the packet details the WPS model comes from that frame only; the Tools
  report, like profiler-pcap, also uses probe requests.
