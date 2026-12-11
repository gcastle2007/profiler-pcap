## Downloads

| File | For |
|---|---|
| `profiler-windows-x64.exe` | Windows 10/11 x64 |
| `profiler-macos-arm64.tar.gz` | Macs with Apple silicon (M1 and later) |
| `profiler-macos-x86_64.tar.gz` | Intel Macs |
| `profiler.lua` | Wireshark 4.4+ plugin with the same report, see [wireshark/README.md](https://github.com/gcastle2007/profiler-pcap/blob/main/wireshark/README.md) |

`SHA256SUMS.txt` lists the checksums.

The builds are not signed. On Windows, SmartScreen may ask to confirm the first run. On macOS, clear the quarantine flag once:

```sh
tar -xzf profiler-macos-arm64.tar.gz
xattr -d com.apple.quarantine profiler
./profiler --pcap capture.pcap --pdf
```
