# Bundled SEGGER J-Link driver library

`macos/libjlinkarm.9.62.0.dylib` is copied from the locally installed
SEGGER J-Link Software and Documentation Pack V9.62
(`/Applications/SEGGER/JLink_V962`), SHA-256
`570ef2bf721176750bc724b460735f7c605be62f752e43ab84f40173c0ed644e`.

The desktop app keeps all normal probe communication on its native USB/TCP
J-Link protocol implementation. If this library is available, the app only
loads it to resolve SEGGER's offline device metadata and, for Flash
programming/chip erase, temporarily hands the probe over to SEGGER's own Flash
download engine before restoring the direct session. If the library is absent
or the device is not in SEGGER's database, the direct protocol and CMSIS FLM
flow continue to work.

The library is proprietary software from SEGGER Microcontroller GmbH and is not
covered by this repository's BSD-3-Clause license. Redistributing it with the
app requires permission from SEGGER under the terms of the J-Link Software
license agreement.

For other platforms, place the matching file from an official SEGGER J-Link
package in the same folder layout before packaging:

- Windows: `windows/JLinkARM.dll`
- Linux: `linux/libjlinkarm.so` (or `libjlinkarm.so.9`)

If no matching library is found, or the selected device is unknown to the
J-Link library, the direct SWD backend remains active and Flash uses the CMSIS
`.FLM` download flow.
