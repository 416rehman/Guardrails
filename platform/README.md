# platform

Components that are specific to one operating system or to the browser.

| Folder | What it is |
| --- | --- |
| [`browser-ext`](browser-ext/) | The browser extension for Chrome, Edge and Firefox, with device-management templates |
| [`macos`](macos/) | The macOS container app and the Network Extension and Endpoint Security system extensions |
| [`windows`](windows/) | The Windows driver, the WSL (Windows Subsystem for Linux) plug-in and an optional AMSI antimalware scan provider |

The Rust logic behind the macOS and Windows components is in [`grdr-sensor-macos`](../crates/grdr-sensor-macos/) and [`grdr-sensor-windows`](../crates/grdr-sensor-windows/). The READMEs in `macos` and `windows` list what needs Apple or Microsoft signing before it can run on a production machine.
