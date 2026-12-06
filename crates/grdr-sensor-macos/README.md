# grdr-sensor-macos

The Rust logic behind the macOS sensor: what to watch, how much coverage each combination of macOS features gives, and the interface the native macOS app calls.

## Who uses it

The native macOS components in [`platform/macos`](../../platform/macos/) (as a static library) and the launcher `grdr-run` on macOS.

## What it does

- **Assurance** (`compute_macos_assurance`, `MacOsTier`): works out the Assurance level a session gets from which macOS features are active (Endpoint Security, Network Extension, file events, sandboxing).
- **Endpoint Security**: models the separate Endpoint Security clients and their muting rules, the decisions they return within their deadlines, and the process tree they build (`es_*`). At a deadline the configured default-deny still applies inside session containers; outside them only our own files are protected, so a person's apps are never blocked. An exec allow is marked cacheable only when no rule of any agent scope restricts the binary.
- **File events**: reads and walks file-system event streams (`fsevents_*`).
- **Network**: DNS and TLS name parsing (a ClientHello split across several TLS records is reassembled, bounded), a DNS answer cache scoped to the process that asked (`DnsDomainIpCache`, `DnsFlowScope`), and the flow verdict for the Network Extension. Under default-deny a flow leaves only when an Allow rule names it.
- **Host probes**: lists installed system extensions (`systemextensionsctl list`) and connected VPN or proxy services (`scutil --nc list`) so the slot broker knows which Network Extension slots are taken.
- **Seatbelt** profile helpers, code-signing identity checks (signature status read with dynamic information; an entitlement counts only when it is `true` or a non-empty list) and Apple Team ID validation. A generated profile lets the contained program read only system locations, its home, the workspace and its own temp and state folders; it can never read or write the credential stores the packs list, in any letter case, and never rewrite the hook file of any agent in the catalogue, even inside a writable state folder.
- **Transcript tailing**: follows agent transcript files and delivers a JSONL line longer than one read chunk whole, read in bounded chunks up to the line cap; only a line over the cap is skipped and counted.
- A fixed C-compatible interface (`ffi*`) that the Swift app calls. The crate builds as both a Rust library and a static library, and its C header is generated into [`contracts/abi/grdr_sensor_macos.h`](../../contracts/abi/grdr_sensor_macos.h); after changing an exported function or `#[repr(C)]` struct, rewrite it with `GRDR_WRITE_ABI=1 cargo test -p grdr-sensor-macos --test abi`.

## Use it

```sh
cargo test -p grdr-sensor-macos --locked
```

Most of the macOS-specific code compiles and runs only on macOS.

## Limits

Running the real system extensions needs an Apple Developer account, code signing and an Endpoint Security entitlement from Apple. The [`platform/macos`](../../platform/macos/) README lists what is blocked outside the repository.

## Related

- [`grdr-sensor-linux`](../grdr-sensor-linux/), [`grdr-sensor-windows`](../grdr-sensor-windows/).
