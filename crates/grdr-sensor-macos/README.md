# grdr-sensor-macos

The Rust logic behind the macOS sensor: what to watch, how much coverage each combination of macOS features gives, and the interface the native macOS app calls.

## Who uses it

The native macOS components in [`platform/macos`](../../platform/macos/) (as a static library) and the launcher `grdr-run` on macOS.

## What it does

- **Assurance** (`compute_macos_assurance`, `MacOsTier`): works out the Assurance level a session gets from which macOS features are active (Endpoint Security, Network Extension, file events, sandboxing).
- **Endpoint Security**: models the separate Endpoint Security clients and their muting rules, the decisions they return within their deadlines, and the process tree they build (`es_*`).
- **File events**: reads and walks file-system event streams (`fsevents_*`).
- **Network**: DNS and TLS name parsing and the interface for the Network Extension.
- **Seatbelt** profile helpers, code-signing identity checks and Apple Team ID validation. A generated profile lets the contained program read only system locations, its home, the workspace and its own temp and state folders; it can never read or write the credential stores the packs list, in any letter case, and never rewrite the hook file of any agent in the catalogue, even inside a writable state folder.
- **Transcript tailing**: follows agent transcript files.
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
