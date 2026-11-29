# Windows Native Components (`platform/windows/`)

This directory holds the one Windows component that is not yet Rust: the optional kernel driver.

- `grdr-driver/`: Optional WDK kernel-mode minifilter, WFP connect-redirect callout, and `PsSetCreateProcessNotifyRoutineEx2` process callback (`GRDRWM01` wire header matching `driver_seam.rs`, 50 ms bounded floor-table deadline, SYSTEM-only `FltCreateCommunicationPort`, 2-bugcheck boot-loop disable guard). Its Rust port is tracked in #194.

The user-mode native components are Rust crates in the workspace:

| Component | Crate | Output |
|---|---|---|
| WSL2 plugin loaded by `wslservice` | `programs/grdr-wsl-plugin` | `grdr_wsl.dll` (exports `WSLPluginAPIV1_EntryPoint`) |
| WSL2 guest enrollment helper | `programs/grdr-wsl-guest` | static Linux binary, built for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` |
| Opt-in AMSI provider | `programs/grdr-amsi` | `grdr_amsi.dll` (exports the COM and `regsvr32` entry points) |
| Wire formats shared by the three above and the host sensor | `crates/grdr-windows-wire` | library |

Names, pipe names, the daemon service and the vsock port come from `contracts/interface/brand/brand.toml`; bounds come from `[endpoint.windows_sensor]` in `contracts/limits.toml`.

## External Blockers (`[EXT]`)

- `[EXT]` **WDK + EV Code Signing & WHCP Submission (`grdr-driver`):** Compiling and loading `grdr-driver.sys` on production Windows requires Microsoft Enterprise WDK (`wdk-km`), an EV Authenticode hardware/cloud HSM signing certificate, a Microsoft-allocated FSFilter Activity Monitor altitude (`360000..389999`), and Hardware Lab Kit (`HLK`) + Driver Verifier 72h certification via Microsoft Partner Center (`WHCP`) before HVCI/Secure Boot systems will load the driver.
- `[EXT]` **Authenticode EV Signing (`grdr_wsl.dll`, `grdr_amsi.dll`):** Unsigned DLLs load in test-mode/dev builds only; Windows App Control / Smart App Control / WDAC policies require organization Authenticode signing before fleet deployment.

## Build

```powershell
cargo build --release -p grdr-wsl-plugin -p grdr-amsi
cargo build --release -p grdr-wsl-guest --target x86_64-unknown-linux-musl
```

Build `grdr-driver.sys` inside an Enterprise WDK / VS + WDK environment (`cmake -S platform/windows -B build -DGRDR_BUILD_KMDF_DRIVER=ON` with `%WDKContentRoot%` configured).
