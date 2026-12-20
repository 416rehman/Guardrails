# Windows Native Components (`platform/windows/`)

All Windows native components in this repository are written in Rust (D-72).

| Component | Crate / Path | Output |
|---|---|---|
| Optional kernel filter driver (W2 tier) | `platform/windows/grdr-driver` | `grdr_driver.sys` + rendered `grdr_driver.inf` (`windows-drivers-rs`, `--features wdk`) |
| WSL2 plugin loaded by `wslservice` | `programs/grdr-wsl-plugin` | `grdr_wsl.dll` (exports `WSLPluginAPIV1_EntryPoint`) |
| WSL2 guest enrollment helper | `programs/grdr-wsl-guest` | static Linux binary (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`) |
| Opt-in AMSI provider | `programs/grdr-amsi` | `grdr_amsi.dll` (exports the COM and `regsvr32` entry points) |
| Shared `no_std` wire formats and state machines | `crates/grdr-windows-wire` | library shared across host sensor, native helpers and kernel driver |

Names, pipe names, the daemon service, driver altitude and vsock port come from `contracts/interface/brand/brand.toml`; bounds come from `[endpoint.windows_sensor]` in `contracts/limits.toml`.

## External Preconditions (`[EXT]`)

- `[EXT]` **WDK + EV Code Signing and WHCP Certification (`grdr-driver`):** Linking and loading `grdr_driver.sys` on production Windows requires Microsoft Enterprise WDK (`%WDKContentRoot%`), an EV Authenticode certificate, a Microsoft-allocated FSFilter Activity Monitor altitude (`360000..=389999`), and Hardware Lab Kit (`HLK`) + Driver Verifier 72 h certification via Microsoft Partner Center (`WHCP`) for HVCI / Secure Boot systems (`pre-win-driver`).
- `[EXT]` **Authenticode EV Signing (`grdr_wsl.dll`, `grdr_amsi.dll`):** Unsigned DLLs load in dev / test-mode environments only; Windows App Control / Smart App Control / WDAC policies require organization Authenticode signing before fleet deployment.

## Build

```powershell
cargo build --release -p grdr-wsl-plugin -p grdr-amsi
cargo build --release -p grdr-wsl-guest --target x86_64-unknown-linux-musl
cargo test --manifest-path platform/windows/grdr-driver/Cargo.toml
```

The MSI (`deploy/packaging/wix`) includes `grdr_wsl.dll` and the Linux guest helper in the opt-in `Wsl` feature, which is off by default (`ADDLOCAL=Core,Wsl`). When selected, it registers the plug-in as a value of the WSL `Lxss\Plugins` key and places the guest helper in the `windows_wsl_guest_install_dir` folder beside it. Build and digest-stage the helper for the installer's architecture first, then point the MSI build at it:

```powershell
node deploy/packaging/wix/build-wsl-guest.mjs --out-dir <stage> --platform x64
dotnet build deploy/packaging/wix/Package.wixproj -p:BinDir=<release binaries> -p:WslGuestStageDir=<stage> -p:InstallerPlatform=x64
```

`grdr_amsi.dll` is in the MSI as the opt-in `Amsi` feature, also off by default (`ADDLOCAL=Core,Amsi`), registered through declarative COM and AMSI registry rows rather than `regsvr32`. The targets for each platform are listed under `wsl_guest` in `deploy/packaging/windows/grdr-services.json`.

Inside an Enterprise WDK environment (`%WDKContentRoot%` configured):

```powershell
cargo build --release --manifest-path platform/windows/grdr-driver/Cargo.toml --features wdk
```
