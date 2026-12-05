# Optional Windows Kernel Driver (`platform/windows/grdr-driver/`)

Pure-Rust optional Windows kernel-mode filter driver (W2 tier) built on `windows-drivers-rs` (`wdk`, `wdk-sys`, `wdk-build`, `wdk-panic`) and sharing the `GRDRWM01` / `GRDRFLT1` wire protocol from `crates/grdr-windows-wire`.

## Design

- **Tracked process keys only:** In-kernel floor denies and synchronous daemon queries apply strictly to daemon-registered agent process keys `(pid, create_time_100ns)` stored in a bounded `KSPIN_LOCK`-guarded table (`driver_tracked_pids_max = 256`). Untracked host processes and recycled PIDs are never blocked.
- **File, process and network hooks:** Registers `IRP_MJ_CREATE` (`FILE_PRE_CREATE`), `IRP_MJ_SET_INFORMATION` (`FILE_SET_INFO` for rename, delete and hard link checking both source and destination paths), `PsSetCreateProcessNotifyRoutineEx2` (`PROCESS_CREATE` veto plus exit cleanup), and a WFP connect-v4 callout (`WFP_CONNECT` hard block clearing `FWPS_RIGHT_ACTION_WRITE`).
- **Protected-object matching:** Directory floor patterns match the protected object itself as well as descendants and NTFS alternate data streams, without matching unrelated sibling prefixes.
- **Single LocalSystem port:** Exposes `\<Namespace>DriverPort` with a LocalSystem-only DACL, `max_connections = 1`, rundown-protected `FltSendMessage`, and strict reply validation against `driver_reply_deadline_ms`.
- **Clean-uptime boot-loop guard:** Persists `EarlyBugcheckCount` on load, disables loading after `driver_max_early_bugchecks` consecutive early faults, and resets the counter to zero only from a `KTIMER` -> `KDPC` -> `PIO_WORKITEM` callback after `driver_clean_uptime_reset_s` seconds (600 s default).
- **Brand and limits driven:** `build.rs` reads `contracts/interface/brand/brand.toml` and `contracts/limits.toml`, validates `windows_driver_altitude` in `360000..=389999` (`FSFilter Activity Monitor`), and renders `grdr_driver.inf.in` into `$OUT_DIR/grdr_driver.inf`.

## Build and Test

Host verification (runs on Linux, macOS and Windows without the WDK):

```powershell
cargo clippy --manifest-path platform/windows/grdr-driver/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path platform/windows/grdr-driver/Cargo.toml
```

Kernel-mode WDK build (requires Windows with Enterprise WDK and `%WDKContentRoot%` configured):

```powershell
cargo build --release --manifest-path platform/windows/grdr-driver/Cargo.toml --features wdk
```

## External Preconditions (`pre-win-driver`)

Production loading on Secure Boot / HVCI systems requires an EV Authenticode certificate, a Microsoft-allocated FSFilter Activity Monitor altitude, and WHCP / HLK + Driver Verifier 72 h certification.
