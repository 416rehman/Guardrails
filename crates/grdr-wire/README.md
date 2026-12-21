# grdr-wire

How Guardrails programs on one machine talk to each other: the message framing, the checks on who is calling, and the signed floor file.

## Who uses it

The daemon, the hook, the engine, the proxy, the uplink, the updater and the other endpoint programs.

## What it does

- **Frames** (`frame`, `messages`): length-prefixed, versioned messages with size caps, replay detection and timestamp expiry.
- **Local replies** (`messages`): the daemon's `DaemonHealthSummary` carries its build version, the strictest Mode in effect, whether the engine's rule bundle is stale, the kill switch and the ids of the active packs. A figure the daemon does not report is absent (`None`), never a default, so a screen can tell "not reported" from "false".
- **Peer checks** (`peer_auth`, `peer_policy`, `peer_types`): decides whether a connecting process is allowed to talk, based on what the operating system says about it (owner, privilege, path).
- **POSIX ustar archives** (`tar_archive`, `tar_stream`): `encode_tar` and `decode_tar` handle archives held in memory (packs, small exports) up to `airgap.max_buffered_archive_bytes`. `TarStreamReader` reads an archive of any size one member at a time through a reader, bounded by `airgap.max_reassembled_archive_bytes`, `airgap.max_archive_entry_bytes` and `airgap.max_archive_entries`. It accepts directory members, requires zero block padding, and refuses paths that collide under case folding, so an archive extracts the same on every filesystem.
- **Floor file** (`floor_bin`): reads the signed binary rule table that [`grdr-fastpath`](../grdr-fastpath/) evaluates. Rules match a target by substring, prefix or any target; `OnEngineLoss` records carry a class verdict that applies only while the policy engine cannot answer. `strictest_floor_match` is the one evaluation every shim and the daemon share. A row matches a target as written and in a canonical spelling, so a Windows path (`.claude\settings.json`), a path with `.`, `..` or doubled separators, a command with quotes or extra whitespace, and split short flags (`rm -r -f /`) all meet the same row. The canonical form never removes a match, only adds one.
- **Decision target** (`decision_target`): `resolved_decision_target` and `DecideRequestFrame::with_resolved_target` resolve a relative path-class target against the request's working directory once, so the engine, Grants, approvals and the floor judge the same path.
- **Dialer** (`dialer`, `endpoint`): in isolated network mode, checks an outbound destination against an allow-list before a connection is opened.
- **Browser native host** (`browser_native`, `browser_allowlist`, `browser_frames`): the `hello`, `decide`, `verdict` and `event` JSON messages of the browser extension and their length-prefixed framing (the `browser-native` feature, on by default); the signed list of extensions the host accepts; the signed policy summary a `hello` reply carries; and the frames the host relays to the daemon.
- **Install descriptor** (`install_descriptor`): reads the small read-only `install-descriptor.toml` that a package carries beside its programs (`install_method` and `[updates] authority`), and tells how the programs on a machine were installed (`msix`, `msi`, `archive`, `source` or `unknown`). A descriptor fixes its package's update authority above every setting; one that cannot be read counts as `managed`, so a damaged package never has its binaries rewritten (`resolve_update_authority_for`, `packaged_update_authority`).
- **Host refusal** (`host_refusal`): the short coded record (`host-refusal.txt` in the state directory) a daemon leaves when it declines to run on a host, so the tray and `grdr doctor` can show why nothing answers.
- **Install settings file** (`install_file`, `install_settings`): the one typed `install.toml` that packages, `grdr install apply` and the console's device-management scripts read and write (`contracts/install.schema.json`), and the settings the endpoint programs resolve from it. Settings come from `install.toml`, then the `config.d/*.toml` drop-ins next to it in file name order (a later file wins), and the administrator's Windows policy on top where the daemon reads one.
- **Limits** (`limits`): the frame, credit and deadline limits, read from the embedded operating limits.
- `GRDR-WIRE-NNNN` error codes.

## Use it

```toml
grdr-wire = { workspace = true }
```

```sh
cargo test -p grdr-wire --locked
```

Socket paths come only from `endpoint::resolve_endpoint`. The launchd plist and the systemd `.socket` units under `deploy/packaging/` are generated from it (`socket_units`): edit the `.in` template and run `cargo run -p grdr-wire --example render_socket_units -- --write`; `tests/socket_units_packaging.rs` fails if a unit is stale or differs from the resolver.

External sensors use `endpoint::resolve_endpoint` with `messages::EndpointServiceKind::SensorIngest`. Use that service in the `HelloFrame`, then exchange the same decision frames as the `Decide` service. The daemon returns the signed Receipt's ID in the Verdict frame.

## Related

- [`grdr-ipc-os`](../grdr-ipc-os/): the sockets and named pipes these frames travel over.
- [`grdr-peer-os`](../grdr-peer-os/): the operating-system lookups the peer checks rely on.
- [`grdr-daemon`](../../programs/grdr-daemon/): the main server side.
