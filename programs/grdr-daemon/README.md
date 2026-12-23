# grdr-daemon

The background service on each machine. It receives questions from the hook and the other endpoint programs, keeps the signing keys and the local records, and starts and watches the helper programs.

## Who uses it

IT staff install it as a service; developers run it by hand. Users never call it directly.

On Windows, the MSI starts the protected daemon with `--service`. Administrators can start, stop, or check `grdr-daemon` in Windows Services or with `sc.exe`. The installer allows two restart attempts after crashes and resets the failure count after a day without a crash. The daemon is the only Windows service: it starts the rule engine, the fleet uplink and the local proxy itself, so the installer registers no service for them.

## Use it

Check that local connections work without changing anything on the machine:

```sh
cargo run -p grdr-daemon -- --self-test
```

Run it for one user with its helpers (build them first with `cargo build`):

```sh
cargo run -p grdr-daemon -- --profile user --data-dir ./grdr-daemon-data \
  --engine-bin target/debug/grdr-engine \
  --uplink-bin target/debug/grdr-uplink --server http://127.0.0.1:8787
```

Options: `--profile user|protected`, `--data-dir`, `--state-dir`, `--decide-endpoint`, `--local-endpoint`, `--sensor-ingest-endpoint`, `--engine-bin`, `--uplink-bin`, `--updater-bin`, `--server`, `--isolated` (no outbound connections beyond an allow-list), `--deployment-id` and `--pinned-key <purpose>[,<purpose>]:<key_id>=<base64>` (each key names what it may verify; `checkin-reply` keys need `--deployment-id`; pin the fleet key for `policy-bundle,grant,receipt,org-intel,catalogue-pack,checkin-reply`, which `grdr-server` prints at start).

## What it does

- Listens only on local sockets or named pipes, checks who each caller is, and has no HTTP or TCP listener.
- Seals its persisted daemon snapshot (`snapshot-store/state.json`) with a local sealing key (OS key store where persistent, ACL-protected key file otherwise) and enforces a separate signed generation high-water mark (`daemon-snapshot-hwm.sig`), entering a fail-closed safe recovery state (`GRDR-DAEM-0012`) without stale trust if tampering, a missing seal, or rollback is detected. With the service stopped, `grdr-daemon --reset-state` (plus the service's `--profile` and `--data-dir`) records a signed reset request, and the next service start moves the refused state aside and seals an empty one; the [`grdr-store-local` README](../../crates/grdr-store-local/README.md#recover-a-daemon-in-safe-recovery) has the full procedure.
- Starts and supervises [`grdr-engine`](../grdr-engine/) (decisions), [`grdr-uplink`](../grdr-uplink/) (sending to the server) and [`grdr-updater`](../grdr-updater/) (updates) when you give their paths with `--engine-bin`, `--uplink-bin` and `--updater-bin`. `--server` is passed on to the uplink program. Without a path it looks for each helper beside itself and then in the package worker directory `<prefix>/libexec/grdr` (where the Linux packages put them, for example `/usr/libexec/grdr`), and uses the first copy that passes the ownership checks. In the Protected profile the engine is required: if no verified `grdr-engine` is found the daemon exits with `GRDR-DAEM-0020` instead of starting without it.
- Finds the agents, MCP servers and skills on the machine without anyone running a command. It scans when it starts, then every `scan_interval_s` seconds (`[discovery]` in `install.toml`, default and bounds from `endpoint.discovery` in [`contracts/limits.toml`](../../contracts/limits.toml)), and again `watch_debounce_s` seconds after a path the catalogue points at stops changing, so a new skill or MCP configuration shows up within seconds. The daemon only reads files (within `max_probe_files`, `max_probe_total_bytes` and `max_probe_depth`) and the process table; [`grdr-engine`](../grdr-engine/) parses them and runs the four discovery passes. Sensor and hook activity counts as behavioural evidence for `behavior_window_s`, so a program that calls a model host and then acts, and is not in the catalogue, is listed as a shadow agent. Only the account the daemon runs as is scanned; `$WORKSPACE` paths need a working directory and are left to `grdr scan`.
- Sends that inventory to the server in its check-ins, and only what changed. Each check-in names the items that changed or disappeared since the inventory the server's last signed reply showed, with a digest of the whole, so a rescan that finds nothing new sends no item bodies. The first check-in, a join, and one per `full_resync_interval_s` send everything, and a server that lost or refused part of it is sent that part again at the next check-in. `grdr status` shows the last scan, the last check-in that was delivered and the code and reason of any failure.
- Takes new agents as content: a catalogue entry in a signed envelope in `<data-dir>/catalogue-packs/*.json` (`kind` `catalogue` or `org-catalogue`, signed with a key pinned for `catalogue-pack`) adds an agent at the next scan, with no new build. An organisation entry can add a type and never replaces one that ships. `<data-dir>/declarations/*.toml` holds `grdr-agent.toml` declarations that the engine compares with what it observes.
- Refuses to start on a Windows host that serves several people at once (Terminal Server, RDSH, AVD): it writes `GRDR-DAEM-0025` to `host-refusal.txt` in its state directory and exits, and the tray and `grdr doctor` show that code until per-session listeners exist.
- In the per-user MSIX package it finds `grdr-engine` and `grdr-updater` beside itself and takes its update authority (`managed`) from the package's `install-descriptor.toml`, which no install setting or environment variable overrides: the updater writes no binaries and keeps no A/B slots there, and content and pack updates still run.
- Reports in every local reply the facts about itself that the CLI, tray and desktop show: its build version, the strictest Mode among the rules it applies (a disabled rule counts as Off and a rule the floor forces as Block), the ids of the packs it applies, whether the engine still lacks its rule bundle (left unreported while no engine runs) and whether the kill switch is active. A figure the daemon cannot read, for example while its state lock is poisoned, is left out and shows as unavailable, never as a default.
- Signs Receipts, owns the event spool and the local flight recorder ([`grdr-store-local`](../../crates/grdr-store-local/)).
- Answers the local console's Activity reads (local API `ReadActivity`) from the receipts of the calling OS account only.
- Keeps each Receipt and agent session with the local account that made it. A standard user can list their own Receipts. A fleet Grant for a session applies only to the account that first decided in it, in any later login, and a sandboxed (AppContainer or Low integrity) process cannot spend Grants its account's normal processes own, including a local approval the user gave to one of them, nor see or replace their waiting approval requests. Session ownership is bounded per account and in total (`[endpoint.local_identity]`); a full table refuses new sessions and shows `session-owners-full` in health. Sensitive values in the free-text fields of recorded actions (command line, target, summary, arguments) are redacted before they reach the spool; IDs are kept as they are.
- On Windows, administrators for privileged local commands are `SYSTEM`, the daemon's own account, elevated members of Administrators, and the machine's and joined domain's built-in Administrator (RID 500) accounts as LSA reports them. If LSA cannot answer, the lookup is retried and health shows `administrator-accounts-unavailable`.
- Seals the decisions [`grdr-hook`](../grdr-hook/) recorded while it was unreachable into the audit spool on a non-blocking background worker when it starts and every `endpoint.hook.offline_ingest_cadence_s` after, then clears the file (`hook-offline-spool.jsonl` in the state directory for User installs, and owner-verified principal or randomized fallback buckets under `hook-spool/` plus the dropbox root in Protected installs). Each batch is sealed exactly once, even after a crash or a failed clean-up: a `hook_offline_batch` record carries its digest and the hook's drop count, each line becomes a `hook_offline_decision` marked as an unverified claim, and `hook_offline_ingest` closes it with the counts, truncation flag, and the offline window. Every record names the verified account the batch came from on Protected installs (re-verified on the pinned bucket directory and opened claim file handles, deriving direct dropbox root drops from the claim file owner; on Windows elevated Builtin Administrators buckets whose NTFS default owner is `S-1-5-32-544`, attribution is group-level as `s-S-1-5-32-544`), and each closed batch writes and fsyncs one local `hook-offline` coverage-gap Finding in `findings-spool.jsonl` with the sealed, malformed, dropped and truncated counts and the window (pending an uplink reader to forward it to the console). Protected sweeps verify each bucket directory's owner matches its name, skip and reap empty mismatched or invalid directories, rotate fairly across owners with bounded per-owner probes, scan count, and time budget (`[endpoint.hook]`), and seal a bounded number of records per pass and per hold of the state lock so decisions never wait behind it. A spool that is a link, a directory, or writable by unintended accounts is set aside and recorded as rejected. If the daemon crashes between claiming a batch and saving its owner file before opening it, Unix recovers `u-<uid>` from the renamed claim file while Windows fails closed and quarantines the copy.
- Compiles and signs the floor file that the hook falls back to. A rule decided by a Cedar condition that no list term describes adds no floor row, so it cannot block a whole action class. An approval frees only the Ask rule it names: a Block row of another rule that matches the same target still blocks. On a Protected install the file also holds one engine-unavailable row per action class that an enabled Block rule enforces: while the engine is missing, crashed, restarting or over its queue cap, such an action from an agent is blocked as `system.engine-unavailable.<class>` with `GRDR-DAEM-0019`. Classes only Ask rules cover stay allowed and the device reports Degraded, because nobody could approve them without the engine. The rows never apply to the OS sensor, which also sees your own shell, never apply while the engine answers, and follow the current packs, so removing a Block rule removes its row.
- Resolves a relative file target against the caller's working directory once, and uses that path for the engine, Grants, approvals, the floor and the Receipt, so an approval you grant covers exactly the file the retry reads.
- Blocks a request whose target, command line, working directory, summary or tool name is longer than `endpoint.ipc.decide_field_max_bytes` in [`contracts/limits.toml`](../../contracts/limits.toml) as `system.request-too-large` with `GRDR-DAEM-0018`, naming the field and size but not its content. The request is refused whole and the engine link stays up.
- Serves the browser extension through [`grdr-hook`](../grdr-hook/), which a browser starts as the `grdr.browser` native messaging host. At start it signs `browser-extensions.allowlist` in the state directory from [`contracts/browser/native-messaging-host.json`](../../contracts/browser/native-messaging-host.json), the list of extensions the host accepts. It answers the host's `hello` with its identity, the policy revision and digest, and whether a degraded extension must fail closed (an enabled Ask or Block rule named in that declaration), signed with the floor key. It records each browser event as a claimed action with control point `browser`, and the uplink ships it to the server. Only a verified `grdr-hook` may send these frames; any other caller gets `GRDR-DAEM-0023`.
- Reads the settings an administrator manages in one place (`managed_config`). Precedence, lowest to highest: the MSI's `UpdateAuthority` registry value, `install.toml`, the `config.d/*.toml` drop-ins beside it in file name order (a later file wins), `GRDR_UPDATE_AUTHORITY` where the install profile lets it win, and the administrator's Windows policy: the `UpdateAuthority` value of `HKLM\SOFTWARE\Policies\<product>` that `guardrails.admx` offers, which nothing overrides. macOS Managed Preferences are not read yet. `grdr install apply` hands the join an install file asks for to this service; the service itself reads no enrolment credential from the install file.
- Restarts crashed helpers with back-off, and quarantines one that keeps failing.
- Starts each helper from the file it checked: on Linux through the open file itself, on Windows while holding the file locked against changes, and on macOS only if the file at the path is still the one it checked. On Linux and macOS it also confirms the started process runs that file. On Linux this needs `/proc` mounted; without it the helper is not started (`GRDR-DAEM-0015`). Helpers keep their own name in `ps`, `pgrep` and the journal.
- Checks every helper once a second, even while requests to that helper are waiting or the built-in OS sensor is working through a burst of events: the check goes ahead of queued requests, so a busy helper that still answers is never restarted. A helper that stops answering is restarted within a few seconds with the condition `child-unresponsive`, and decisions queued behind it fall back to the floor instead of waiting (`GRDR-DAEM-0013` busy, `GRDR-DAEM-0014` channel failed). A request a helper leaves unanswered fails with the cause: `child-unresponsive` when the helper stopped answering, `engine-reply-timeout-or-eof` when it closed its pipe or ran past the read budget before the daemon saw it end, or `engine-exited:<exit status>` once the daemon has seen it end. A helper that ended on its own always shows `<helper>-exited:<exit status>` (`engine-exited`, `uplink-exited` or `updater-exited`) as its health condition.
- Follows a change of the server's certificate key on an enrolled device that pins its server: it adds the key hashes a signed check-in reply publishes to the pins of its enrolment record (`server-tls-pins.json` in the state directory), restarts the uplink with them and reports which published keys it accepts in each check-in, so the server switches only once the device accepts the new key. A record pin that the server published earlier and no longer publishes is the server's old key, and the device stops accepting it; record pins the server never published, such as a proxy's, and local `--spki-pin` overrides stay. A reply never turns pinning on for a device whose record has no pins, and enrolling again discards what the earlier enrolment learned.
- Reconciles hook expectations and OS sensor observations through `grdr-session-join` (`LineageGraph` backed by `session-spill.db`, falling back to `RefuseSpill` if unavailable) during sensor polling, emitting deduplicated `Finding` records for `hook_dark`, `hook_silent`, `undeclared_activity`, and `effect_mismatch`.
- Loads signed `providers.d/` manifests (companion `.sig` DSSE/Ed25519 envelope pinned to `KeyPurpose::ConnectorPlugin`) into `HookBrokerEngine` (`default-features = false`, keeping `grdr-core` out of the daemon). Rejects unsigned or untrusted manifests with `GRDR-BRK-0008` and a `CoverageGap` finding, and invokes peer-authenticated `unix:///` or `\\.\pipe\` providers after non-blocking engine verdicts to tighten `Allow` decisions within the configured deadline budget.
- Sends policy changes to the engine in order and never drops one, however long it waited, so the engine always runs the newest policy. Decisions waiting for the engine never crowd out a policy change: a policy change, or a Grant added or removed outside a decision, reports success only once the engine has it. A change the engine has not confirmed (trust keys were not synced, the bundle was refused as busy, the engine stopped while receiving it, or the engine's state after loading the change was not exported and saved) fails with `GRDR-DAEM-0017`: the daemon keeps the change, sends the bundle again (with trusted keys if a check-in updated them) in the background with bounded back-off, restarts the engine if repeated attempts fail, and reports the health condition `engine-policy-behind` until the engine has it and its state is saved. A change made while no engine runs (between a crash and its restart, or after the engine was stopped for failing) succeeds: the next engine loads the current policy while it starts, before it decides anything. Decisions the engine answers under an older policy are refused (`GRDR-DAEM-0004`) and logged with both epochs. A decision that spends a Grant is answered once its verdict and Receipt are saved, even when the engine has not yet confirmed the spend; the daemon offers the engine only Grants it still holds and sends the spend again until the engine has it. Queue size and time budgets come from `[endpoint.ipc]` in [`contracts/limits.toml`](../../contracts/limits.toml).

## Sensor coverage

When the built-in sensor sees less than it should, `Status` lists each sensor below full coverage with its condition (`sensor-reduced` or `sensor-unavailable`) and a reason code such as `ring_buffer_not_attached`, and the daemon records a `coverage_gap` Finding once per condition. Both codes are registered in [`schema/health.toml`](../../schema/health.toml). The detail is scrubbed of local paths and never shown by `grdr status`. See [Restore sensor coverage](../../docs/runbooks/sensor-coverage.md).

## Connect a separate sensor

A native sensor process can connect to the daemon's `sensor-ingest` Unix socket or Windows named pipe. Use [`grdr-wire`](../../crates/grdr-wire/) to resolve the address and verify the daemon, then open the channel with `EndpointServiceKind::SensorIngest`. Submit one `DecideRequestFrame` per observation. The daemon records it as a sensor observation and responds with a `DecideAckFrame` followed by a `DecideVerdictFrame` that identifies the signed Receipt.

The daemon verifies the process identity and full ancestry supplied by the operating system before completing channel setup, and refuses processes in an agent tree or with unverified ancestry. In the Protected profile, only system or administrator sensor processes may connect. In the User profile you can choose a local address with `--sensor-ingest-endpoint` or `GRDR_SENSOR_INGEST_ENDPOINT`.

## Enrol a Windows Hello approver

As the device owner, export the public credential to a JSON file:

```powershell
grdr-approve --enrol-authenticator | Set-Content -LiteralPath .\approver.json -Encoding Ascii
```

Verify that the credential came from the intended owner. Copy the device ID from the daemon status. From an elevated terminal, register the credential for the device's current profile:

```powershell
grdr-daemon --profile user --approval-device-id '<device-id>' --enrol-approver .\approver.json
```

Use `--profile protected` for a Protected device. The daemon reads enrolment from the Windows machine registry at startup. Restart it to pick up the credential.

Windows Hello supports G1 on Protected devices. On User devices, a verified Windows Hello approval still records as G0 because the daemon runs under the user's account. Rules that require a higher grade stay blocked until an eligible approval channel is available. The native approval prompt shows the target held for that caller. The daemon stores a fingerprint of the target in the receipt. The Windows daemon keeps its local grant key in Credential Manager and seals it to the daemon process. Local grants expire when that process exits. The daemon can also accept grants signed by a trusted Guardrails server for this device.

The device owner must confirm local grant revocation and policy reload with the enrolled credential. Use `grdr-approve --kind confirm-revoke-grant --target-pattern <grant-id>` for revocation or `grdr-approve --kind confirm-reload` to refresh policy. Policy reload also requires local administrative access.

For a device managed by a team, use fleet controls to release a freeze or widen policy.

The daemon holds a set of containment records, not one switch. The fleet server's records replace the
previous ones on every verified check-in, and the daemon confirms each record it enforces back to the
server with the time it began. A freeze you set on the device is a record of the same kind that a
check-in never changes: only you release it, and only with an enrolled approval.

## Limits

- The `protected` profile refuses helper, server, and endpoint overrides.
- Installing it as a system service uses the files in [`deploy/packaging`](../../deploy/packaging/).

## Device credentials

For managed devices, the daemon keeps the device signing key in its data directory. It certifies short-lived transport keys for the uplink and refreshes those keys before they expire. Preserve the device signing key when upgrading or restarting the daemon.

## Related

- [`grdr-hook`](../grdr-hook/), [`grdr`](../grdr/): its callers.

## Local approvals

When an action requires approval, the service records a waiting request with its expiry and minimum approval grade. Repeating the same action in the same session joins the existing request. The CLI, tray, and desktop app read this queue. The service records each answer and binds a single-use Grant to the approved action. The queue and approval history used to freeze a session survive service restarts. Three consecutive denied or unanswered requests freeze the requesting session.

An enrolled authenticator supplies the proof for an approval. Restarting the service preserves the request and answer history and ends the authority of the previous service instance's local Grants. If the waiting request's target was redacted or shortened before storage, ask the agent to retry the same action so the prompt can show the full target.
