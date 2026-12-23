# grdr

The Guardrails command line. Use it to see which AI agents are on a machine, install or remove their hooks, check an action, run a command in a contained environment, produce compliance evidence and prepare a server.

## Who uses it

Developers and IT staff, on each machine where agents run, and server operators for the `server` commands.

## Use it

```sh
cargo run -p grdr -- init                  # set up protection: scan, show every file it will change with its diff, then ask once
cargo run -p grdr -- init --yes            # the same without the question; add --json for the plan and the result
cargo run -p grdr -- scan                  # find agents and Model Context Protocol (MCP) servers (read-only); add --json, and --pinned-key to include signed catalogue packs
cargo run -p grdr -- doctor                # check readiness of this machine; add --strict or --json
cargo run -p grdr -- doctor net            # one section; fails when the machine is not protected
cargo run -p grdr -- doctor install        # how the programs were installed (msix, msi, archive, source), who updates them, and whether they keep slots
cargo run -p grdr -- --version             # installed version; `version --json` lists every component
cargo run -p grdr -- check --action file.write --target .claude/settings.json
cargo run -p grdr -- hook status                                # every agent found; add --agent <id> to pick one
cargo run -p grdr -- hook install                               # preview a diff for every agent found
cargo run -p grdr -- hook install --apply                       # write the hooks
cargo run -p grdr -- hook uninstall                             # restore the original files
cargo run -p grdr -- audit verify          # check the local hash-chained audit log
```

`grdr init` is the one command to start with. It scans this machine without changing anything, then shows the agents and MCP servers it found, the sessions already recorded, what Guardrails watches and what leaves the machine. It lists each file it will change with the exact lines it adds, and asks once. On `y` (or with `--yes`) it installs the hook for every agent it found, and if one agent fails it puts the others it set up back as they were. Nothing outside Guardrails' own state folder changes before you answer. `--profile user` chooses the User level instead of the pre-selected Protected level, and `--command <path>` names the `grdr-hook` program when it is not next to `grdr`. Without `--agent`, `hook install`, `hook status` and `hook uninstall` act on every agent found. The hook command written into an agent's settings is the full path of the installed `grdr-hook`; if it cannot be found, the command stops with `GRDR-CLI-0007` and writes nothing.

`grdr check` prints the Verdict, the rule, where the answer came from, the reason and the Receipt digest. It exits 0 for `Allow` and `Modify` and 2 for anything else.

More commands (run each with `--help`):

| Command | What it does |
| --- | --- |
| `status [--json]` | Show what the daemon reports about itself: its version, the strictest Mode in effect, whether its rule bundle is current, the kill switch, the active packs and the state of each helper; a figure it does not report reads `unavailable` |
| `run -- <command>` | Run a command with secrets stripped from its environment, contained by default |
| `mcp-proxy -- <command>` | Wrap a stdio MCP server and judge each tool call |
| `egress` | Show which outbound destinations this machine would use |
| `support-bundle` | Build a redacted support bundle on the device |
| `comply` | Evidence, exports, notices and deadlines for audits |
| `airgap build` and `airgap verify` | Package and verify content for offline sites |
| `release tuf build`, `sign`, `check`, `plan` and `confirm` | For release engineers: build the unsigned TUF metadata of a release's self-updatable files, add one custodian key's signature (read from standard input), check the signed tree the way the updater verifies it, list its files in publication order, and wait until an origin serves a stage; `.github/workflows/release.yml` runs them (see [`deploy/release`](../../deploy/release/)) |
| `join <server>`, `leave`, `protect` | Enrol with a server, return to standalone, or move to the Protected profile |
| `uninstall [--keep-data]`, `uninstall --authorisation <file>` | Put every agent setting back, remove the services, accounts and data, then remove the package |
| `server preflight` and `server migrate` | Check that PostgreSQL, NATS JetStream and S3 storage are ready (add `--check-object-store-data` to exercise the bucket); move a stopped embedded install, export destinations and dead letters included, into the cluster its `--config` describes (its lake directory or S3 bucket), with verified counts and digests and `--resume` after a failure |
| `server lake rebuild --org <id>` | Rewrite an organisation's oversized lake segments into readable ones so its searches and session views work again; prints the segments rewritten and created and the rows rewritten, or the same as JSON with `--json` |
| `restore --session <id> [--path <glob>]` | Freeze the session's workspace snapshot if it is still recording and put changed files back, leaving any file edited after the freeze untouched; prints what was restored, left, or not restorable and the receipt path, and exits non-zero when any file is left in place |

`grdr join <server>` reads the enrolment key from exactly one place: the `enrol.toml` the console or `grdr server init` produced (`--enrol-file`), a key file (`--key-file`, or `--key-file -` to read standard input) or `GRDR_ENROL_KEY`. The key is never a command-line argument. `grdr server init` places the online deployment key set (`deployment-keys.json` and `root.key`, reusing an existing set when already placed), keeps `signing.key` separate, signs `enrol.toml` with the placed `fleet` key, and prints both key fingerprints and pinned-key specs (only the `fleet` key carries `checkin-reply`). The command checks the server's TLS, fetches the terms the server signed and verifies them against a fleet key pinned before it asked: the key in the signed `enrol.toml`, or, without one, the key the server presents when you pin its certificate with `--server-fingerprint sha256:<hex>` (or confirm the key's fingerprint at the terminal). It then shows the organisation, what is recorded, who reads it and which rules are locked, and asks before it joins; `--yes` skips the question for deployment tools. The Guardrails service writes the enrolment record and waits for the first verified check-in. `join` reports `joined`, or `waiting_for_approval` when the organisation approves new machines first, and exits nonzero if the server refuses the key or does not answer in time. A loopback or private server needs an enrolment file that carries its TLS root, or `--server-fingerprint`. A completed join deletes an enrolment file that carried the key.

`grdr install apply` is the step a silent install runs. It reads the install settings file named by `--install-file`, then `GRDR_INSTALL_FILE`, then `install.toml` in the machine's protected configuration folder, and does nothing when there is none. The file (schema `grdr.install.v1alpha1`, see [`contracts/install.schema.json`](../../contracts/install.schema.json)) carries the settings the endpoint programs read (profile, first-run choice, update authority, update policy, network policy) and, optionally, an `[enrolment]` section: `server_origin` plus an `enrol_file` (the signed `enrol.toml`) or a `key_file` with a `server_fingerprint`. The key is never in the file. The command keeps the settings (without the enrolment section) in the protected configuration folder, enrols through the same code path as `grdr join`, and deletes the enrolment file and key file once the join is accepted. Applying again for a server the machine already joined changes nothing. A file it cannot apply (an unknown key, another schema version, no way to pin the server) leaves the machine standalone with `GRDR-INST-0001` or `GRDR-INST-0002`, which `grdr doctor` shows in its enrolment section; `--state-dir` keeps the machine's state and the kept settings in another folder.

`grdr leave` asks the server to release this machine and returns it to standalone (pass `--force` to return to standalone locally when the server cannot be reached or the local record cannot be verified). `grdr protect` verifies an upgrade bundle and previews status without writing the service's enrolment record.

`grdr server lake rebuild --org <id>` repairs the lake of an embedded server. It reads the data directory from `--data-dir`, or from the boot configuration (`--config`), and refuses a directory that holds no lake. It takes the directory lock and the event-store writer lease the server holds, so it refuses with `GRDR-STORE-0006` while a server runs and with `GRDR-LAKE-0007` while another process holds the lease; stop the server first, and after a crash wait for the lease to lapse. The cluster profiles are not covered yet and are refused with `GRDR-LAKE-0008`.

When `SSL_CERT_FILE` points to the system CA bundle, `server preflight` warns about individual certificates it skips. The bundle must supply at least one usable root CA. Certificates supplied through `--cert-file` are checked strictly. With `--strict`, warnings also cause a nonzero exit.

Set `tls.ca_file` in the boot configuration for private PostgreSQL and NATS roots, or set `sslrootcert` in the PostgreSQL connection URI. Preflight uses the same adapter trust settings as the server for those connections.

`grdr airgap build` checks each pack's `signature.json` against the project trust roots and verifies every file named in that signature. The bundle carries the verified files and their signature so the offline site can load the pack. A missing, changed, or unlisted file stops the build and the error names the pack and file. Release bundles omit unsigned source directories listed in `airgap-source-only.txt`.

To carry new agents across the gap, add signed catalogue packs: `grdr airgap build --catalogue-packs-dir <folder> --catalogue-trust-key catalogue-pack:<key id>=<base64 public key>`. Every `<name>.json` file in the folder must verify against a pinned key, or the build stops and names the file. The bundle stores them under `catalogue-packs/`, and `grdr airgap verify --extract <dir>` writes them to `<dir>/catalogue-packs/`; copy that folder to `<data-dir>/catalogue-packs` on an endpoint and the daemon picks the new agents up at its next scan with no new binary. `grdr scan --pinned-key catalogue-pack:<key id>=<base64 public key>` reads the same folder, so a scan on the machine shows what the daemon will find; a pack that does not verify is reported and never loaded.

To carry an organisation's policy across the gap, add it to the same bundle. `grdr airgap build --policy-dir <folder> --org-trust-key <pin>` (or `--policy-bundle <export.json>`, the file a server returns from `GET /v1/policy-bundle`) checks that the organisation's key signed the policy, that every file matches the signed manifest and that the packs produce the effective hash the manifest names, then stores the folder under `org-policy/`. A tampered, unsigned or wrongly signed policy stops the build. `grdr airgap verify --org-trust-key <pin>` runs the same checks before it extracts anything and prints the organisation, revision and effective hash; a bundle that carries a policy is refused without the key. With `--org-baseline <folder>`, the policy repository already running (signed by the same key), it also says whether the incoming policy widens or narrows that one, by the same reading the server uses on import. `--extract <dir>` writes the policy to `<dir>/org-policy/` in the repository layout, ready to commit to any Git server on the site, and the request that imports it as `<dir>/org-policy.import.json` (see [`grdr-server`](../grdr-server/README.md#move-an-organisations-policy-to-another-server)). The pin is `policy-bundle:<key id>=<base64 public key>`, the `signerPin` the exporting server returns. Confirm it with the other site's administrator: it is the only thing that makes the policy trusted.

## What works today

The commands above exist and have tests. `scan`, `doctor`, `check`, `hook` and `audit verify` work on a single machine with no server.

## Limits

- `grdr status` also prints an `Inventory:` line with how many agents, MCP servers and skills the service found, when it last scanned and when it last delivered a check-in to the server, and a line with the code and reason when a scan or a check-in failed.
- `check`, `status`, `run` and `mcp-proxy` talk to the local service over its peer-verified local socket or named pipe, never HTTP. `--endpoint` (or `GRDR_LOCAL_ENDPOINT` for `status`, `GRDR_DECIDE_ENDPOINT` for the rest) names another local socket or pipe; an `http://` or `https://` address is refused with exit code 2, and the Protected profile refuses any override. When nothing answers, `check` uses the built-in Essentials rules and prints `offline-essentials` as the source; `status` exits 5.
- `status` lists each sensor below full coverage with what is wrong, why and what to check, in your language (`GRDR_LOCALE`, then the usual `LC_*` and `LANG` variables, then the system language). `doctor` names the same sensors in its daemon section. `status --json` and `doctor --json` carry the stable condition and reason codes (`sensor-reduced` or `sensor-unavailable`, and a reason such as `ring_buffer_not_attached`), never translated text. See [Restore sensor coverage](../../docs/runbooks/sensor-coverage.md).
- Exit codes follow `contracts/interface/cli.toml`: `check` exits 0 for Allow, 1 for any other verdict, 2 for invalid usage, 4 when refused, and 5 when the Protected service is unreachable.
- `hook install` previews a diff by default and only changes files with `--apply`.

## Removing Guardrails

`grdr uninstall` is the one way out, on every system. It restores every agent settings file Guardrails changed to its earlier bytes (or deletes a file Guardrails created), stops and removes the services, deletes the accounts, state and this device's key, and then removes the package through the system installer. It restores the settings of everyone on the machine when it runs elevated.

- `--keep-data` keeps the device's state and identity, so a reinstall finds the same device.
- On a machine that is enrolled and Protected, removal needs an uninstall authorisation your console signed for this device: `grdr uninstall --authorisation uninstall.json`. Without it the command stops with `GRDR-UNINSTALL-0001`, exit code 4, and changes nothing. The same applies to `apt remove`, `dnf remove` and `msiexec /x`, which run the same routine (`msiexec /x ... GRDR_UNINSTALL_AUTHORISATION=<file>`, or the `GRDR_UNINSTALL_AUTHORISATION` environment variable for the Linux package managers).
- If an agent file cannot be restored, nothing else is removed (`GRDR-UNINSTALL-0003`).
- macOS: `sudo "/Library/Application Support/grdr/uninstall.sh"` runs the same command.
- What it removes besides settings and data is listed in `deploy/packaging/uninstall.toml`.

An authorisation is a JSON document with `version`, `deployment_id`, `device_key_id`, `issued_at`, `not_after`, `key_id` and `signature_b64`. The signature is Ed25519 over those fields as compact JSON in that order, under the domain `grdr.uninstall.authorisation.v1`, made by a deployment key pinned for `grant`.

## Related

- [`grdr-hook`](../grdr-hook/): the program the installed hook runs.
- [`grdr-daemon`](../grdr-daemon/): the background service.
- [`grdr-agents`](../../crates/grdr-agents/), [`grdr-comply`](../../crates/grdr-comply/): the crates behind most commands.

## Local approvals

Use `grdr approvals list` to find requests waiting on this device. Use `grdr approvals show <id>` to see the state and required grade, `grdr approvals approve <id>` to open the native prompt, or `grdr approvals deny <id>` to decline. Each command supports `--json`.
