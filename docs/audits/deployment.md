---
id: audit-deployment
type: explanation
personas:
  - operator
  - contributor
shapes:
  - self-hosted
  - standalone
  - embedded
  - msp
covers:
  - audit
  - deployment
  - packaging
  - air-gap
owner_squad: release
stability: beta
title: Audit - server and endpoint deployment, including air-gapped
---

# Audit: server and endpoint deployment, including air-gapped

Flow 1 of the audit epic (#202), audit issue #212. Standing instructions: `docs/product/MANDATE.md`. Governing design: `docs/design/24-deployment-and-packaging.md`, with `docs/design/20-server-platform-and-storage.md` and `docs/design/22-transport-fleet-and-updates.md`.

The question was whether a customer can install the server and the endpoint agent the way the design describes, on every supported shape and without internet, and get a working, enrolled machine. The short answer for this version is **no install path works end to end**:

- **The server image does not build.** `docker compose up`, the documented first step, fails in the console build and then in the Rust build. Nothing in CI builds the image.
- **A built server cannot be joined.** The server speaks only plain HTTP and listens on loopback in compose and in the Linux package, while `grdr join` correctly requires HTTPS.
- **The Helm chart does not start.** Its defaults fail `helm lint`. With values filled in, the pod exits at once because the chart never passes the console secret.
- **Silent and MDM installs carry no settings.** The install settings file the design specifies, and the MSI property for it, are read by nothing.
- **Nothing tells you the install failed.** `grdr doctor --strict` exits 0 with no service installed. `/livez` and `/readyz` return the console page.
- **No package is built or installed by CI**, and removal leaves agent hooks pointing at deleted programs.
- **The air-gap bundle carries content packs only**, not the server, images or packages (PR #175 is expected to change this).

Earlier audits covered the next steps after install: enrolment and the uplink (#383, #408, #456 and #457), check-in signing and telemetry (propagation, #219), and sign-in and tokens (identity, #220, #440). This audit covers getting the software onto machines and running.

## Environment and what was run

| Item | Value |
|---|---|
| Host | Windows 11 Pro 10.0.26300, Git Bash, Python 3.11 |
| Commit | `origin/main` at `dab25e5` |
| Native build | `cargo build --locked -p grdr -p grdr-server -p grdr-daemon` with `CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0` (debug, 21 minutes) |
| Docker | Docker Desktop 29.1.3 (Linux engine), started for this audit |
| Helm | 3.17.0 |
| Not available | WiX toolset, nfpm, Terraform, kind or k3d, macOS. Nothing was downloaded to replace them. |
| Credentials | Random test tokens generated into a scratch env file and passed to compose with `--env-file`, never on the command line |

Steps run for real:

1. **Server image.** `docker compose -p grdr-audit212 -f deploy/compose/embedded.yml build`, then `docker build` with a scratch copy of `Containerfile.server` and a scratch ignore file. Each version added the folders the previous build said were missing.
2. **Compose up.** `docker compose ... up -d --no-build` with the image from step 1. Read the log, the health status and the health endpoints. Called `GetConnectConfig` and `RenderMdmConfig` with the console token.
3. **Helm.** `helm lint` and `helm template` of both charts with defaults, then with a digest, the operator secret and the database secret, for `embedded` and `ha`.
4. **Chart-equivalent start.** `docker run` of the built image with exactly the arguments and environment the chart renders for `embedded`.
5. **Endpoint.**
   - `grdr join http://127.0.0.1:8787` against the compose server.
   - `grdr doctor --json`, `grdr doctor --profile protected --strict`, `grdr status --json` and `grdr egress --json`.
6. **Air-gap.** `grdr airgap build --packs-dir packs --ephemeral-dev-keys`. Listed the bundle with `tar`, then ran `grdr airgap verify` with and without `--print-root`.
7. Stopped and removed the compose project, its volume, the chart-equivalent container and the images built here, and deleted `target/`.

Not run, read in code only:

- **MSI, deb, rpm and pkg builds and installs.** The tools are not on the host. Read in `deploy/packaging/**`.
- **Terraform plan.** Terraform is not on the host. Read in `deploy/terraform/**`.
- **Helm install on a cluster.** No kind or k3d. Step 4 reproduces the container the chart would run.
- **`ha` compose with PostgreSQL**, the node sensor chart on a cluster, and the macOS package.

## Walkthrough

### 1. Server with Docker Compose

- **The image does not build (run).**
  - The web stage fails: `Could not resolve "../../../../../platform/browser-ext/data/ai-destinations.json"`, imported by `BrowserPoliciesSection.tsx`. The stage copies only `web/`.
  - With that folder added, the Rust stage fails on `include_str!("../../../packs/essentials/pack.toml")`. Crates also embed `deploy/release/dist.toml`, `docs/ops/bounds.toml` and `spec/`, and the root `.dockerignore` excludes `docs` and `deploy/*`.
  - With all of them added, the image built (112 MB) and started healthy. (#469)
- **No CI builds it (code).** No workflow builds either Containerfile or runs compose. PR #168 adds a static Containerfile check and `helm package` only. (#469)
- **Three secrets to invent (run).** Compose refuses to start until `GRDR_API_TOKEN`, `GRDR_OPERATOR_TOKEN` and `GRDR_ENROLL_TOKEN` are set by hand. The console is then entered by pasting the token (#440, #143). `grdr server init` from design 24 does not exist. (#472)
- **Every start logs an ERROR (run).** The outbox keystore uses the kernel keyring, which Docker's seccomp profile blocks: `GRDR-ID-0017 ... add_key failed (Operation not permitted)`. (comment on #291)
- **Health is not health (run).**
  - `/livez`, `/readyz`, `/healthz` and `/metrics` return 200 with the console HTML on both ports.
  - `GetHealth` always reports healthy.
  - The compose health check runs `grdr server preflight` in a new process instead of probing the server. (#471)

### 2. Server on Kubernetes with Helm

- **Defaults do not render (run).** Both charts fail `helm lint`: `image.digest: Does not match pattern '^sha256:...'`, because `values.yaml` ships `digest: ""`. (#470)
- **The pod exits at start (run).** With the required values set, the chart passes only the operator token. The built image run with the chart's arguments logged `Non-loopback listener refuses startup without explicit bearer token ... flag=--api-token` and exited. No value sets the enrolment secret. (#470)
- **`ha` keeps objects per pod (run).** The rendered Deployment mounts `object-store-data` as an `emptyDir`, and the S3 values go into a `server.toml` that nothing reads. (#258, #473)
- **Plain HTTP behind a port named 8443 (run).** The Service targets 8787, which serves HTTP. (#472)
- **Probes (run).** Liveness and readiness use `GetHealth` on the API port, not `/livez` and `/readyz` on a management port. (#471)
- **Node sensor chart (run and code).** Same empty digest (#470). It never enrols (#456).

### 3. Server on a cloud with Terraform (code)

- The AWS module creates RDS with its password in Secrets Manager, plus two versioned S3 buckets. It then needs six existing Kubernetes Secrets and a local chart path. Nothing carries the database password into the DSN Secret the chart reads. The Azure and GCP modules follow the same pattern. (#479)
- The buckets reach the chart's unread `server.toml`. (#258, #473)

### 4. Server packages and boot configuration (code)

- The systemd unit runs `grdr-server --profile embedded ... --bind 127.0.0.1:8787` and reads `EnvironmentFile=-/etc/grdr-server/server.env`, which no package installs.
- On loopback with no tokens, the server generates hidden credentials (#440). Other machines cannot reach it (#472).
- The server reads no settings file. The same five paths are set in the Containerfile `ENV`, its `CMD`, the compose file and the chart's `args` and `env`. (#473)

### 5. Endpoint install on Windows, macOS and Linux (code)

- **MSI.**
  - `GRDR_INSTALL_FILE` is declared and never used. (#474)
  - The engine, uplink and proxy are registered as their own services, which the daemon also starts (#458, #408). The engine runs with `--device-id local-endpoint`.
  - The package expects `grdr-desktop.exe`, whose crate is excluded from the workspace, and `grdr-wsl.dll` (#312). It cannot build from a workspace build. (#478)
  - The name, manufacturer, folders, registry key and upgrade code are typed in, not taken from the brand manifest. The ACL'd data folder `C:\ProgramData\Guardrails\data` is not the daemon's `C:\ProgramData\grdr`. (#475)
- **pkg.**
  - The ids and the `0.1.0` version are typed into `distribution.xml`.
  - `postinstall` creates `/var/lib/guardrails` and also the server's `_grdr-server` account and folders.
  - There is no uninstaller. (#475, #476)
- **deb and rpm.**
  - The postinstall enables the units, but reads no `/etc/grdr/install.toml`. (#474)
  - The preremove scripts treat remove and purge alike and leave state, users and agent hooks behind. (#476)
- **No package is built or installed in CI.** `install-smoke` covers the User profile from cargo binaries only. (#478)

### 6. Silent, MDM and RMM installs (run and code)

- **The console's Connect page offers made-up installers (run).**
  - Version `0.4.2` everywhere, at the address `https://guardrails.internal:8443`.
  - The sha256 values are the digests of the empty string, `bar` and `foo`.
  - The `/dl/` links return the console HTML with status 200. (comment on #385)
- **The rendered MDM artefacts point at nothing (run).**
  - The Intune script writes `C:\ProgramData\Guardrails\install.toml`, which nothing reads, and embeds a placeholder token when no key is picked.
  - The Tanium script calls `grdr enroll`, which does not exist. (#385, #474)
- **There is no `grdr mdm render` (code).** MDM templates live in `connect_mdm.rs`, `deploy/packaging/windows/*.admx` and `platform/browser-ext/mdm/` (#275 for the browser part). (#474)

### 7. Enrolment of a fresh endpoint (run)

- `grdr join http://127.0.0.1:8787` failed with `GRDR-ENROL-0001 ... must use https://`, and no install shape serves HTTPS. (#472)
- The rest of the join is covered by #383, #408 and #457.

### 8. Air-gapped bundle (run)

- **The bundle holds content packs only.** `grdr airgap build` produced a 528 KB OCI layout with 168 entries. It had `packs/`, `meta/` (manifest, DSSE envelope, project root), `THIRD-PARTY-NOTICES` and `terms.txt`. There was no server binary, image, chart, endpoint package, repository tree, docs or TUF repository. (comment on #154; PR #175 in flight)
- **Verification asks for a trust anchor.** `grdr airgap verify` with none refused (`GRDR-UPD-0006`), and `--print-root` printed the fingerprint for comparison, as design 24 intends.
- **The image cannot build offline.** The server image cannot be built inside an air gap either, because of #469.

### 9. Uninstall and reinstall (code)

- There is no `grdr uninstall`, and removing a package leaves hooks in agents' settings that call `grdr-hook` after it is gone. (#476)

### 10. Health after install (run)

- `grdr doctor --profile protected --strict` with no service printed severity Info and exited 0. `grdr status` failed on the same machine with `GRDR-CLI-0005 ... daemon unreachable`.
- Doctor's JSON has only telemetry, process observation and counts. `grdr --version` is not accepted. `grdr doctor net`, quoted by the Connect page, does not exist. (#477)

## Perspectives

| Perspective | What they get today | What they need next | Issues |
|---|---|---|---|
| Enterprise | No image, a chart that crash-loops, Terraform that leaves six secrets to make by hand, MSI and MDM settings that are ignored, no package builds | An image and chart that start with one Secret; HTTPS; real readiness; silent installs that enrol; packages tested in CI; doctor as a gate | #469, #470, #471, #472, #474, #477, #478, #479 |
| Air-gapped | A bundle of content packs only; an image that cannot be built inside the gap | One bundle with server, images, charts and packages; HTTPS with a private CA; nothing calling out | #154, #469, #472 |
| Standalone developer | A CLI that runs; doctor that always says fine; uninstall that leaves hooks behind | Honest doctor; clean uninstall; `grdr --version` | #476, #477 |
| Embedded / OEM | Installers with Guardrails names, folders and ids typed in | Installers rendered from the partner's brand manifest | #475 |
| MSP | A Connect page with made-up installers; an install file nobody reads | Per-customer install files that enrol silently through RMM tools; per-customer deployment keys | #474, #385, #384 |

## Competitor comparison

Reference only: patterns to learn from, not products to integrate.

| Capability | Elastic Fleet | CrowdStrike Falcon | SentinelOne | Bitdefender GravityZone (on-prem) | Origin | Guardrails today |
|---|---|---|---|---|---|---|
| Silent install with a join credential | `elastic-agent install --url --enrollment-token` | `WindowsSensor.exe /install /quiet CID=... ProvToken=...` | `msiexec /i ... SITE_TOKEN=... /q` | Packages built per role in the console | `msiexec /i ... /quiet PROVISIONING_JWT=...` | MSI property declared and unused (#474) |
| Private CA for the server | `--certificate-authorities` on enrolment | Not applicable (vendor cloud) | Not applicable | Appliance certificate | Not applicable | No TLS on the server (#472) |
| Install verification | Agent health in Fleet | `sc query csagent`, host appears in console | Device appears in console | Endpoint status in Control Center | "Verify installation" page with tray diagnostics | Doctor exits 0 with no service (#477) |
| Uninstall protection | Tamper protection for Defend | Per-host or bulk maintenance token | Passphrase per agent | Uninstall password | Not checked | Designed, not built (#476) |
| Air-gapped | Self-hosted package and artifact registries, `xpack.fleet.isAirGapped` | Not offered | Not checked | Relay role serves updates to isolated networks; full kit for offline endpoints | Not offered | Content packs only (#154) |
| Installer digests on the download page | Published per release | Not checked | Not checked | Not checked | SHA256 shown per package | Made-up digests (#385) |

Sources:
- Elastic: https://www.elastic.co/docs/reference/fleet/agent-command-reference, https://www.elastic.co/docs/reference/fleet/secure-connections, https://www.elastic.co/docs/reference/fleet/air-gapped
- CrowdStrike: https://developer.crowdstrike.com/falcon-sensor/scripts/powershell/install/, https://github.com/CrowdStrike/falcon-scripts/blob/main/powershell/install/README.md
- SentinelOne (third-party guides; vendor docs need a login): https://www.hexnode.com/mobile-device-management/help/how-to-install-sentinelone-agent-on-windows-devices/, https://help.pdq.com/hc/en-us/articles/24937015950619-How-to-install-the-SentinelOne-agent-from-PDQ-Deploy
- Bitdefender: https://www.bitdefender.com/business/support/en/77212-157497-install-security-agents---standard-procedure.html, https://www.bitdefender.com/business/support/en/77212-376333-gravityzone-communication-ports.html
- Origin: https://docs.originhq.com/getting-started/agent-overview, https://docs.originhq.com/getting-started/windows-installation, https://docs.originhq.com/getting-started/installers, https://docs.originhq.com/getting-started/provisioning-tokens

Caveats:
- The SentinelOne details come from MDM and RMM vendors' guides.
- Bitdefender's relay and full-kit details partly come from older installation guides.
- Origin's uninstall protection was not found in its public pages.

What to take from each, as patterns rather than integrations:
- **Every vendor:** one install-time credential property is the whole silent install (#474).
- **Elastic:** private CA trust on enrolment (#472), and a self-hosted registry layout for air gaps (#154).
- **CrowdStrike:** per-host and bulk maintenance tokens for protected uninstall (#476).
- **Origin:** a verify-install page and a published digest per installer (#477, #385).
- **Bitdefender:** a relay that serves updates inside an isolated network, which is the role design 24 gives the server's `content` target (#154).

## Findings

Severity:
- **Critical:** an install shape does not work at all.
- **High:** an install works only with manual steps the design removes, or failures go unseen.
- **Medium:** duplicated sources, missing customer controls, or untested shapes.

| # | Severity | Perspective | Finding | Issue |
|---|---|---|---|---|
| 1 | Critical | All | The server image does not build from a clean checkout; no CI builds it or runs compose | #469 |
| 2 | Critical | All | The server serves only plain HTTP on loopback; `grdr join` requires HTTPS, so no machine can enrol; no `grdr server init` | #472 |
| 3 | Critical | Enterprise | The Helm charts fail lint with defaults; the server pod exits at start (no console secret) and has no enrolment secret | #470 |
| 4 | High | Enterprise, MSP | Silent and MDM installs carry no settings: the install file and MSI property are read by nothing | #474 |
| 5 | High | All | `grdr doctor` checks no service, enrolment, server or hooks and exits 0; no `grdr --version` | #477 |
| 6 | High | All | No real liveness or readiness: health URLs return the console page; compose checks a separate process | #471 |
| 7 | High | All | No `grdr uninstall`; package removal leaves agent hooks, state and accounts; macOS has no uninstaller | #476 |
| 8 | High | All | No MSI, pkg, deb or rpm is built or installed by CI; the MSI references programs the build does not produce | #478 |
| 9 | Medium | Enterprise | Boot settings in five places; the chart's `server.toml` and the package's `server.env` are never read | #473 |
| 10 | Medium | OEM | Installer names, ids, folders and versions are typed in, not rendered from the brand manifest; the MSI protects a folder the daemon does not use | #475 |
| 11 | Medium | Enterprise | Terraform modules leave six secrets to make by hand and point at a local chart; their buckets are unused | #479 |

Existing issues extended rather than duplicated:
- #385: run evidence for the made-up installer versions, digests and links, the placeholder token, `grdr enroll` and `grdr doctor net`.
- #154: what `grdr airgap build` on main puts in the bundle; PR #175 will change it.
- #258: `ha` objects in a per-pod `emptyDir`; the S3 values from the chart and Terraform are unread.
- #291: the keystore fails in every container start, so container installs need a back end chosen by configuration.
- #440: non-loopback installs need three hand-made secrets; #472 and #470 cover generating and mapping them.

In-flight work that will change this flow:
- **PR #175 (air-gap):** bundles, mirrors and import. It does not change the server image build or TLS.
- **#408 (packaged uplink):** starts the uplink from the enrolment record; #474 relies on it.
- **PR #183 (Linux sensor):** the node image contents.
- **PR #168 (release):** adds Containerfile checks and `helm package`, but no image or package build.

Suggested order:
1. #469, so a server exists, then #472 and #470, so it can be reached and run on Kubernetes.
2. #474 with #383 and #408, so machines enrol from a silent install.
3. #471 and #477, so both sides can be checked.
4. #478 and #476, so every package is tested and removable.
5. Then #473, #475 and #479.

## Hard-coded behaviour, duplicated sources of truth and coupled designs

Each finding issue carries an "Axiomatic design" section with its functional requirements, design parameters and design matrix. The cross-cutting cases:

**Hard-coded or compile-time-only behaviour that should be data on a general mechanism**

| What | Where | Should be | Issue |
|---|---|---|---|
| Product name, manufacturer, upgrade code, folders, registry key, service display names | `deploy/packaging/wix/Package.wxs` | Rendered from `brand.toml` and the path table | #475 |
| `com.guardrailshq` ids and version `0.1.0` | `deploy/packaging/macos-pkg/distribution.xml`, `launchd/*.plist` | Rendered from `brand.toml` and the release version | #475 |
| `/var/lib/guardrails` and `/run/guardrails` | deb, rpm and pkg scripts | The daemon's resolved folders | #475, #457 |
| `--device-id local-endpoint` | WiX engine service arguments | Derived by the daemon | #458 |
| Installer versions, digests, `/dl/` links and the server address | `programs/grdr-server/src/store/connect_mdm.rs` | The release manifest and the server's configured origin | #385 |
| `image.digest: ""` | both charts' `values.yaml` | Stamped from the release manifest | #470 |
| Bind addresses and paths repeated per shape | Containerfile `ENV` and `CMD`, compose, chart, systemd unit | Boot configuration schema defaults | #473 |

**Duplicated sources of truth**
- **Boot settings:** the chart ConfigMap, chart `args`, chart `env`, Containerfile `ENV`, Containerfile `CMD`, compose `environment` and the systemd `ExecStart` (#473).
- **Install identity:** `brand.toml` `[os_identity]` against the hand-typed values in WiX, pkg, launchd and nfpm (#475).
- **Install settings formats:** design 24's `install.toml`, the Intune staging script, the Jamf payload, the Hexnode JSON and the Linux enrolment TOML in `connect_mdm.rs`, each a different shape (#474).
- **Service launchers on Windows:** WiX services and the daemon's own child processes (#458).
- **Health:** `GetHealth`, the compose preflight check and the probes the design names (#471).
- **Image build inputs:** the Containerfile copy steps, `.dockerignore` and the crates' embedded paths (#469).

**Coupled designs**
- **TLS and secrets:** the server's reachability is coupled to an external proxy the product does not provide or configure (#472).
- **Join and the install path:** enrolment is coupled to a manual per-machine command, because the install file has no reader (#474).
- **Uninstall and agent settings:** removing the package is coupled to leaving agent settings broken, because the hook restore lives only in a separate per-agent command (#476).

### Out of scope, noted for other audits

- Upgrades, rings and rollback of server, endpoint and content belong to the update audit (#214).
- First-run choices and onboarding screens belong to the onboarding audit (#213).
- Sign-in and roles after install belong to the identity audit (#220): #143, #440, #442.
- Check-in signing and telemetry after enrolment belong to the propagation audit (#219).
