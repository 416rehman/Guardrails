# packaging

The inputs for building installers and service definitions for the endpoint software and the server.

## Who uses it

Release engineers, and IT teams who want to see exactly what an installer puts on a machine.

## What is here

| Folder | What it holds |
| --- | --- |
| `deb`, `rpm` | `nfpm` package definitions and install and remove scripts for the endpoint (`nfpm.yaml`) and the server (`nfpm-server.yaml`) on Debian and RPM-based Linux |
| `homebrew` | Homebrew formula template (`grdr.rb.in`) rendered from the signed release manifest for macOS User-profile installs and `brew services` |
| `systemd` | Service and socket units (`.socket` units and `systemd/user/grdr-daemon.service` are generated from `.in` templates): `grdr-daemon.service`, the `grdr-decide.socket` and `grdr-local.socket` sockets, and `grdr-server.service` |
| `user-install` | POSIX `sh` installer template (`install.sh.in`) rendered at release time from `brand.toml`, `dist.toml`, and `release-manifest.json` |
| `launchd` | macOS launch daemons and agent (the daemon plist is generated from its `.in` template; socket paths come from the endpoint resolver): `com.guardrailshq.grdr.daemon`, `.agent` and `.server` |
| `macos-pkg` | The macOS installer: distribution file, entitlements, install scripts and device-management profiles (`mobileconfig`) |
| `wix` | The Windows installer (MSI) project, its generator for the service definitions, and `build-wsl-guest.mjs`, which builds the Linux guest helper the MSI carries |
| `msix` | The per-user Windows package: the package manifest and App Installer templates and the list of programs it carries (see its README) |
| `windows` | Group Policy templates (`guardrails.admx` and the English language file) and a service definition file |

The packages put the programs in standard locations and install the service units; the server packages run it under a dedicated service account. Their definitions are checked by `deploy/qa/test_deploy_manifests.py`.

## Silent installs

Every endpoint package reads one install settings file ([`contracts/install.schema.json`](../../contracts/install.schema.json), schema `grdr.install.v1alpha1`) and, once the service runs, applies it with `grdr install apply`: the file's settings are kept for the endpoint programs and the machine joins the server it names, with no per-machine step. No secret is ever an argument or part of the file; the file names an enrolment file or key file, and those are deleted once the join is accepted.

| Package | Where the file goes | Applied by |
| --- | --- | --- |
| MSI | `msiexec /i <msi> /qn GRDR_INSTALL_FILE=<path>` | a deferred step after the services start; a bad file never rolls the install back |
| deb, rpm | `/etc/grdr/install.toml`, or `GRDR_INSTALL_FILE=<path>` for the install command | the package's post-install script |
| macOS pkg | `/Library/Application Support/grdr/install.toml` | the package's post-install script |

`[install] start = false` installs the service without starting it, so nothing is applied until it starts. Installing again with the same file changes nothing. A file that cannot be applied leaves the machine standalone, and `grdr doctor` shows the coded error.

## Use it

The package definitions take their inputs from environment variables, for example `GRDR_VERSION` and `GRDR_BIN_DIR` for a Debian package:

```sh
GRDR_VERSION=<version> GRDR_BIN_DIR=target/release NFPM_ARCH=amd64 nfpm package -f deploy/packaging/deb/nfpm.yaml -p deb
```

To stage installer inputs from `deploy/release/components.toml` (verifying architecture and failing on any missing binary) and build `.deb`, `.rpm`, `.msi`, or `.pkg` packages deterministically, use [`package_tools.py`](package_tools.py).

All endpoint packages bundle or expect the release ceremony TUF root (`deploy/release/tuf/1.root.json`) installed as `project-root.json` (`/etc/grdr/project-root.json` on deb/rpm, `C:\ProgramData\<Brand>\project-root.json` on Windows MSI, and `/Library/Application Support/grdr/project-root.json` when staging the macOS `.pkg` root).

On macOS the local management socket is `0660` and belongs to the `admin` group (gid 80), so only administrators and root reach it; on Linux it belongs to the `grdr` group. The decide socket stays peer-authenticated and open to every local account.

This needs [`nfpm`](https://nfpm.goreleaser.com/) (pinned in `security/supply-chain/build-tools.toml`) and built release binaries.

## Linux user install

Verify the release installer before running it (no `root` required):

```sh
RELEASE_TAG=grdr-v<version>
BASE_URL="https://github.com/416rehman/Guardrails/releases/download/${RELEASE_TAG}"

curl -fsSLO "${BASE_URL}/install.sh"
curl -fsSLO "${BASE_URL}/install.sh.sigstore.json"

cosign verify-blob \
  --bundle install.sh.sigstore.json \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "^https://github\\.com/416rehman/Guardrails/\\.github/workflows/release\\.yml@refs/heads/main$" \
  install.sh

sh install.sh
```

One-line form for users who accept unverified fetch-and-run risk (the script still checks archive SHA-256 and `grdr verify-artefact` offline before unpacking into place):

```sh
curl -fsSL "https://github.com/416rehman/Guardrails/releases/download/grdr-v<version>/install.sh" | sh
```

To remove the user install and restore agent settings first:

```sh
sh install.sh --uninstall
```

## Limits

- Signed macOS and Windows installers need your own Apple Developer and Authenticode signing identities. See [`platform/macos`](../../platform/macos/) and [`platform/windows`](../../platform/windows/).
- Installing in production uses the signed packages from a release, not a local build.

## Related

- [`../release`](../release/): how releases are signed and published.
- [`../qa`](../qa/): the lab scripts that install these packages.
