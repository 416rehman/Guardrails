# packaging

The inputs for building installers and service definitions for the endpoint software and the server.

## Who uses it

Release engineers, and IT teams who want to see exactly what an installer puts on a machine.

## What is here

| Folder | What it holds |
| --- | --- |
| `deb`, `rpm` | `nfpm` package definitions and install and remove scripts for the endpoint (`nfpm.yaml`) and the server (`nfpm-server.yaml`) on Debian and RPM-based Linux |
| `systemd` | Service and socket units (the `.socket` files are generated from the `.in` templates; paths come from the endpoint resolver): `grdr-daemon.service`, the `grdr-decide.socket` and `grdr-local.socket` sockets, and `grdr-server.service` |
| `launchd` | macOS launch daemons and agent (the daemon plist is generated from its `.in` template; socket paths come from the endpoint resolver): `com.guardrailshq.grdr.daemon`, `.agent` and `.server` |
| `macos-pkg` | The macOS installer: distribution file, entitlements, install scripts and device-management profiles (`mobileconfig`) |
| `wix` | The Windows installer (MSI) project |
| `windows` | Group Policy templates (`guardrails.admx` and the English language file) and a service definition file |

The packages put the programs in standard locations and install the service units; the server packages run it under a dedicated service account. Their definitions are checked by `deploy/qa/test_deploy_manifests.py`.

## Use it

The package definitions take their inputs from environment variables, for example `GRDR_VERSION` and `GRDR_BIN_DIR` for a Debian package:

```sh
GRDR_VERSION=<version> GRDR_BIN_DIR=target/release NFPM_ARCH=amd64 nfpm package -f deploy/packaging/deb/nfpm.yaml -p deb
```

All endpoint packages bundle or expect the release ceremony TUF root (`deploy/release/tuf/1.root.json`) installed as `project-root.json` (`/etc/grdr/project-root.json` on deb/rpm, `C:\ProgramData\<Brand>\project-root.json` on Windows MSI, and `/Library/Application Support/grdr/project-root.json` when staging the macOS `.pkg` root).

This needs [`nfpm`](https://nfpm.goreleaser.com/) and built release binaries.

## Limits

- Signed macOS and Windows installers need your own Apple Developer and Authenticode signing identities. See [`platform/macos`](../../platform/macos/) and [`platform/windows`](../../platform/windows/).
- Installing in production uses the signed packages from a release, not a local build.

## Related

- [`../release`](../release/): how releases are signed and published.
- [`../qa`](../qa/): the lab scripts that install these packages.
