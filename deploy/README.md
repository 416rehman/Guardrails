# deploy

Everything for running Guardrails somewhere other than your own build tree: container images, Compose files, Helm charts, Terraform modules, operating-system installers, the release and update settings, and the lab scripts that test them.

## Who uses it

Operators who install the server or the endpoint software, and release engineers.

## What is here

| Folder | What it holds |
| --- | --- |
| [`docker`](docker/) | Container build files for the server, the Kubernetes node sensor and an optional PKCS#11 helper |
| [`compose`](compose/) | Docker Compose files: a single-node `embedded` server and an `ha` evaluation set with one server replica |
| [`helm`](helm/) | Helm charts for the server and for the node sensor |
| [`terraform`](terraform/) | Terraform modules that prepare the database, storage, keys and identity on AWS, Azure and Google Cloud, and install the server chart |
| [`packaging`](packaging/) | Installer inputs: Debian and RPM packages, systemd units, macOS installer and launchd files, and the Windows installer and group policy templates |
| [`release`](release/) | Release automation settings, the distribution registry (where releases and update metadata live) and the release manifest schema |
| [`qa`](qa/) | Scripts that exercise the installers and the server in a lab: containers, virtual machines and an air-gap check |
| [`ci`](ci/) | Settings for the dynamic web security scan in CI |
| [`observability`](observability/) | Prometheus service-level objective recording and alert rules |
| [`ops`](ops/) | Runbooks for the hosted service only, never published |
| [`smoke.toml`](smoke.toml) | The install smoke-test matrix: Linux, macOS and Windows runners with build, install, choose and uninstall steps |

## Use it

Check the deployment files without installing anything:

```sh
node scripts/verify-deploy-artifacts.mjs
```

It needs Python 3, Docker (for `docker compose config`) and Helm on your path, and reports a missing tool as an error. It checks the Compose files, packaging files and Helm charts (lint and render, including cases that must fail) and the release schema.

For how to choose a server profile, see [Server profiles](../resources/docs/content/guides/server-profiles.md).

## Related

- [`programs/grdr-server`](../programs/grdr-server/): the server these files deploy.
- [`scripts/`](../scripts/): the checks for this folder.
