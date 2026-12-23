# qa

Scripts that test the real binaries and installers outside the unit-test suite: in containers, in virtual machines and on CI runners.

## Who uses it

Contributors and release engineers. The GitHub workflows `lab.yml` and `install-smoke.yml` run several of these.

## What is here

- `run_slice0_lab.py` and `jobs/e2e-slice0.toml`: the first end-to-end check on Linux, macOS and Windows. It builds the real binaries, installs the hook, confirms risky actions are blocked, sends data to an embedded server and restores the agent's settings byte for byte. `jobs/selftest.toml` and `jobs/selftest-fail.toml` check the lab runner itself (tool versions, and a job that must fail).
- `run-slice0-e2e.sh`, `Dockerfile`, `Dockerfile.dockerignore` and `docker-compose.yml`: the same check inside containers (a server container and an endpoint container; the `Dockerfile` also has a browser test stage).
- `helm-install.sh`: installs the server chart into a kind cluster with one Secret and a hostname, and waits for the pod to become Ready. The `helm-install` workflow runs it.
- `run-airgap-s31.sh` and `airgap-s31-netns.sh`: run the air-gap conformance test, check that isolated mode refuses destinations outside its allow-list, build a signed air-gap bundle and verify it offline, then build a multi-blob OCI bundle and, inside a network namespace (made with `sudo unshare -n`) with no external route, verify it, import it, stage its registry content, run the S-31 suite and confirm a tampered copy is refused with nothing written. `GRDR_REQUIRE_NETNS=1` turns a missing namespace into a failure; the `airgap-s31` job of `verify.yml` sets it.
- `smoke_cell.py`: the build, install, choose and uninstall steps for the matrix in [`../smoke.toml`](../smoke.toml).
- `linux_user_install.py` and `containers/systemd-*.Containerfile`: container verification of the signed Linux user install script (`ubuntu-26.04`, `debian-13`, `fedora`) covering install, `systemd --user` activation, `grdr status`, upgrade re-run, `--uninstall` restoration, tampered archive/bundle rejection, and root refusal.
- `dast_start.py`: builds the web apps and the server and starts an embedded server for the security scan configured in [`../ci`](../ci/).
- `msix_hook_latency.py`: installs the per-user MSIX bundle for the current user and times `grdr-hook` started through its alias against the Windows hook latency budget in `contracts/limits.toml` (run by the release workflow; `test_msix_hook_latency.py` tests it).
- `test_deploy_manifests.py`: unit tests for the packaging, container and Helm files.
- `test_helm_server_chart.py`: renders the server chart and checks that its defaults lint, that one Secret carries every credential the server reads, and the cases that must not render.
- `vm/`: scripts for virtual machines: `vmware-e2e.ps1` (Windows 11, Ubuntu, Rocky and an EDR (endpoint detection and response) test machine, with a snapshot to roll back to), `wsl-e2e.ps1`, `linux-guest-e2e.sh` and `win-guest-e2e.ps1`, and `win-msix-guest-e2e.ps1` (installs the per-user MSIX in a Windows 11 guest and checks its aliases, install report, daemon start, workers and agent settings location).

## Use it

```sh
python3 -I -B deploy/qa/run_slice0_lab.py
python3 -m unittest deploy/qa/test_deploy_manifests.py
```

The end-to-end script builds the workspace, so it takes a while and needs a Rust toolchain and Python 3.11 or newer (for `tomllib`). The virtual machine scripts need VMware Workstation or WSL (Windows Subsystem for Linux) and prepared guest images.

## Related

- [`../packaging`](../packaging/), [`../compose`](../compose/): what these scripts exercise.
