# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Linux .deb and .rpm lifecycle smoke inside systemd containers."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import tempfile
import time
from typing import Any

from smoke_common import _run

# The container runs this file's source, so it checks the payload exactly as the host runners do.
DOCTOR_PAYLOAD_SOURCE = (Path(__file__).resolve().parent / "doctor_payload.py").read_text("utf-8")

DEBIAN_IMAGE = "docker.io/library/debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e"
UBUNTU_IMAGE = "docker.io/library/ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"
ROCKY_IMAGE = "quay.io/rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4"

DISTRO_SPECS: dict[str, dict[str, str]] = {
    "debian": {
        "base": DEBIAN_IMAGE,
        "kind": "deb",
        "setup": (
            "DEBIAN_FRONTEND=noninteractive apt-get update "
            "&& DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "
            "systemd systemd-sysv dbus procps python3 bubblewrap socat ca-certificates "
            "&& rm -rf /var/lib/apt/lists/*"
        ),
    },
    "ubuntu": {
        "base": UBUNTU_IMAGE,
        "kind": "deb",
        "setup": (
            "DEBIAN_FRONTEND=noninteractive apt-get update "
            "&& DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "
            "systemd systemd-sysv dbus procps python3 bubblewrap socat ca-certificates "
            "&& rm -rf /var/lib/apt/lists/*"
        ),
    },
    "rocky": {
        "base": ROCKY_IMAGE,
        "kind": "rpm",
        "setup": (
            "dnf -y install systemd dbus procps-ng python3 ca-certificates "
            "&& dnf clean all"
        ),
    },
}


def _linux_smoke_script(meta: dict[str, Any], kind: str, v_old: str, v_new: str) -> str:
    ns = meta["namespace"]
    linux_u = meta["uninstall"]["linux"]
    units = " ".join(linux_u["units"])
    state_dirs = " ".join(linux_u["state_dirs"])
    users = " ".join(linux_u["users"])
    daemon_unit = f"{meta['linux_unit_prefix']}-daemon.service"
    engine_bin = "grdr-engine"
    daemon_bin = "grdr-daemon"
    old_pkg = f"/work/old.{kind}"
    new_pkg = f"/work/new.{kind}"

    if kind == "deb":
        install_old = f"DEBIAN_FRONTEND=noninteractive apt-get install -y {old_pkg}"
        upgrade_new = f"DEBIAN_FRONTEND=noninteractive apt-get install -y {new_pkg}"
        query_ver = f"dpkg-query -W -f='${{Version}}' {ns}"
        remove_and_purge = (
            f"DEBIAN_FRONTEND=noninteractive apt-get remove -y {ns} && "
            f"! systemctl is-active --quiet {daemon_unit} && "
            f"DEBIAN_FRONTEND=noninteractive dpkg --purge {ns}"
        )
    else:
        install_old = f"dnf install -y --disablerepo='*' {old_pkg} || rpm -ivh {old_pkg}"
        upgrade_new = f"rpm -Uvh {new_pkg}"
        query_ver = f"rpm -q --qf '%{{VERSION}}' {ns}"
        remove_and_purge = f"rpm -e {ns}"

    return f"""#!/usr/bin/env bash
set -euo pipefail

wait_daemon_and_engine() {{
  local deadline=$((SECONDS + 30))
  while [ $SECONDS -lt $deadline ]; do
    if systemctl is-active --quiet {daemon_unit} && pgrep -x {daemon_bin} >/dev/null && pgrep -x {engine_bin} >/dev/null; then
      return 0
    fi
    sleep 1
  done
  systemctl status {daemon_unit} --no-pager || true
  journalctl -u {daemon_unit} -n 50 --no-pager || true
  echo "smoke: {daemon_unit} or {engine_bin} did not become active in time" >&2
  return 1
}}

check_doctor_protected() {{
  /usr/bin/{ns} doctor --profile protected --plain
  local doc_json
  doc_json="$(/usr/bin/{ns} doctor --profile protected --json)"
  python3 - "$doc_json" <<'PY'
{DOCTOR_PAYLOAD_SOURCE}
PY
}}

{install_old}
installed_v0="$({query_ver})"
echo "fresh version: $installed_v0"
test "$installed_v0" = "{v_old}"
wait_daemon_and_engine
for u in {units}; do
  systemctl is-active --quiet "$u"
done
check_doctor_protected

{upgrade_new}
installed_v1="$({query_ver})"
echo "upgraded version: $installed_v1"
test "$installed_v1" = "{v_new}"
wait_daemon_and_engine

old_pid="$(systemctl show -p MainPID --value {daemon_unit})"
test "$old_pid" -gt 0
systemctl restart {daemon_unit}
wait_daemon_and_engine
new_pid="$(systemctl show -p MainPID --value {daemon_unit})"
test "$new_pid" -gt 0
test "$new_pid" != "$old_pid"
check_doctor_protected

{remove_and_purge}
for u in {units}; do
  if systemctl is-active --quiet "$u"; then
    echo "unit $u still active after purge" >&2
    exit 1
  fi
done
if pgrep -x {daemon_bin} >/dev/null || pgrep -x {engine_bin} >/dev/null; then
  echo "daemon or engine process survived removal" >&2
  exit 1
fi
for d in {state_dirs} /usr/bin/{ns} /usr/bin/{daemon_bin} /usr/libexec/{ns}/{engine_bin}; do
  if [ -e "$d" ]; then
    echo "residue path still present after purge: $d" >&2
    exit 1
  fi
done
for acc in {users}; do
  if getent passwd "$acc" >/dev/null 2>&1; then
    echo "system account still present after purge: $acc" >&2
    exit 1
  fi
done
echo "smoke PASS"
"""


def _wait_systemd_container(container: str, timeout_s: int = 60) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        proc = _run(
            ["docker", "exec", container, "systemctl", "is-system-running"],
            check=False,
            timeout=15,
        )
        state = proc.stdout.strip()
        if state in ("running", "degraded"):
            return
        time.sleep(1)
    logs = _run(["docker", "logs", container], check=False, timeout=15).stdout
    raise RuntimeError(f"systemd container {container} not ready within {timeout_s}s: {logs[-1000:]}")


def run_linux_container_smoke(
    distro: str,
    pkg_old: Path,
    pkg_new: Path,
    v_old: str,
    v_new: str,
    meta: dict[str, Any],
) -> dict[str, Any]:
    spec = DISTRO_SPECS[distro]
    kind = spec["kind"]
    tag = f"grdr-smoke-{distro}:{os.getpid()}"
    container = f"grdr-smoke-{distro}-{os.getpid()}"
    with tempfile.TemporaryDirectory(prefix=f"grdr-docker-{distro}-") as tmp:
        tmp_path = Path(tmp)
        containerfile = tmp_path / "Containerfile"
        containerfile.write_text(
            "\n".join(
                [
                    f"FROM {spec['base']}",
                    "ENV container=docker",
                    f"RUN {spec['setup']}",
                    "STOPSIGNAL SIGRTMIN+3",
                    'CMD ["/sbin/init"]',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        work_dir = tmp_path / "work"
        work_dir.mkdir()
        shutil.copy2(pkg_old, work_dir / f"old.{kind}")
        shutil.copy2(pkg_new, work_dir / f"new.{kind}")
        smoke_sh = work_dir / "run.sh"
        smoke_sh.write_text(_linux_smoke_script(meta, kind, v_old, v_new), encoding="utf-8", newline="\n")
        if os.name != "nt":
            os.chmod(smoke_sh, 0o755)

        _run(["docker", "build", "-f", str(containerfile), "-t", tag, str(tmp_path)], timeout=600)
        try:
            _run(
                [
                    "docker",
                    "run",
                    "-d",
                    "--name",
                    container,
                    "--privileged",
                    "--cgroupns=host",
                    "-v",
                    "/sys/fs/cgroup:/sys/fs/cgroup:rw",
                    "-v",
                    f"{work_dir}:/work:ro",
                    tag,
                ],
                timeout=120,
            )
            _wait_systemd_container(container)
            _run(["docker", "exec", container, "bash", "/work/run.sh"], timeout=300)
        finally:
            _run(["docker", "rm", "-f", container], check=False, timeout=30)
            _run(["docker", "rmi", "-f", tag], check=False, timeout=30)

    return {
        "target": f"linux-{distro}-{kind}",
        "package_new": pkg_new.name,
        "version_old": v_old,
        "version_new": v_new,
        "status": "pass",
        "checks": [
            "fresh-install",
            "service-and-engine-running",
            "doctor-protected",
            "version-bump-reinstall",
            "service-restart",
            "remove-and-purge",
        ],
    }
