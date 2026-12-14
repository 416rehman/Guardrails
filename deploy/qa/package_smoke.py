# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Protected-profile installer lifecycle smoke runner (.deb, .rpm, .msi, .pkg)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]
_RELEASE_DIR = _ROOT / "deploy" / "release"
if str(_RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(_RELEASE_DIR))

from component_tools import load_brand_contract  # noqa: E402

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


def _load_meta() -> dict[str, Any]:
    brand = load_brand_contract(_ROOT)
    uninstall = tomllib.loads((_ROOT / "deploy" / "packaging" / "uninstall.toml").read_text("utf-8"))
    ns = str(brand["identity"]["namespace"])
    os_ident = brand["os_identity"]
    return {
        "namespace": ns,
        "product_name": str(brand["identity"]["product_name"]),
        "windows_service": str(os_ident["windows_daemon_service"]),
        "windows_data_dir": str(os_ident["windows_data_dir"]),
        "macos_daemon_label": str(os_ident["macos_daemon_label"]),
        "macos_agent_label": str(os_ident["macos_agent_label"]),
        "linux_unit_prefix": str(os_ident["linux_systemd_unit_prefix"]),
        "uninstall": uninstall,
    }


def _run(
    cmd: list[str],
    *,
    check: bool = True,
    timeout: int = 300,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        cwd=cwd,
        env=env,
    )
    if check and proc.returncode != 0:
        parts = [p.strip() for p in (proc.stdout, proc.stderr) if p and p.strip()]
        detail = "\n".join(parts)
        raise RuntimeError(f"command {cmd!r} failed ({proc.returncode}): {detail}")
    return proc


def _read_msi_log(log_path: Path) -> str:
    if not log_path.is_file():
        return ""
    raw = log_path.read_bytes()
    encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in raw[:128] else "utf-8"
    text = raw.decode(encoding, errors="replace").replace("\x00", "")
    lines = text.splitlines()
    err_idx = next((i for i, ln in enumerate(lines) if "Return value 3" in ln or "Error " in ln), None)
    if err_idx is not None:
        lo = max(0, err_idx - 25)
        hi = min(len(lines), err_idx + 12)
        excerpt = "\n".join(lines[lo:hi])
        return f"{excerpt}\n---\n" + "\n".join(lines[-40:])
    return "\n".join(lines[-80:])


def _install_macos_pkg(pkg: Path) -> None:
    cmd = ["sudo", "installer", "-verboseR", "-pkg", str(pkg), "-target", "/"]
    proc = _run(cmd, check=False, timeout=300)
    if proc.returncode == 0:
        return
    parts = [p.strip() for p in (proc.stdout, proc.stderr) if p and p.strip()]
    for extra in (Path("/var/log/install.log"), Path("/Library/Logs/grdr/daemon.log")):
        if extra.is_file():
            try:
                tail = "\n".join(extra.read_text("utf-8", errors="replace").splitlines()[-50:])
            except OSError:
                continue
            if tail:
                parts.append(f"=== tail {extra} ===\n{tail}")
    raise RuntimeError(f"command {cmd!r} failed ({proc.returncode}):\n" + "\n".join(parts))


def _check_doctor_payload(raw_json: str, expected_profile: str = "protected") -> dict[str, Any]:
    doc = json.loads(raw_json)
    data = doc.get("data", doc)
    verdict = str(data.get("verdict", ""))
    if verdict not in ("ready", "degraded"):
        raise AssertionError(f"unexpected doctor verdict {verdict!r}: {raw_json}")
    sections = {str(sec.get("id")): sec for sec in data.get("sections", [])}
    for req_sec in ("service", "profile"):
        state = sections.get(req_sec, {}).get("state")
        if state != "pass":
            raise AssertionError(f"doctor section {req_sec!r} expected 'pass', got {state!r}: {sections.get(req_sec)}")
    if sections.get("profile", {}).get("details", {}).get("detected_profile") != expected_profile:
        raise AssertionError(f"doctor detected_profile != {expected_profile!r}: {sections.get('profile')}")
    daemon_sec = sections.get("daemon", {})
    if daemon_sec.get("state") not in ("pass", "advisory"):
        raise AssertionError(f"doctor daemon section failed: {daemon_sec}")
    details = daemon_sec.get("details", {})
    if details.get("kind") != "reachable" or details.get("engine") != "running":
        raise AssertionError(f"doctor daemon details unexpected: {details}")
    return data


def _isolated_doctor_env(clean_home: Path) -> dict[str, str]:
    """Build an environment whose user-home directories do not leak repo or runner agent configs."""
    clean_home.mkdir(parents=True, exist_ok=True)
    appdata = clean_home / "appdata"
    local_appdata = clean_home / "localappdata"
    xdg_config = clean_home / "xdg-config"
    xdg_data = clean_home / "xdg-data"
    for path in (appdata, local_appdata, xdg_config, xdg_data):
        path.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update({
        "HOME": str(clean_home),
        "USERPROFILE": str(clean_home),
        "APPDATA": str(appdata),
        "LOCALAPPDATA": str(local_appdata),
        "XDG_CONFIG_HOME": str(xdg_config),
        "XDG_DATA_HOME": str(xdg_data),
    })
    return env


def _tail_file_lines(path: Path, max_lines: int = 50) -> str:
    if not path.is_file():
        return ""
    try:
        lines = path.read_text("utf-8", errors="replace").splitlines()
    except OSError as exc:
        return f"=== {path} unreadable: {exc} ==="
    tail = "\n".join(lines[-max_lines:])
    return f"=== tail {path} ===\n{tail}" if tail else ""


def _macos_pkg_diagnostics(daemon_label: str) -> str:
    parts: list[str] = []
    proc = _run(["sudo", "launchctl", "print", f"system/{daemon_label}"], check=False, timeout=15)
    launchctl_out = "\n".join(p.strip() for p in (proc.stdout, proc.stderr) if p and p.strip())
    if launchctl_out:
        parts.append(f"=== launchctl print system/{daemon_label} (rc={proc.returncode}) ===\n{launchctl_out}")
    pgrep = _run(["pgrep", "-fl", "grdr"], check=False, timeout=10)
    pgrep_out = "\n".join(p.strip() for p in (pgrep.stdout, pgrep.stderr) if p and p.strip())
    if pgrep_out:
        parts.append(f"=== pgrep -fl grdr (rc={pgrep.returncode}) ===\n{pgrep_out}")
    for log_path in (Path("/Library/Logs/grdr/daemon.log"), Path("/Library/Logs/grdr/daemon.err.log")):
        chunk = _tail_file_lines(log_path)
        if chunk:
            parts.append(chunk)
    return "\n".join(parts)


def _windows_msi_diagnostics(svc: str, data_dir: Path) -> str:
    parts: list[str] = []
    proc = _run(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-CimInstance Win32_Service -Filter \"Name LIKE 'grdr%'\" | "
            "Select-Object Name,State,StartMode,ProcessId,ExitCode | Format-Table -AutoSize | Out-String",
        ],
        check=False,
        timeout=15,
    )
    svc_out = "\n".join(p.strip() for p in (proc.stdout, proc.stderr) if p and p.strip())
    if svc_out:
        parts.append(f"=== Win32_Service ({svc}) ===\n{svc_out}")
    for log_path in sorted(data_dir.glob("**/*.log"))[:4]:
        chunk = _tail_file_lines(log_path)
        if chunk:
            parts.append(chunk)
    return "\n".join(parts)


def _run_doctor_protected(
    grdr_bin: Path,
    work_dir: Path,
    expected_profile: str = "protected",
) -> dict[str, Any]:
    clean_home = work_dir / "doctor-home"
    env = _isolated_doctor_env(clean_home)
    _run(
        [str(grdr_bin), "doctor", "--profile", expected_profile, "--plain"],
        cwd=clean_home,
        env=env,
    )
    doc = _run(
        [str(grdr_bin), "doctor", "--profile", expected_profile, "--json"],
        cwd=clean_home,
        env=env,
    ).stdout
    return _check_doctor_payload(doc, expected_profile)


def _wait_doctor_protected(
    grdr_bin: Path,
    work_dir: Path,
    expected_profile: str = "protected",
    timeout_s: float = 30.0,
    diagnostic_fn: Any = None,
    doctor_fn: Any = _run_doctor_protected,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while True:
        try:
            return doctor_fn(grdr_bin, work_dir, expected_profile)
        except (RuntimeError, AssertionError, json.JSONDecodeError) as exc:
            last_err = exc
        if time.monotonic() >= deadline:
            diag = diagnostic_fn() if diagnostic_fn is not None else ""
            if diag:
                raise RuntimeError(f"{last_err}\n{diag}") from last_err
            raise last_err
        time.sleep(0.5)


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
  echo "GRDR-SMOKE-0001: {daemon_unit} or {engine_bin} did not become active in time" >&2
  return 1
}}

check_doctor_protected() {{
  /usr/bin/{ns} doctor --profile protected --plain
  local doc_json
  doc_json="$(/usr/bin/{ns} doctor --profile protected --json)"
  python3 - "$doc_json" <<'PY'
import json, sys
doc = json.loads(sys.argv[1])["data"]
assert doc["verdict"] in ("ready", "degraded"), doc
secs = {{s["id"]: s for s in doc["sections"]}}
assert secs["service"]["state"] == "pass", secs["service"]
assert secs["profile"]["state"] == "pass", secs["profile"]
assert secs["profile"]["details"]["detected_profile"] == "protected", secs["profile"]
assert secs["daemon"]["state"] in ("pass", "advisory"), secs["daemon"]
assert secs["daemon"]["details"]["kind"] == "reachable", secs["daemon"]
assert secs["daemon"]["details"]["engine"] == "running", secs["daemon"]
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
            "upgrade",
            "service-restart",
            "remove-and-purge",
        ],
    }


def _wait_until(predicate: Any, timeout_s: int, error_msg: str, diagnostic_fn: Any = None) -> Any:
    deadline = time.monotonic() + timeout_s
    while True:
        val = predicate()
        if val:
            return val
        if time.monotonic() >= deadline:
            diag = diagnostic_fn() if diagnostic_fn is not None else ""
            if diag:
                raise RuntimeError(f"{error_msg}\n{diag}")
            raise RuntimeError(error_msg)
        time.sleep(1)


def _powershell_json(script: str, timeout: int = 60) -> Any:
    proc = _run(["powershell", "-NoProfile", "-Command", script], timeout=timeout)
    out = proc.stdout.strip()
    return json.loads(out) if out else None


def run_windows_msi_smoke(
    msi_old: Path,
    msi_new: Path,
    v_old: str,
    v_new: str,
    meta: dict[str, Any],
) -> dict[str, Any]:
    svc = meta["windows_service"]
    data_dir = Path(r"C:\ProgramData") / meta["windows_data_dir"]
    install_dir = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / meta["product_name"]
    grdr_exe = install_dir / "bin" / f"{meta['namespace']}.exe"
    reg_key = meta["uninstall"]["windows"]["product_code_key"].replace("HKLM\\", "HKLM:\\")

    def service_info() -> dict[str, Any] | None:
        return _powershell_json(
            f"$s = Get-CimInstance Win32_Service -Filter \"Name='{svc}'\" -ErrorAction SilentlyContinue; "
            "if ($s) { @{ State=$s.State; ProcessId=$s.ProcessId } | ConvertTo-Json -Compress }"
        )

    def engine_running() -> bool:
        procs = _powershell_json(
            "ConvertTo-Json -Compress -InputObject @("
            "Get-Process -Name 'grdr-engine' -ErrorAction SilentlyContinue | "
            "Select-Object -ExpandProperty Id)"
        )
        return bool(procs)

    def reg_version() -> str:
        val = _powershell_json(
            f"if (Test-Path -LiteralPath '{reg_key}') {{ "
            f"$pc = (Get-ItemProperty -LiteralPath '{reg_key}' -ErrorAction SilentlyContinue).ProductCode; "
            "if ($pc) { "
            "$p = Get-ItemProperty -Path \"HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\$pc\" -ErrorAction SilentlyContinue; "
            "if ($p) { $p.DisplayVersion | ConvertTo-Json -Compress } } }"
        )
        return str(val or "")

    def msiexec(args: list[str], log_path: Path) -> None:
        proc = _run(["msiexec.exe", *args, "/qn", "/norestart", "/l*v", str(log_path)], check=False, timeout=300)
        if proc.returncode not in (0, 3010):
            detail = _read_msi_log(log_path)
            raise RuntimeError(f"msiexec {' '.join(args)} failed ({proc.returncode}):\n{detail}")

    with tempfile.TemporaryDirectory(prefix="grdr-msi-smoke-") as tmp:
        logs = Path(tmp)
        msiexec(["/i", str(msi_old), "ADDLOCAL=Core,Proxy,Tray,Desktop"], logs / "install-old.log")
        _wait_until(
            lambda: (info := service_info()) and info.get("State") == "Running" and engine_running(),
            30,
            f"Windows service {svc} and grdr-engine did not enter Running state after fresh MSI install",
            diagnostic_fn=lambda: _windows_msi_diagnostics(svc, data_dir),
        )
        if reg_version() != v_old:
            raise AssertionError(f"expected MSI DisplayVersion {v_old!r}, got {reg_version()!r}")
        _wait_doctor_protected(
            grdr_exe,
            logs,
            "protected",
            diagnostic_fn=lambda: _windows_msi_diagnostics(svc, data_dir),
        )

        msiexec(["/i", str(msi_new), "ADDLOCAL=Core,Proxy,Tray,Desktop"], logs / "upgrade-new.log")
        _wait_until(
            lambda: (info := service_info()) and info.get("State") == "Running" and engine_running(),
            30,
            f"Windows service {svc} and grdr-engine did not stay Running after MSI upgrade",
            diagnostic_fn=lambda: _windows_msi_diagnostics(svc, data_dir),
        )
        if reg_version() != v_new:
            raise AssertionError(f"expected upgraded MSI DisplayVersion {v_new!r}, got {reg_version()!r}")

        old_pid = (service_info() or {}).get("ProcessId", 0)
        _run(["powershell", "-NoProfile", "-Command", f"Restart-Service -Name '{svc}' -Force"])
        info_after = _wait_until(
            lambda: (info := service_info())
            if (info := service_info())
            and info.get("State") == "Running"
            and info.get("ProcessId", 0) not in (0, old_pid)
            and engine_running()
            else None,
            30,
            f"Windows service {svc} or grdr-engine did not restart cleanly",
            diagnostic_fn=lambda: _windows_msi_diagnostics(svc, data_dir),
        )
        assert info_after["ProcessId"] != old_pid
        _wait_doctor_protected(
            grdr_exe,
            logs,
            "protected",
            diagnostic_fn=lambda: _windows_msi_diagnostics(svc, data_dir),
        )

        msiexec(["/x", str(msi_new)], logs / "uninstall.log")
        _wait_until(
            lambda: service_info() is None and not engine_running(),
            30,
            f"Windows service {svc} or grdr-engine remained after MSI uninstall",
            diagnostic_fn=lambda: _windows_msi_diagnostics(svc, data_dir),
        )
        for leftover in (install_dir, data_dir):
            if leftover.exists():
                raise AssertionError(f"residue directory remained after MSI uninstall: {leftover}")

    return {
        "target": "windows-x64-msi",
        "package_new": msi_new.name,
        "version_old": v_old,
        "version_new": v_new,
        "status": "pass",
        "checks": [
            "fresh-install",
            "service-and-engine-running",
            "doctor-protected",
            "upgrade",
            "service-restart",
            "uninstall",
        ],
    }


def run_macos_pkg_smoke(
    pkg_old: Path,
    pkg_new: Path,
    v_old: str,
    v_new: str,
    meta: dict[str, Any],
) -> dict[str, Any]:
    ns = meta["namespace"]
    daemon_label = meta["macos_daemon_label"]
    macos_u = meta["uninstall"]["macos"]
    grdr_bin = Path("/Library/Application Support") / ns / "bin" / ns
    uninstall_sh = Path("/Library/Application Support") / ns / "uninstall.sh"

    def launchd_pid() -> int:
        proc = _run(["sudo", "launchctl", "print", f"system/{daemon_label}"], check=False, timeout=15)
        if proc.returncode != 0 or "state = running" not in proc.stdout:
            return 0
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line.startswith("pid = "):
                val = line.split("=", 1)[1].strip()
                return int(val) if val.isdigit() else 0
        return 0

    def proc_running(name: str) -> bool:
        return _run(["pgrep", "-x", name], check=False, timeout=10).returncode == 0

    def pkg_version(pkg_id: str) -> str:
        proc = _run(["pkgutil", "--pkg-info", pkg_id], check=False, timeout=10)
        if proc.returncode != 0:
            return ""
        for line in proc.stdout.splitlines():
            if line.startswith("version:"):
                return line.split(":", 1)[1].strip()
        return ""

    core_pkg_id = macos_u["package_ids"][0]
    with tempfile.TemporaryDirectory(prefix="grdr-pkg-smoke-") as tmp:
        work_dir = Path(tmp)
        _install_macos_pkg(pkg_old)
        _wait_until(
            lambda: launchd_pid() > 0 and proc_running("grdr-engine"),
            30,
            f"LaunchDaemon {daemon_label} or grdr-engine not running after fresh pkg install",
            diagnostic_fn=lambda: _macos_pkg_diagnostics(daemon_label),
        )
        if pkg_version(core_pkg_id) != v_old:
            raise AssertionError(f"expected pkg version {v_old!r}, got {pkg_version(core_pkg_id)!r}")
        _wait_doctor_protected(
            grdr_bin,
            work_dir,
            "protected",
            diagnostic_fn=lambda: _macos_pkg_diagnostics(daemon_label),
        )

        _install_macos_pkg(pkg_new)
        _wait_until(
            lambda: launchd_pid() > 0 and proc_running("grdr-engine"),
            30,
            f"LaunchDaemon {daemon_label} or grdr-engine not running after pkg upgrade",
            diagnostic_fn=lambda: _macos_pkg_diagnostics(daemon_label),
        )
        if pkg_version(core_pkg_id) != v_new:
            raise AssertionError(f"expected upgraded pkg version {v_new!r}, got {pkg_version(core_pkg_id)!r}")

        old_pid = launchd_pid()
        _run(["sudo", "launchctl", "kickstart", "-k", f"system/{daemon_label}"])
        _wait_until(
            lambda: (pid := launchd_pid()) > 0 and pid != old_pid and proc_running("grdr-engine"),
            30,
            f"LaunchDaemon {daemon_label} or grdr-engine did not restart cleanly",
            diagnostic_fn=lambda: _macos_pkg_diagnostics(daemon_label),
        )
        _wait_doctor_protected(
            grdr_bin,
            work_dir,
            "protected",
            diagnostic_fn=lambda: _macos_pkg_diagnostics(daemon_label),
        )

    _run(["sudo", str(uninstall_sh)], timeout=120)
    if launchd_pid() > 0 or proc_running("grdr-daemon") or proc_running("grdr-engine"):
        raise AssertionError("LaunchDaemon or processes remained after macOS uninstall")
    for path_str in [*macos_u["plists"], *macos_u["binary_dirs"], *macos_u["state_dirs"]]:
        if Path(path_str).exists():
            raise AssertionError(f"residue path remained after macOS uninstall: {path_str}")
    for pkg_id in macos_u["package_ids"]:
        if pkg_version(pkg_id):
            raise AssertionError(f"pkg receipt still registered after uninstall: {pkg_id}")

    return {
        "target": "macos-arm64-pkg",
        "package_new": pkg_new.name,
        "version_old": v_old,
        "version_new": v_new,
        "status": "pass",
        "checks": [
            "fresh-install",
            "service-and-engine-running",
            "doctor-protected",
            "upgrade",
            "service-restart",
            "uninstall",
        ],
    }


def render_summary_markdown(records: list[dict[str, Any]]) -> str:
    lines = [
        "### Installer Build & Protected-Profile Smoke Results",
        "",
        "| Target | Package | Upgrade Path | Checks | Result |",
        "| --- | --- | --- | --- | --- |",
    ]
    for rec in records:
        checks = ", ".join(rec.get("checks", []))
        lines.append(
            f"| `{rec['target']}` | `{rec['package_new']}` | "
            f"`{rec['version_old']} -> {rec['version_new']}` | {checks} | **{rec['status'].upper()}** |"
        )
    lines.append("")
    return "\n".join(lines)


def _write_json(path: Path | None, payload: Any) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Protected installer smoke tests.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sl = sub.add_parser("smoke-linux")
    sl.add_argument("--deb-old", type=Path, required=True)
    sl.add_argument("--deb-new", type=Path, required=True)
    sl.add_argument("--rpm-old", type=Path, required=True)
    sl.add_argument("--rpm-new", type=Path, required=True)
    sl.add_argument("--version-old", required=True)
    sl.add_argument("--version-new", required=True)
    sl.add_argument("--distros", default="debian,ubuntu,rocky")
    sl.add_argument("--summary-json", type=Path)

    sw = sub.add_parser("smoke-windows")
    sw.add_argument("--msi-old", type=Path, required=True)
    sw.add_argument("--msi-new", type=Path, required=True)
    sw.add_argument("--version-old", required=True)
    sw.add_argument("--version-new", required=True)
    sw.add_argument("--summary-json", type=Path)

    sm = sub.add_parser("smoke-macos")
    sm.add_argument("--pkg-old", type=Path, required=True)
    sm.add_argument("--pkg-new", type=Path, required=True)
    sm.add_argument("--version-old", required=True)
    sm.add_argument("--version-new", required=True)
    sm.add_argument("--summary-json", type=Path)

    rs = sub.add_parser("render-summary")
    rs.add_argument("--result-json", type=Path, action="append", default=[])
    rs.add_argument("--github-step-summary", type=Path)

    args = parser.parse_args(argv)
    meta = _load_meta()

    if args.cmd == "smoke-linux":
        distros = [d.strip() for d in args.distros.split(",") if d.strip()]
        results = []
        for distro in distros:
            if distro not in DISTRO_SPECS:
                print(f"ERROR: unsupported Linux smoke distro {distro!r}", file=sys.stderr)
                return 2
            kind = DISTRO_SPECS[distro]["kind"]
            pkg_old = args.deb_old if kind == "deb" else args.rpm_old
            pkg_new = args.deb_new if kind == "deb" else args.rpm_new
            results.append(
                run_linux_container_smoke(distro, pkg_old, pkg_new, args.version_old, args.version_new, meta)
            )
        _write_json(args.summary_json, results)
        print(render_summary_markdown(results))
        return 0

    if args.cmd == "smoke-windows":
        res = run_windows_msi_smoke(args.msi_old, args.msi_new, args.version_old, args.version_new, meta)
        _write_json(args.summary_json, [res])
        print(render_summary_markdown([res]))
        return 0

    if args.cmd == "smoke-macos":
        res = run_macos_pkg_smoke(args.pkg_old, args.pkg_new, args.version_old, args.version_new, meta)
        _write_json(args.summary_json, [res])
        print(render_summary_markdown([res]))
        return 0

    if args.cmd == "render-summary":
        records: list[dict[str, Any]] = []
        for jp in args.result_json:
            if not jp.is_file():
                continue
            loaded = json.loads(jp.read_text("utf-8"))
            if isinstance(loaded, list):
                records.extend(loaded)
            elif isinstance(loaded, dict):
                records.append(loaded)
        md = render_summary_markdown(records) if records else "No package smoke results collected.\n"
        if args.github_step_summary is not None:
            args.github_step_summary.parent.mkdir(parents=True, exist_ok=True)
            with args.github_step_summary.open("a", encoding="utf-8") as fh:
                fh.write("\n" + md + "\n")
        print(md)
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
