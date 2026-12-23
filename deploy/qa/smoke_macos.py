# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""macOS .pkg lifecycle smoke."""

from __future__ import annotations

from pathlib import Path
import tempfile
from typing import Any

from smoke_common import _run, _tail_file_lines, _wait_doctor_protected, _wait_until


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
    leftover_pid = launchd_pid()
    daemon_alive = proc_running("grdr-daemon")
    engine_alive = proc_running("grdr-engine")
    if leftover_pid > 0 or daemon_alive or engine_alive:
        diag = _macos_pkg_diagnostics(daemon_label)
        detail = (
            "LaunchDaemon or processes remained after macOS uninstall "
            f"(launchd_pid={leftover_pid}, grdr-daemon={daemon_alive}, grdr-engine={engine_alive})"
        )
        raise AssertionError(f"{detail}\n{diag}" if diag else detail)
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
            "version-bump-reinstall",
            "service-restart",
            "uninstall",
        ],
    }
