# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Helpers the installer smoke runners share: metadata, subprocess, waits and the doctor check."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time
import tomllib
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]
_QA_DIR = Path(__file__).resolve().parent
_RELEASE_DIR = _ROOT / "deploy" / "release"
for _path in (_RELEASE_DIR, _QA_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from component_tools import load_brand_contract  # noqa: E402
from doctor_payload import check_doctor_payload  # noqa: E402


def _load_meta() -> dict[str, Any]:
    brand = load_brand_contract(_ROOT)
    uninstall = tomllib.loads((_ROOT / "deploy" / "packaging" / "uninstall.toml").read_text("utf-8"))
    ns = str(brand["identity"]["namespace"])
    os_ident = brand["os_identity"]
    services = json.loads((_ROOT / "deploy" / "packaging" / "windows" / "grdr-services.json").read_text("utf-8"))
    windows_display = brand["windows_display"]
    return {
        "namespace": ns,
        "product_name": str(brand["identity"]["product_name"]),
        "windows_service": str(os_ident["windows_daemon_service"]),
        "windows_services": [str(os_ident[svc["brand_key"]]) for svc in services["services"]],
        "windows_wfp_names": [
            str(windows_display["wfp_provider_name"]),
            str(windows_display["wfp_sublayer_name"]),
        ],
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


def _check_doctor_payload(raw_json: str, expected_profile: str = "protected") -> dict[str, Any]:
    return check_doctor_payload(raw_json, expected_profile)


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
