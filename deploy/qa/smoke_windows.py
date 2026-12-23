# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Windows MSI lifecycle smoke."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
from typing import Any

from smoke_common import _powershell_json, _run, _tail_file_lines, _wait_doctor_protected, _wait_until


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

    def service_exists(name: str) -> bool:
        return bool(
            _powershell_json(
                f"if (Get-Service -Name '{name}' -ErrorAction SilentlyContinue) {{ 'true' | ConvertTo-Json -Compress }}"
            )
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
        remaining = [name for name in meta["windows_services"] if service_exists(name)]
        if remaining:
            raise AssertionError(f"Windows services remained after MSI uninstall: {remaining}")
        state_xml = logs / "wfp-state.xml"
        _run(["netsh", "wfp", "show", "state", f"file={state_xml}"], timeout=120)
        state = state_xml.read_text("utf-8", errors="replace")
        left_in_bfe = [name for name in meta["windows_wfp_names"] if f"<name>{name}</name>" in state]
        if left_in_bfe:
            raise AssertionError(f"WFP objects remained after MSI uninstall: {left_in_bfe}")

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
            "version-bump-reinstall",
            "service-restart",
            "uninstall-no-residue",
        ],
    }
