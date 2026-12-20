# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Installs the MSIX bundle for the current user and times `grdr-hook` through its alias.

The budgets are `hook_windows_p50` and `hook_windows_p99` of `contracts/limits.toml`; the program,
sample count and arguments are `[latency_check]` of `deploy/packaging/msix/contents.toml`.
"""

from __future__ import annotations

import argparse
import math
import os
from pathlib import Path
import subprocess
import sys
import time
import tomllib
from typing import Callable

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "deploy" / "release"))

import component_tools
import msix_tools

LIMITS_REL = "contracts/limits.toml"
LATENCY_SECTION = ("endpoint", "latency_ms")
INSTALL_SCRIPT = (
    "$ErrorActionPreference = 'Stop';"
    "$certObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $env:GRDR_MSIX_CERTIFICATE;"
    "$thumb = $certObj.Thumbprint;"
    "$storePath = \"Cert:\\LocalMachine\\TrustedPeople\\$thumb\";"
    "$existed = Test-Path -LiteralPath $storePath;"
    "if (-not $existed) { Import-Certificate -FilePath $env:GRDR_MSIX_CERTIFICATE -CertStoreLocation Cert:\\LocalMachine\\TrustedPeople | Out-Null };"
    "try { Add-AppxPackage -Path $env:GRDR_MSIX_BUNDLE } "
    "catch { if (-not $existed -and (Test-Path -LiteralPath $storePath)) { Remove-Item -LiteralPath $storePath -Force -ErrorAction SilentlyContinue }; throw };"
    "if (-not $existed) { $thumb }"
)
REMOVE_TRUSTED_CERT_SCRIPT = (
    "$ErrorActionPreference = 'Stop';"
    "$storePath = \"Cert:\\LocalMachine\\TrustedPeople\\$env:GRDR_MSIX_THUMBPRINT\";"
    "if (Test-Path -LiteralPath $storePath) { Remove-Item -LiteralPath $storePath -Force }"
)
WINDOWS_APPS_PARTS = ("Microsoft", "WindowsApps")


def percentile(samples_ms: list[float], fraction: float) -> float:
    if not samples_ms:
        raise ValueError("no latency samples")
    ordered = sorted(samples_ms)
    rank = max(1, math.ceil(fraction * len(ordered)))
    return ordered[rank - 1]


def load_budgets(root: Path = ROOT) -> dict[str, float]:
    limits = tomllib.loads((root / LIMITS_REL).read_text("utf-8"))
    section = limits
    for part in LATENCY_SECTION:
        section = section[part]
    return {
        "p50": float(section["hook_windows_p50"]),
        "p99": float(section["hook_windows_p99"]),
        "watchdog": float(section["shim_hang_max"]),
    }


def check_budgets(samples_ms: list[float], budgets: dict[str, float]) -> list[str]:
    failures = []
    for name, fraction in (("p50", 0.50), ("p99", 0.99)):
        observed = percentile(samples_ms, fraction)
        if observed > budgets[name]:
            failures.append(f"{name} {observed:.1f} ms exceeds the {budgets[name]:.0f} ms budget")
    return failures


def alias_path(program: str, exe_ext: str, env: dict[str, str] | None = None) -> Path:
    environment = os.environ if env is None else env
    local_app_data = environment.get("LOCALAPPDATA")
    if not local_app_data:
        raise ValueError("LOCALAPPDATA is not set")
    return Path(local_app_data).joinpath(*WINDOWS_APPS_PARTS, f"{program}{exe_ext}")


def _is_hex_thumbprint(value: str) -> bool:
    return len(value) == 40 and all(ch in "0123456789abcdefABCDEF" for ch in value)


def install_bundle(bundle: Path, certificate: Path) -> str | None:
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", INSTALL_SCRIPT],
        capture_output=True,
        encoding="utf-8",
        check=False,
        env={**os.environ, "GRDR_MSIX_BUNDLE": str(bundle), "GRDR_MSIX_CERTIFICATE": str(certificate)},
    )
    if proc.returncode != 0:
        raise RuntimeError(f"installing the bundle failed ({proc.returncode}): {(proc.stderr or proc.stdout).strip()}")
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if lines and _is_hex_thumbprint(lines[-1]):
        return lines[-1]
    return None


def remove_trusted_certificate(thumbprint: str) -> None:
    if not _is_hex_thumbprint(thumbprint):
        return
    subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", REMOVE_TRUSTED_CERT_SCRIPT],
        capture_output=True,
        encoding="utf-8",
        check=False,
        env={**os.environ, "GRDR_MSIX_THUMBPRINT": thumbprint},
    )


def time_invocations(
    argv: list[str],
    warmup: int,
    samples: int,
    timeout_s: float,
    clock: Callable[[], float] = time.perf_counter,
) -> list[float]:
    timings: list[float] = []
    for index in range(warmup + samples):
        started = clock()
        proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=timeout_s)
        if proc.returncode != 0:
            raise RuntimeError(f"{argv[0]} exited with status {proc.returncode}")
        elapsed_ms = (clock() - started) * 1000.0
        if index >= warmup:
            timings.append(elapsed_ms)
    return timings


def run(args: argparse.Namespace, root: Path = ROOT) -> int:
    contents = msix_tools.load_msix_contents(root)
    check = contents["latency_check"]
    imported_thumbprint = None if args.no_install else install_bundle(args.bundle, args.certificate)
    try:
        program = str(check["program"])
        exe_ext = str(component_tools.load_components_config(root)["targets"]["windows"]["exe_ext"])
        alias = alias_path(program, exe_ext)
        if not alias.is_file():
            raise FileNotFoundError(f"the package did not create the alias {alias}")
        budgets = load_budgets(root)
        argv = [str(alias), *[str(item) for item in check["hook_arguments"]]]
        timings = time_invocations(argv, int(check["warmup"]), int(check["samples"]), budgets["watchdog"] / 1000.0)
        summary = f"p50={percentile(timings, 0.50):.1f} ms p99={percentile(timings, 0.99):.1f} ms over {len(timings)} runs"
        failures = check_budgets(timings, budgets)
        if failures:
            print(f"msix-hook-latency FAIL ({summary}): {'; '.join(failures)}", file=sys.stderr)
            return 1
        print(f"msix-hook-latency PASS ({summary}; budgets p50 {budgets['p50']:.0f} ms, p99 {budgets['p99']:.0f} ms)")
        return 0
    finally:
        if imported_thumbprint is not None:
            remove_trusted_certificate(imported_thumbprint)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--certificate", type=Path)
    parser.add_argument("--no-install", action="store_true", help="measure a package that is already installed")
    args = parser.parse_args(argv)
    if not args.no_install and (args.bundle is None or args.certificate is None):
        parser.error("--bundle and --certificate are required unless --no-install is given")
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
