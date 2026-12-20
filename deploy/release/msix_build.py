# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Packs the per-user MSIX for each architecture, bundles and signs it with a per-run test certificate."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from archive_tools import unpack_archive
from component_tools import ROOT, archive_asset_filename, archive_asset_stem, support_triple_map
from msix_tools import (
    load_msix_context,
    artefact_name,
    msix_version,
    render_app_installer,
    stage_msix_layout,
)

SDK_BIN_ENV = "WindowsSdkVerBinPath"
SDK_ROOT_ENV = "ProgramFiles(x86)"
SDK_BIN_REL = ("Windows Kits", "10", "bin")
SDK_HOST_ARCH_DIR = "x64"
CERT_SCRIPT = (
    "$ErrorActionPreference = 'Stop';"
    "$cert = New-SelfSignedCertificate -Type Custom -Subject $env:GRDR_CERT_SUBJECT"
    " -KeyUsage DigitalSignature -CertStoreLocation Cert:\\CurrentUser\\My"
    " -NotAfter (Get-Date).AddDays([int]$env:GRDR_CERT_VALID_DAYS)"
    " -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}');"
    "try { Export-Certificate -Cert $cert -FilePath $env:GRDR_CERT_PATH | Out-Null } "
    "catch { Remove-Item -LiteralPath \"Cert:\\CurrentUser\\My\\$($cert.Thumbprint)\" -DeleteKey -Force -ErrorAction SilentlyContinue; throw };"
    "$cert.Thumbprint"
)
REMOVE_CERT_SCRIPT = (
    "$ErrorActionPreference = 'Stop';"
    "$path = \"Cert:\\CurrentUser\\My\\$env:GRDR_CERT_THUMBPRINT\";"
    "if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -DeleteKey -Force }"
)


def _sdk_version_key(path: Path) -> tuple[int, ...] | None:
    parts = path.parent.parent.name.split(".")
    if not parts or not all(part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts)


def find_sdk_tool(name: str, env: dict[str, str] | None = None) -> Path:
    environment = os.environ if env is None else env
    versioned = environment.get(SDK_BIN_ENV, "").strip()
    if versioned and (Path(versioned) / SDK_HOST_ARCH_DIR / name).is_file():
        return Path(versioned) / SDK_HOST_ARCH_DIR / name
    sdk_root = environment.get(SDK_ROOT_ENV, "").strip()
    if not sdk_root:
        raise FileNotFoundError(f"{name} not found: {SDK_ROOT_ENV} is not set and {SDK_BIN_ENV} is unset")
    base = Path(sdk_root).joinpath(*SDK_BIN_REL)
    scored: list[tuple[tuple[int, ...], Path]] = []
    for candidate in base.glob(f"*/{SDK_HOST_ARCH_DIR}/{name}"):
        key = _sdk_version_key(candidate)
        if key is not None and candidate.is_file():
            scored.append((key, candidate))
    if not scored:
        raise FileNotFoundError(f"{name} not found in the Windows SDK; set {SDK_BIN_ENV}")
    scored.sort(key=lambda item: item[0], reverse=True)
    return scored[0][1]


def _escape_rdn_value(value: str) -> str:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("test certificate publisher contains control characters")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("test certificate publisher must not be empty")
    escaped = "".join(f"\\{ch}" if ch in ',+"\\<>;=' else ch for ch in cleaned)
    return f"\\{escaped}" if escaped.startswith("#") else escaped


def _validate_valid_days(valid_days: Any) -> int:
    if isinstance(valid_days, bool) or not isinstance(valid_days, int) or valid_days <= 0:
        raise ValueError(f"test certificate valid_days must be a positive integer, got {valid_days!r}")
    return valid_days


def _is_hex_thumbprint(value: str) -> bool:
    return len(value) == 40 and all(ch in "0123456789abcdefABCDEF" for ch in value)


def _run(argv: list[str], extra_env: dict[str, str] | None = None) -> str:
    env = {**os.environ, **(extra_env or {})}
    proc = subprocess.run(argv, capture_output=True, encoding="utf-8", check=False, env=env)
    if proc.returncode != 0:
        raise RuntimeError(f"{Path(argv[0]).name} failed ({proc.returncode}): {(proc.stderr or proc.stdout).strip()}")
    return proc.stdout


def create_test_certificate(subject: str, valid_days: int, cer_path: Path) -> str:
    days = _validate_valid_days(valid_days)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in subject) or not subject.strip():
        raise ValueError("test certificate subject must be non-empty without control characters")
    cer_path.parent.mkdir(parents=True, exist_ok=True)
    out = _run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", CERT_SCRIPT],
        {"GRDR_CERT_SUBJECT": subject, "GRDR_CERT_VALID_DAYS": str(days), "GRDR_CERT_PATH": str(cer_path)},
    )
    thumbprint = out.strip().splitlines()[-1].strip() if out.strip() else ""
    if not _is_hex_thumbprint(thumbprint):
        raise RuntimeError(f"test certificate creation returned no valid thumbprint: {out!r}")
    return thumbprint


def remove_test_certificate(thumbprint: str) -> None:
    if not _is_hex_thumbprint(thumbprint):
        return
    try:
        _run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", REMOVE_CERT_SCRIPT],
            {"GRDR_CERT_THUMBPRINT": thumbprint},
        )
    except (OSError, RuntimeError) as err:
        print(f"warning: failed to remove test certificate {thumbprint}: {err}", file=sys.stderr)


def pack_package(layout_dir: Path, msix_path: Path) -> None:
    msix_path.parent.mkdir(parents=True, exist_ok=True)
    _run([str(find_sdk_tool("makeappx.exe")), "pack", "/d", str(layout_dir), "/p", str(msix_path), "/o"])


def bundle_packages(packages_dir: Path, bundle_path: Path, bundle_version: str) -> None:
    bundle_path.parent.mkdir(parents=True, exist_ok=True)
    _run(
        [
            str(find_sdk_tool("makeappx.exe")),
            "bundle",
            "/d",
            str(packages_dir),
            "/p",
            str(bundle_path),
            "/bv",
            msix_version(bundle_version),
            "/o",
        ]
    )


def sign_bundle(bundle_path: Path, thumbprint: str) -> None:
    _run([str(find_sdk_tool("signtool.exe")), "sign", "/fd", "SHA256", "/sha1", thumbprint, str(bundle_path)])


def write_checksum(path: Path) -> Path:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    out = path.with_name(f"{path.name}.sha256")
    out.write_text(f"{digest}  {path.name}\n", "utf-8", newline="\n")
    return out


def _resolve_target_archives(
    targets: list[tuple[str, bool]],
    archive_dir: Path,
    bundle_version: str,
    triples: dict[str, tuple[str, str]],
    components_cfg: dict[str, Any],
    brand: dict[str, Any],
) -> list[tuple[str, str, Path, str]]:
    if not targets:
        raise ValueError("at least one --target is required")
    resolved: list[tuple[str, str, Path, str]] = []
    for triple, fips in targets:
        if triple not in triples:
            raise ValueError(f"unsupported target triple: {triple!r}")
        os_name, arch = triples[triple]
        name = archive_asset_filename(
            "user", bundle_version, os_name, triple, fips, components_cfg=components_cfg, brand=brand
        )
        archive = archive_dir / name
        if not archive.is_file():
            raise FileNotFoundError(f"user archive missing for {triple}: {archive}")
        stem = archive_asset_stem("user", bundle_version, triple, fips, components_cfg=components_cfg, brand=brand)
        resolved.append((triple, arch, archive, stem))
    return resolved


def build_msix_bundle(
    bundle_version: str,
    targets: list[tuple[str, bool]],
    archive_dir: Path,
    out_dir: Path,
    root: Path = ROOT,
) -> list[Path]:
    contents, components_cfg, brand, dist = load_msix_context(root)
    if any(str(item).strip() for item in dist["trust"]["windows_authenticode_subjects"]):
        raise ValueError("dist.toml pins an Authenticode subject: production signing is wired separately (#925)")
    triples = support_triple_map(root)
    resolved_targets = _resolve_target_archives(
        targets, archive_dir, bundle_version, triples, components_cfg, brand
    )
    valid_days = _validate_valid_days(contents["test_certificate"]["valid_days"])
    escaped_publisher = _escape_rdn_value(str(brand["identity"]["publisher"]))
    subject = str(contents["test_certificate"]["subject"]).format(publisher=escaped_publisher)
    namespace = str(brand["identity"]["namespace"])
    out_dir.mkdir(parents=True, exist_ok=True)
    cer_path = out_dir / artefact_name(contents, "test_certificate", namespace=namespace, version=bundle_version)
    thumbprint = create_test_certificate(subject, valid_days, cer_path)
    try:
        with tempfile.TemporaryDirectory() as work:
            packages = Path(work) / "packages"
            for _triple, arch, archive, stem in resolved_targets:
                unpacked = Path(work) / f"unpacked-{arch}"
                unpack_archive(archive, unpacked)
                layout = Path(work) / f"layout-{arch}"
                stage_msix_layout(arch, unpacked / stem, layout, subject, bundle_version, root)
                package_name = artefact_name(contents, "package", namespace=namespace, version=bundle_version, arch=arch)
                pack_package(layout, packages / package_name)
                shutil.rmtree(layout)
            bundle_path = out_dir / artefact_name(contents, "bundle", namespace=namespace, version=bundle_version)
            bundle_packages(packages, bundle_path, bundle_version)
        sign_bundle(bundle_path, thumbprint)
        installer_path = out_dir / artefact_name(contents, "app_installer", namespace=namespace)
        installer_path.write_text(render_app_installer(subject, bundle_version, root), "utf-8", newline="\n")
        return [bundle_path, write_checksum(bundle_path), installer_path, cer_path]
    finally:
        remove_test_certificate(thumbprint)


def add_parsers(sub: Any) -> None:
    bm = sub.add_parser("build-msix-bundle")
    bm.add_argument("--version", required=True)
    bm.add_argument("--target", action="append", required=True)
    bm.add_argument("--archive-dir", type=Path, required=True)
    bm.add_argument("--out-dir", type=Path, required=True)


def run_build_msix_bundle(args: argparse.Namespace) -> int:
    targets: list[tuple[str, bool]] = []
    for raw in args.target:
        triple, _, fips = raw.partition(":")
        if fips not in ("true", "false"):
            raise ValueError(f"invalid --target {raw!r}; expected <triple>:<true|false>")
        targets.append((triple, fips == "true"))
    written = build_msix_bundle(args.version, targets, args.archive_dir, args.out_dir)
    print(f"build-msix-bundle PASS ({len(written)} files -> {args.out_dir})")
    return 0
