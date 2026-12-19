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
    "Export-Certificate -Cert $cert -FilePath $env:GRDR_CERT_PATH | Out-Null;"
    "$cert.Thumbprint"
)


def find_sdk_tool(name: str, env: dict[str, str] | None = None) -> Path:
    environment = os.environ if env is None else env
    versioned = environment.get(SDK_BIN_ENV)
    if versioned and (Path(versioned) / SDK_HOST_ARCH_DIR / name).is_file():
        return Path(versioned) / SDK_HOST_ARCH_DIR / name
    base = Path(environment.get(SDK_ROOT_ENV, "")).joinpath(*SDK_BIN_REL)
    candidates = sorted(base.glob(f"*/{SDK_HOST_ARCH_DIR}/{name}"), reverse=True)
    if not candidates:
        raise FileNotFoundError(f"{name} not found in the Windows SDK; set {SDK_BIN_ENV}")
    return candidates[0]


def _run(argv: list[str], extra_env: dict[str, str] | None = None) -> str:
    env = {**os.environ, **(extra_env or {})}
    proc = subprocess.run(argv, capture_output=True, encoding="utf-8", check=False, env=env)
    if proc.returncode != 0:
        raise RuntimeError(f"{Path(argv[0]).name} failed ({proc.returncode}): {(proc.stderr or proc.stdout).strip()}")
    return proc.stdout


def create_test_certificate(subject: str, valid_days: int, cer_path: Path) -> str:
    cer_path.parent.mkdir(parents=True, exist_ok=True)
    out = _run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", CERT_SCRIPT],
        {"GRDR_CERT_SUBJECT": subject, "GRDR_CERT_VALID_DAYS": str(valid_days), "GRDR_CERT_PATH": str(cer_path)},
    )
    thumbprint = out.strip().splitlines()[-1].strip() if out.strip() else ""
    if len(thumbprint) != 40:
        raise RuntimeError(f"test certificate creation returned no thumbprint: {out!r}")
    return thumbprint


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


def _unpack_programs(
    archive_dir: Path,
    triple: str,
    fips: bool,
    bundle_version: str,
    dest: Path,
    components_cfg: dict[str, Any],
    brand: dict[str, Any],
) -> Path:
    os_name, _arch = support_triple_map()[triple]
    name = archive_asset_filename(
        "user", bundle_version, os_name, triple, fips, components_cfg=components_cfg, brand=brand
    )
    archive = archive_dir / name
    if not archive.is_file():
        raise FileNotFoundError(f"user archive missing for {triple}: {archive}")
    unpack_archive(archive, dest)
    stem = archive_asset_stem("user", bundle_version, triple, fips, components_cfg=components_cfg, brand=brand)
    return dest / stem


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
    namespace = str(brand["identity"]["namespace"])
    subject = str(contents["test_certificate"]["subject"]).format(publisher=brand["identity"]["publisher"])
    out_dir.mkdir(parents=True, exist_ok=True)
    cer_path = out_dir / artefact_name(contents, "test_certificate", namespace=namespace, version=bundle_version)
    thumbprint = create_test_certificate(subject, int(contents["test_certificate"]["valid_days"]), cer_path)
    triples = support_triple_map(root)
    with tempfile.TemporaryDirectory() as work:
        packages = Path(work) / "packages"
        for triple, fips in targets:
            arch = triples[triple][1]
            programs = _unpack_programs(
                archive_dir, triple, fips, bundle_version, Path(work) / f"unpacked-{arch}", components_cfg, brand
            )
            layout = Path(work) / f"layout-{arch}"
            stage_msix_layout(arch, programs, layout, subject, bundle_version, root)
            package_name = artefact_name(contents, "package", namespace=namespace, version=bundle_version, arch=arch)
            pack_package(layout, packages / package_name)
            shutil.rmtree(layout)
        bundle_path = out_dir / artefact_name(contents, "bundle", namespace=namespace, version=bundle_version)
        bundle_packages(packages, bundle_path, bundle_version)
    sign_bundle(bundle_path, thumbprint)
    installer_path = out_dir / artefact_name(contents, "app_installer", namespace=namespace)
    installer_path.write_text(render_app_installer(subject, bundle_version, root), "utf-8", newline="\n")
    return [bundle_path, write_checksum(bundle_path), installer_path, cer_path]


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
