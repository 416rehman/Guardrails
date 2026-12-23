# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Windows MSI staging and WiX build helpers."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

_ROOT = Path(__file__).resolve().parents[2]
_RELEASE_DIR = _ROOT / "deploy" / "release"
if str(_RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(_RELEASE_DIR))

from component_tools import load_brand_contract, load_components_config  # noqa: E402
from installer_tools import stage_installer_bins  # noqa: E402
from sbom_tools import verify_binary_architecture  # noqa: E402


def run_checked(cmd: list[str], env: dict[str, str] | None = None, cwd: Path = _ROOT) -> None:
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"command {cmd!r} failed ({proc.returncode}): {detail}")


def product_stem(brand: dict[str, object]) -> str:
    identity = brand["identity"]
    if not isinstance(identity, dict):
        raise ValueError("brand identity must be a table")
    return "".join(str(identity["product_name"]).split())


def build_msi_package(
    version: str,
    arch: str,
    target_triple: str,
    out_dir: Path,
    bin_dirs: list[Path],
    wsl_guest_stage_dir: Path,
    verify_arch: bool = True,
    root: Path = _ROOT,
) -> Path:
    guest_stage = Path(wsl_guest_stage_dir).resolve()
    if not guest_stage.is_dir():
        raise FileNotFoundError(
            f"WSL2 guest stage directory not found: {guest_stage} "
            f"(run node deploy/packaging/wix/build-wsl-guest.mjs --out-dir <stage> --platform {arch})"
        )
    cfg = load_components_config(root)
    brand = load_brand_contract(root, cfg)
    stem = product_stem(brand)
    out_dir.mkdir(parents=True, exist_ok=True)
    wixproj = root / "deploy" / "packaging" / "wix" / "Package.wixproj"
    if not wixproj.is_file():
        raise FileNotFoundError(f"missing WiX project: {wixproj}")

    with tempfile.TemporaryDirectory(prefix="grdr-msi-stage-") as tmp:
        tmp_path = Path(tmp)
        staged_dir = tmp_path / "bin"
        wix_out = tmp_path / "out"
        wix_obj = tmp_path / "obj"
        verify_fn = verify_binary_architecture if verify_arch else None
        stage_installer_bins(
            installer="msi",
            target_triple=target_triple,
            dest_dir=staged_dir,
            root=root,
            components_cfg=cfg,
            bin_dirs=bin_dirs,
            verify_arch_fn=verify_fn,
        )
        run_checked(
            [
                "dotnet",
                "build",
                str(wixproj),
                "-c",
                "Release",
                "-p:RestoreLockedMode=true",
                f"-p:InstallerPlatform={arch}",
                f"-p:ProductVersion={version}",
                f"-p:BinDir={staged_dir}",
                f"-p:WslGuestStageDir={guest_stage}",
                f"-p:OutputPath={wix_out}{os.sep}",
                f"-p:BaseIntermediateOutputPath={wix_obj}{os.sep}",
            ],
            cwd=root,
        )
        output_name = (ET.parse(wixproj).findtext(".//OutputName") or "").strip() or stem
        built_msi = wix_out / f"{output_name}.msi"
        if not built_msi.is_file():
            raise FileNotFoundError(f"WiX build succeeded without producing {built_msi}")
        dest_msi = out_dir / f"{stem}-{version}-{arch}.msi"
        shutil.copy2(built_msi, dest_msi)
    return dest_msi
