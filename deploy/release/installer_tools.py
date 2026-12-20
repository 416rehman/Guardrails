# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Native installer package selection, binary staging, and manifest drift validation."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import sys
import tomllib
from typing import Any, Callable
import xml.etree.ElementTree as ET

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from asset_kind_tools import validate_binaries_targets
from component_tools import (
    COMPONENTS_REL,
    ROOT,
    _cargo_target_directory,
    component_filename,
    confine_repo_path,
    load_brand_contract,
    load_components_config,
    load_dist_contract,
)

WINDOWS_SERVICES_REL = "deploy/packaging/windows/grdr-services.json"
NFPM_BIN_SRC_RE = re.compile(r"\$\{GRDR_BIN_DIR\}/([A-Za-z0-9_.-]+)")
WIX_VAR_REF_RE = re.compile(r"\$\(var\.([A-Za-z0-9_]+)\)")
REQUIRED_COMPONENT_FIELDS = (
    "package",
    "manifest_path",
    "workspace",
    "artifact_stem",
    "kind",
    "fips_capable",
    "os",
    "archives",
)


def installer_spec(components_cfg: dict[str, Any], installer: str) -> dict[str, Any]:
    installers = components_cfg.get("installers", {})
    if installer not in installers:
        known = ", ".join(sorted(installers)) or "<none>"
        raise ValueError(f"unknown installer {installer!r} in components config (known: {known})")
    spec = installers[installer]
    if not isinstance(spec, dict) or not spec.get("os") or not spec.get("manifest"):
        raise ValueError(f"installer {installer!r} must declare 'os' and 'manifest'")
    return spec


def components_for_installer(
    components_cfg: dict[str, Any],
    installer: str,
    scope: str | None = None,
) -> list[dict[str, Any]]:
    installer_spec(components_cfg, installer)
    out: list[dict[str, Any]] = []
    for comp in components_cfg.get("components", []):
        if installer not in comp.get("installers", []):
            continue
        if scope == "workspace" and not bool(comp.get("workspace")):
            continue
        if scope == "standalone" and bool(comp.get("workspace")):
            continue
        out.append(comp)
    return out


def list_installer_packages_for(
    components_cfg: dict[str, Any],
    installer: str,
    scope: str | None = None,
) -> list[str]:
    return [str(c["package"]) for c in components_for_installer(components_cfg, installer, scope=scope)]


def installer_expected_filenames(
    comp: dict[str, Any],
    target_os: str,
    components_cfg: dict[str, Any],
) -> list[str]:
    names = [component_filename(comp, target_os, components_cfg)]
    for alias in comp.get("aliases", []):
        alias_str = str(alias)
        if alias_str not in names:
            names.append(alias_str)
    return names


def stage_installer_bins(
    installer: str,
    target_triple: str,
    dest_dir: Path,
    root: Path = ROOT,
    components_cfg: dict[str, Any] | None = None,
    bin_dirs: list[Path] | None = None,
    target_dir_override: dict[str, Path] | None = None,
    verify_arch_fn: Callable[[Path, str], Any] | None = None,
) -> list[Path]:
    cfg = components_cfg or load_components_config(root)
    spec = installer_spec(cfg, installer)
    target_os = str(spec["os"])
    selected = components_for_installer(cfg, installer)
    if not selected:
        raise ValueError(f"no components registered for installer {installer!r} in {COMPONENTS_REL}")

    resolved_search_dirs = [Path(p) for p in (bin_dirs or [])]
    dir_cache: dict[str, Path] = dict(target_dir_override or {})
    dest_dir.mkdir(parents=True, exist_ok=True)
    staged: list[Path] = []
    staged_names: set[str] = set()

    for comp in selected:
        pkg = str(comp["package"])
        fname = component_filename(comp, target_os, cfg)
        candidates: list[Path] = []
        for sdir in resolved_search_dirs:
            candidates.append(sdir / fname)
        if not resolved_search_dirs:
            cache_key = "workspace" if comp.get("workspace") else str(comp["manifest_path"])
            if cache_key not in dir_cache:
                mpath = None if comp.get("workspace") else confine_repo_path(root, str(comp["manifest_path"]))
                dir_cache[cache_key] = _cargo_target_directory(mpath, root=root)
            candidates.append(dir_cache[cache_key] / target_triple / "release" / fname)
            candidates.append(dir_cache[cache_key] / "release" / fname)

        src = next((c for c in candidates if c.is_file()), None)
        if src is None:
            checked = ", ".join(str(c) for c in candidates)
            raise FileNotFoundError(
                f"missing required binary for installer {installer!r}: {fname} "
                f"(package {pkg!r}; searched: {checked})"
            )
        if verify_arch_fn is not None:
            verify_arch_fn(src, target_triple)

        for out_name in installer_expected_filenames(comp, target_os, cfg):
            dst = dest_dir / out_name
            shutil.copy2(src, dst)
            if os.name != "nt":
                os.chmod(dst, int(cfg["targets"][target_os].get("bin_mode", 0o755)))
            staged.append(dst)
            staged_names.add(out_name)

    manifest_rel = str(spec["manifest"])
    manifest_path = confine_repo_path(root, manifest_rel)
    fmt = str(spec.get("format", ""))
    expected_from_manifest: set[str] = set()
    if fmt in ("deb", "rpm"):
        expected_from_manifest = extract_nfpm_binaries(manifest_path)
    elif fmt == "msi":
        expected_from_manifest = extract_wix_binaries(manifest_path)
    missing_from_stage = sorted(expected_from_manifest - staged_names)
    if missing_from_stage:
        raise FileNotFoundError(
            f"missing staged binary referenced by {manifest_rel} for installer {installer!r}: {missing_from_stage}"
        )
    return staged


def load_wix_service_vars(root: Path = ROOT) -> dict[str, str]:
    services_path = confine_repo_path(root, WINDOWS_SERVICES_REL)
    if not services_path.is_file():
        return {}
    decl = json.loads(services_path.read_text("utf-8"))
    wsl_plugin = decl.get("wsl_plugin", {})
    dll_name = wsl_plugin.get("dll_name")
    if not isinstance(dll_name, str) or not dll_name.strip():
        raise ValueError(f"{WINDOWS_SERVICES_REL} missing wsl_plugin.dll_name")
    return {"WindowsWslPluginDll": dll_name.strip()}


def extract_wix_binaries(path: Path, wix_vars: dict[str, str] | None = None) -> set[str]:
    resolved_vars = load_wix_service_vars(ROOT) if wix_vars is None else wix_vars
    tree = ET.parse(path)
    names: set[str] = set()
    for elem in tree.getroot().iter():
        if not elem.tag.endswith("File"):
            continue
        src = elem.attrib.get("Source", "")
        if "$(var.BinDir)" not in src:
            continue
        leaf = src.replace("\\", "/").rsplit("/", 1)[-1].strip()
        if leaf and resolved_vars:
            leaf = WIX_VAR_REF_RE.sub(
                lambda match: resolved_vars.get(match.group(1), match.group(0)),
                leaf,
            )
        if leaf:
            names.add(leaf)
    return names


def extract_nfpm_binaries(path: Path) -> set[str]:
    return set(NFPM_BIN_SRC_RE.findall(path.read_text("utf-8")))


def check_component_manifest_drift(
    root: Path = ROOT,
    components_path: Path | None = None,
    wix_paths: list[Path] | None = None,
    nfpm_paths: list[Path] | None = None,
) -> list[str]:
    cfg = load_components_config(root, components_path=components_path)
    known: set[str] = set()
    for comp in cfg.get("components", []):
        known.add(str(comp["artifact_stem"]))
        known.add(str(comp["package"]))
        for os_name in comp.get("os", []):
            known.add(component_filename(comp, str(os_name), cfg))
        for alias in comp.get("aliases", []):
            known.add(str(alias))

    drift_cfg = cfg.get("drift_checks", {})
    w_paths = (
        wix_paths
        if wix_paths is not None
        else [confine_repo_path(root, p) for p in drift_cfg.get("wix_manifests", [])]
    )
    n_paths = (
        nfpm_paths
        if nfpm_paths is not None
        else [confine_repo_path(root, p) for p in drift_cfg.get("nfpm_manifests", [])]
    )

    wix_vars = load_wix_service_vars(root)
    referenced: set[str] = set()
    for wp in w_paths:
        referenced |= extract_wix_binaries(wp, wix_vars=wix_vars)
    for np in n_paths:
        referenced |= extract_nfpm_binaries(np)

    missing = sorted(referenced - known)
    if missing:
        raise ValueError(f"packaging manifests reference programs absent from components.toml: {missing}")

    if wix_paths is None and nfpm_paths is None and isinstance(cfg.get("installers"), dict):
        for inst_id, inst_spec in cfg["installers"].items():
            fmt = str(inst_spec.get("format", ""))
            manifest_path = confine_repo_path(root, str(inst_spec["manifest"]))
            os_name = str(inst_spec["os"])
            declared_bins: set[str] = set()
            for comp in components_for_installer(cfg, str(inst_id)):
                declared_bins.update(installer_expected_filenames(comp, os_name, cfg))
            if fmt in ("deb", "rpm"):
                manifest_bins = extract_nfpm_binaries(manifest_path)
            elif fmt == "msi":
                manifest_bins = extract_wix_binaries(manifest_path)
            else:
                continue
            extra_in_manifest = sorted(manifest_bins - declared_bins)
            if extra_in_manifest:
                raise ValueError(
                    f"{inst_spec['manifest']} references binaries not registered for installer {inst_id!r} in components.toml: {extra_in_manifest}"
                )
            missing_in_manifest = sorted(
                component_filename(comp, os_name, cfg)
                for comp in components_for_installer(cfg, str(inst_id))
                if not any(
                    fname in manifest_bins
                    for fname in installer_expected_filenames(comp, os_name, cfg)
                )
            )
            if missing_in_manifest:
                raise ValueError(
                    f"{inst_spec['manifest']} omits components registered for installer {inst_id!r} in components.toml: {missing_in_manifest}"
                )

    return sorted(referenced)


def validate_components_config(
    root: Path = ROOT, components_path: Path | None = None
) -> dict[str, Any]:
    cfg = load_components_config(root, components_path=components_path)
    load_brand_contract(root, cfg)
    load_dist_contract(root, cfg)
    targets = cfg.get("targets", {})
    archives = cfg.get("archives", {})
    if not targets or not archives or not cfg.get("artefact_kinds"):
        raise ValueError("components.toml must declare targets, archives, and artefact_kinds")
    binaries_target_kinds = validate_binaries_targets(cfg)
    seen_pkgs: set[str] = set()
    user_count = 0
    server_count = 0
    for comp in cfg.get("components", []):
        for field in REQUIRED_COMPONENT_FIELDS:
            if field not in comp:
                raise ValueError(f"component entry missing field {field!r}: {comp}")
        pkg = str(comp["package"])
        if pkg in seen_pkgs:
            raise ValueError(f"duplicate component package in components.toml: {pkg}")
        seen_pkgs.add(pkg)
        mpath = confine_repo_path(root, str(comp["manifest_path"]))
        if not mpath.is_file():
            raise FileNotFoundError(f"component Cargo.toml missing: {mpath}")
        cargo_doc = tomllib.loads(mpath.read_text("utf-8"))
        actual_pkg = str(cargo_doc.get("package", {}).get("name", ""))
        if actual_pkg != pkg:
            raise ValueError(f"{comp['manifest_path']} declares package {actual_pkg!r}, expected {pkg!r}")
        if not bool(comp["workspace"]) and not (mpath.parent / "Cargo.lock").is_file():
            raise FileNotFoundError(f"standalone component missing Cargo.lock next to {mpath}")
        for os_name in comp["os"]:
            if os_name not in targets:
                raise ValueError(f"component {pkg} declares unknown OS {os_name!r}")
        for arc in comp["archives"]:
            if arc not in archives:
                raise ValueError(f"component {pkg} declares unknown archive {arc!r}")
        for inst in comp.get("installers", []):
            inst_spec = installer_spec(cfg, str(inst))
            if str(inst_spec["os"]) not in comp["os"]:
                raise ValueError(
                    f"component {pkg} ships in installer {inst!r} for {inst_spec['os']!r} "
                    f"but declares os {list(comp['os'])}"
                )
            _ = component_filename(comp, str(inst_spec["os"]), cfg)
        if "user" in comp["archives"]:
            user_count += 1
        if "server" in comp["archives"]:
            server_count += 1
    referenced = check_component_manifest_drift(root=root, components_path=components_path)
    return {
        "component_count": len(seen_pkgs),
        "user_count": user_count,
        "server_count": server_count,
        "packaging_referenced": len(referenced),
        "binaries_target_kinds": binaries_target_kinds,
    }
