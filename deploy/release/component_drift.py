# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""WiX and NFPM manifest drift checks against deploy/release/components.toml."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

ROOT = Path(__file__).resolve().parents[2]
WINDOWS_SERVICES_REL = "deploy/packaging/windows/grdr-services.json"
NFPM_BIN_SRC_RE = re.compile(r"\$\{GRDR_BIN_DIR\}/([A-Za-z0-9_.-]+)")
WIX_SERVICE_VARS = {
    "WindowsWslPluginDll": ("wsl_plugin", "dll_name"),
    "WindowsAmsiProviderDll": ("amsi_provider", "dll_name"),
    "WslGuestPackage": ("wsl_guest", "package"),
}
WIX_VAR_REF_RE = re.compile(r"\$\(var\.([A-Za-z0-9_]+)\)")


def load_wix_service_vars(root: Path = ROOT) -> dict[str, str]:
    from component_tools import confine_repo_path

    services_path = confine_repo_path(root, WINDOWS_SERVICES_REL)
    if not services_path.is_file():
        return {}
    decl = json.loads(services_path.read_text("utf-8"))
    wix_vars: dict[str, str] = {}
    for wix_var, (section, field) in WIX_SERVICE_VARS.items():
        value = decl.get(section, {}).get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{WINDOWS_SERVICES_REL} missing {section}.{field}")
        wix_vars[wix_var] = value.strip()
    return wix_vars


def extract_wix_binaries(
    path: Path,
    wix_vars: dict[str, str] | None = None,
    include_guest_stage: bool = True,
) -> set[str]:
    resolved_vars = load_wix_service_vars(ROOT) if wix_vars is None else wix_vars
    tree = ET.parse(path)
    names: set[str] = set()
    for elem in tree.getroot().iter():
        if not elem.tag.endswith("File"):
            continue
        src = elem.attrib.get("Source", "")
        in_bin = "$(var.BinDir)" in src
        in_guest = include_guest_stage and "$(var.WslGuestStageDir)" in src
        if not in_bin and not in_guest:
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
    from component_tools import component_filename, confine_repo_path, load_components_config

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
    return sorted(referenced)
