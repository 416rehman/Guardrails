# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Support matrix checks, upgrade hop calculation, release manifest, and artefact collection."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib
from typing import Any

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from asset_kind_tools import binaries_target_component
from chart_tools import validate_oci_digest
from component_tools import (
    REPO_SLUG_RE,
    ROOT,
    classify_artefact_name,
    confine_repo_path as _confine_repo_path,
    load_components_config,
    release_uri_for_asset,
    sha256_file,
)
from config_tools import (
    COMMIT_SHA_RE,
    compare_semver,
    load_lifecycle_contract,
    load_support_contract,
    parse_semver,
    tier1_agents,
)
from oci_tools import component_digests, load_digests, oci_artefacts
from sbom_tools import load_fips_policy
from trust_tools import _extract_dist_oidc, format_utc_now


def build_support_matrix(root: Path = ROOT) -> dict[str, Any]:
    support = load_support_contract(root)
    os_section = support["os"]
    cells: list[dict[str, str]] = []
    for os_name in ("linux", "windows", "macos"):
        spec = os_section[os_name]
        for target in spec.get("architectures", []):
            cells.append({"tier": f"tier{spec['tier']}", "os": os_name, "target": target})
    platform = support["platform"]
    contracts = {c["name"]: c["version"] for c in support["compatibility_matrix"]["contracts"]}
    return {
        "schema_version": "grdr.support-matrix.v1",
        "support_schema": support["schema"],
        "tier1_cells": cells,
        "object_stores_tier1": platform["object_stores"]["tier1"],
        "kubernetes_supported": platform["kubernetes"]["supported_versions"],
        "helm_minimum": platform["kubernetes"]["helm_min_v3"],
        "postgresql_major": platform["databases"]["postgresql_major"],
        "nats_minimum": platform["bus"]["distributed"],
        "contracts": contracts,
        "agents_tier1": tier1_agents(root),
        "agents_supported_minor_window": support["agents"]["supported_minor_window"],
    }


def check_workflow_matrix_coverage(
    matrix: dict[str, Any], workflow_paths: list[Path]
) -> list[str]:
    targets_in_matrix: set[str] = set()
    has_unconditional_target_flag = False
    for p in workflow_paths:
        lines = p.read_text("utf-8").splitlines()
        in_matrix_include = False
        has_target_cmd = False
        conditional_target = False
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if stripped == "matrix:":
                in_matrix_include = True
            elif in_matrix_include and re.match(r"^(?:-\s+)?target:\s*([A-Za-z0-9_.-]+)\s*$", stripped):
                m = re.match(r"^(?:-\s+)?target:\s*([A-Za-z0-9_.-]+)\s*$", stripped)
                if m:
                    targets_in_matrix.add(m.group(1))
            elif in_matrix_include and stripped in ("steps:", "runs-on:"):
                in_matrix_include = False
            if re.search(r"cargo\s+build\b.*--target\b", line):
                has_target_cmd = True
            if 'OS_KIND" = "linux"' in line and 'ARCH_KIND" = "x86_64"' in line:
                conditional_target = True
        if has_target_cmd and not conditional_target:
            has_unconditional_target_flag = True

    missing: list[str] = []
    for cell in matrix["tier1_cells"]:
        target = cell["target"]
        if target not in targets_in_matrix:
            missing.append(f"Tier 1 target missing from release/verify CI matrix include: {target}")
    if not has_unconditional_target_flag:
        missing.append("build-binaries must pass --target unconditionally for every matrix cell")
    return missing


def compute_upgrade_hops(
    from_ver: str, to_ver: str, lts_versions: list[str] | None = None
) -> list[str]:
    cmp = compare_semver(from_ver, to_ver)
    if cmp > 0:
        raise ValueError(f"downgrade not permitted: {from_ver} -> {to_ver}")
    if cmp == 0:
        return [to_ver]

    f_maj, f_min, _ = parse_semver(from_ver)
    t_maj, t_min, _ = parse_semver(to_ver)
    if f_maj != t_maj:
        raise ValueError(f"cross-major direct hop requires explicit major boundary plan: {from_ver} -> {to_ver}")

    lts_set = set(lts_versions or [])
    hops: list[str] = []
    cur_min = f_min
    while cur_min < t_min:
        next_min = min(cur_min + 2, t_min)
        for cand_min in range(cur_min + 1, next_min + 1):
            cand_str = f"{t_maj}.{cand_min}.0"
            if cand_str in lts_set and cand_min < next_min:
                next_min = cand_min
                break
        hop_ver = to_ver if next_min == t_min else f"{t_maj}.{next_min}.0"
        hops.append(hop_ver)
        cur_min = next_min
    if not hops:
        hops.append(to_ver)
    return hops


def mark_binaries_target(
    artefact: dict[str, Any], components_cfg: dict[str, Any]
) -> dict[str, Any]:
    """Adds the release component file's answer: may a self-updating install install this asset."""
    component = binaries_target_component(components_cfg, str(artefact["kind"]))
    marked = {key: value for key, value in artefact.items() if key not in ("binaries_target", "component")}
    marked["binaries_target"] = component is not None
    if component is not None:
        marked["component"] = component
    return marked


def build_release_manifest(
    bundle_version: str,
    commit_sha: str,
    channel: str,
    artefacts: list[dict[str, Any]],
    root: Path = ROOT,
    component_digests: dict[str, str] | None = None,
) -> dict[str, Any]:
    lifecycle = load_lifecycle_contract(root)
    allowed_channels = lifecycle["channels"]["allowed"]
    if not COMMIT_SHA_RE.match(commit_sha):
        raise ValueError(f"commit must be 40-char lowercase hex: {commit_sha}")
    if channel not in allowed_channels:
        raise ValueError(f"invalid release channel {channel!r}; expected one of {allowed_channels}")
    if not artefacts:
        raise ValueError("release manifest requires at least one artefact")

    support = load_support_contract(root)
    components_cfg = load_components_config(root)
    artefacts = [mark_binaries_target(a, components_cfg) for a in artefacts]
    dist = tomllib.loads((root / "deploy" / "release" / "dist.toml").read_text("utf-8"))
    fips = load_fips_policy(root)
    tuf_path = _confine_repo_path(root, dist["trust"]["initial_root_path"])
    sigstore_path = _confine_repo_path(root, dist["trust"]["trusted_root_path"])
    tuf_doc = json.loads(tuf_path.read_text("utf-8"))

    contracts_map = {
        c["name"]: {"min": c["version"], "max": c["version"]}
        for c in support["compatibility_matrix"]["contracts"]
    }
    digest_pairs = "\n".join(
        f"{a['name']}:{a['sha256']}" for a in sorted(artefacts, key=lambda item: str(item["name"]))
    )
    bundle_sha256 = hashlib.sha256(digest_pairs.encode("utf-8")).hexdigest()

    cmvp_claimed = bool(fips.get("cmvp_validation_claimed", False))
    platforms_cfg = fips.get("platforms", {}) if isinstance(fips.get("platforms"), dict) else {}
    linux_plat = platforms_cfg.get("linux") if isinstance(platforms_cfg.get("linux"), dict) else {}
    active_platforms = [
        p
        for p in ("linux", "windows")
        if isinstance(platforms_cfg.get(p), dict) and platforms_cfg[p].get("cmvp_active") is True
    ]
    fips_module = (
        {
            "name": str(linux_plat["module_name"]),
            "certificate": str(linux_plat["cmvp_certificate"]),
            "platforms": active_platforms,
        }
        if cmvp_claimed and active_platforms and linux_plat.get("module_name") and linux_plat.get("cmvp_certificate")
        else None
    )

    max_hop = int(lifecycle["policy"]["max_upgrade_minor_hop"])
    t_maj, t_min, _ = parse_semver(bundle_version)
    min_upgrade_from = f"{t_maj}.{max(0, t_min - max_hop)}.0"
    oidc = _extract_dist_oidc(dist)

    # A registry artefact is recorded only after the release job signed and verified it in the registry.
    signed_all = all(bool(a.get("sigstore_bundle") or a.get("oci_digest")) for a in artefacts)
    components: dict[str, dict[str, Any]] = {
        "grdr-bundle": {
            "version": bundle_version,
            "sha256": bundle_sha256,
            "signed": signed_all,
        }
    }
    if component_digests:
        for comp_name, raw_digest in sorted(component_digests.items()):
            if not isinstance(comp_name, str) or not comp_name or comp_name != comp_name.strip():
                raise ValueError(f"invalid component name for oci_digest: {comp_name!r}")
            if comp_name in components:
                raise ValueError(f"component oci_digest cannot overwrite existing component {comp_name!r}")
            digest = validate_oci_digest(raw_digest, f"component {comp_name!r} oci_digest")
            components[comp_name] = {
                "version": bundle_version,
                "sha256": digest.removeprefix("sha256:"),
                "oci_digest": digest,
                "signed": signed_all,
            }

    return {
        "schema_version": "grdr.release-manifest.v1",
        "bundle_version": bundle_version,
        "commit": commit_sha,
        "released_at": format_utc_now(),
        "channel": channel,
        "avoid": False,
        "platform_signed": all(bool(a.get("platform_signature_present")) for a in artefacts),
        "wire_major": 1,
        "schema_rev": 1,
        "fips_module": fips_module,
        "fips_status": "validated" if fips_module else "unvalidated-pending-sp-24-2",
        "trusted_root": {
            "tuf_root_version": int(tuf_doc["signed"]["version"]),
            "tuf_root_sha256": sha256_file(tuf_path),
            "sigstore_trusted_root_sha256": sha256_file(sigstore_path),
        },
        "oidc": oidc,
        "compat": {
            "contracts": contracts_map,
            "min_upgrade_from": min_upgrade_from,
            "required_stops": [],
            "postgresql_major": int(support["platform"]["databases"]["postgresql_major"]),
            "kubernetes_min": str(support["platform"]["kubernetes"]["supported_versions"][0]),
            "helm_min": str(support["platform"]["kubernetes"]["helm_min_v3"]),
        },
        "components": components,
        "artefacts": artefacts,
        "upgrade_paths": [
            {
                "from_version": min_upgrade_from,
                "to_version": bundle_version,
                "hops": compute_upgrade_hops(min_upgrade_from, bundle_version),
                "rollback_supported": True,
            }
        ],
    }


def build_upgrade_path_doc(
    version: str, manifest: dict[str, Any], root: Path = ROOT
) -> dict[str, Any]:
    support = load_support_contract(root)
    return {
        "version": version,
        "from": manifest["upgrade_paths"],
        "required_stops": manifest["compat"]["required_stops"],
        "min_backup_age_h": 24,
        "tested": {
            "kubernetes": support["platform"]["kubernetes"]["supported_versions"],
            "postgresql_major": manifest["compat"]["postgresql_major"],
            "nats": support["platform"]["bus"]["distributed"],
            "object_stores": support["platform"]["object_stores"]["tier1"],
            "helm_min": manifest["compat"]["helm_min"],
        },
    }


def unsigned_install_label(components_cfg: dict[str, Any], kind: str) -> str | None:
    for spec in components_cfg.get("artefact_kinds", {}).values():
        if spec["kind"] == kind and spec.get("unsigned_label"):
            return str(spec["unsigned_label"])
    return None


def collect_release_artefacts(
    dist_dir: Path,
    bundle_version: str,
    repo: str,
    out_file: Path | None = None,
    root: Path = ROOT,
    oci_digests: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    parse_semver(bundle_version)
    if not REPO_SLUG_RE.match(repo):
        raise ValueError(f"invalid repository slug: {repo!r}")
    if not dist_dir.is_dir():
        raise FileNotFoundError(f"release artefact directory missing: {dist_dir}")

    cfg = load_components_config(root)
    items: list[dict[str, Any]] = []
    for path in sorted(dist_dir.iterdir()):
        name = path.name
        if not path.is_file():
            continue
        classified = classify_artefact_name(name, bundle_version, root=root, components_cfg=cfg)
        if classified is None:
            continue
        kind, os_kind, arch_kind = classified
        digest = sha256_file(path)
        sig_path = path.with_name(f"{name}.sigstore.json")
        entry: dict[str, Any] = {
            "name": name,
            "kind": kind,
            "os": os_kind,
            "arch": arch_kind,
            "uri": release_uri_for_asset(name, bundle_version, repo, root=root, components_cfg=cfg),
            "sha256": digest,
            "size_bytes": max(1, path.stat().st_size),
            "platform_signature_present": False,
        }
        if sig_path.is_file():
            entry["sigstore_bundle"] = sig_path.name
        label = unsigned_install_label(cfg, kind)
        if label and not entry["platform_signature_present"]:
            entry["install_label"] = label
        items.append(mark_binaries_target(entry, cfg))
    if oci_digests is not None:
        items.extend(mark_binaries_target(entry, cfg) for entry in oci_artefacts(oci_digests))

    if out_file is not None:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(json.dumps(items, indent=2) + "\n", "utf-8")
    return items


def _component_digests_from_args(args: argparse.Namespace) -> dict[str, str]:
    digests: dict[str, str] = {}
    for raw in args.component_digest:
        if "=" not in raw:
            raise ValueError(f"--component-digest must be COMPONENT=SHA256, got {raw!r}")
        comp, digest = raw.split("=", 1)
        if not comp or comp != comp.strip():
            raise ValueError(f"--component-digest component name must not be empty or whitespace-padded: {comp!r}")
        if comp in digests:
            raise ValueError(f"duplicate --component-digest for component {comp!r}")
        digests[comp] = digest
    if args.oci_digests is not None:
        pushed = component_digests(load_digests(args.oci_digests))
        if pushed.keys() & digests.keys():
            raise ValueError("--component-digest names a component the --oci-digests file also records")
        digests.update(pushed)
    return digests


def run_build_manifest(args: argparse.Namespace) -> int:
    artefacts = json.loads(args.artefacts_json.read_text("utf-8"))
    manifest = build_release_manifest(
        args.version,
        args.commit,
        args.channel,
        artefacts,
        component_digests=_component_digests_from_args(args) or None,
    )
    args.out_manifest.parent.mkdir(parents=True, exist_ok=True)
    args.out_manifest.write_text(json.dumps(manifest, indent=2) + "\n", "utf-8")
    upgrade_path = build_upgrade_path_doc(args.version, manifest)
    args.out_upgrade_path.parent.mkdir(parents=True, exist_ok=True)
    args.out_upgrade_path.write_text(json.dumps(upgrade_path, indent=2) + "\n", "utf-8")
    print(f"release-manifest PASS ({args.out_manifest})")
    return 0
