# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""CycloneDX 1.6 workspace SBOM generation and FIPS cross-check validation."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tomllib
from typing import Any

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from security_tools import (
    FUZZ_TARGET_BLOCK_RE,
    GRYPE_PINNED_DIGESTS,
    check_fuzz_targets_parity,
    check_grype_report,
    install_grype_verified,
    verify_binary_architecture,
    verify_containerfile_hardening,
)

ROOT = Path(__file__).resolve().parents[2]

__all__ = [
    "FUZZ_TARGET_BLOCK_RE",
    "GRYPE_PINNED_DIGESTS",
    "ROOT",
    "check_fuzz_targets_parity",
    "check_grype_report",
    "cross_check_sbom",
    "generate_workspace_sbom",
    "install_grype_verified",
    "load_cargo_metadata",
    "load_fips_policy",
    "validate_fips_sbom_document",
    "verify_binary_architecture",
    "verify_containerfile_hardening",
]


def load_fips_policy(root: Path = ROOT) -> dict[str, Any]:
    return tomllib.loads((root / "security" / "fips-policy.toml").read_text("utf-8"))


def validate_fips_sbom_document(
    sbom_doc: dict[str, Any], target_os: str, fips_enabled: bool, root: Path = ROOT
) -> None:
    fips_policy = load_fips_policy(root)
    prop_mod = fips_policy["sbom"]["component_property"]
    prop_cert = fips_policy["sbom"]["certificate_property"]
    cmvp_claimed = bool(fips_policy.get("cmvp_validation_claimed", False))
    platform_cfg = fips_policy.get("platforms", {}).get(target_os, {})
    platform_cmvp_active = bool(platform_cfg.get("cmvp_active", False))

    props: dict[str, str] = {}
    for prop in sbom_doc.get("metadata", {}).get("component", {}).get("properties", []):
        props[str(prop.get("name", ""))] = str(prop.get("value", ""))

    if target_os == "macos":
        if prop_mod in props or prop_cert in props or "grdr:fips:profile" in props:
            raise ValueError("macOS artefact SBOM must never carry a FIPS module, profile, or CMVP claim")
        return

    if target_os not in ("linux", "windows"):
        raise ValueError(f"unsupported FIPS target_os check: {target_os}")

    has_cmvp_props = bool(props.get(prop_mod) or props.get(prop_cert))
    if not fips_enabled:
        if has_cmvp_props:
            raise ValueError(f"non-FIPS {target_os} SBOM must not carry CMVP claims")
        return

    if cmvp_claimed and platform_cmvp_active:
        if not props.get(prop_mod):
            raise ValueError(f"{target_os} FIPS SBOM missing '{prop_mod}' property")
        if not props.get(prop_cert):
            raise ValueError(f"{target_os} FIPS SBOM missing '{prop_cert}' property")
    else:
        if props.get(prop_cert) or props.get(prop_mod):
            raise ValueError(
                f"{target_os} FIPS SBOM must not claim CMVP module/certificate while cmvp_validation_claimed=false"
            )
        if props.get("grdr:fips:profile") != "fips":
            raise ValueError(f"{target_os} FIPS SBOM missing grdr:fips:profile='fips'")
        if props.get("grdr:fips:cmvp-status") != "unvalidated-pending-sp-24-2":
            raise ValueError(
                f"{target_os} FIPS SBOM must declare grdr:fips:cmvp-status='unvalidated-pending-sp-24-2'"
            )


def _load_cargo_lock_hashes(
    root: Path, manifest_paths: list[Path] | None = None
) -> dict[tuple[str, str], str]:
    lock_candidates = [root / "Cargo.lock"]
    for mpath in manifest_paths or []:
        resolved = mpath if mpath.is_absolute() else (root / mpath)
        lock_candidates.append(resolved.parent / "Cargo.lock")
    out: dict[tuple[str, str], str] = {}
    seen: set[Path] = set()
    for lock_path in lock_candidates:
        resolved_lock = lock_path.resolve()
        if resolved_lock in seen or not resolved_lock.is_file():
            continue
        seen.add(resolved_lock)
        lock_data = tomllib.loads(resolved_lock.read_text("utf-8"))
        for pkg in lock_data.get("package", []):
            name = str(pkg.get("name", ""))
            version = str(pkg.get("version", ""))
            checksum = str(pkg.get("checksum", ""))
            if name and version and checksum:
                out[(name, version)] = checksum
    return out


def _run_cargo_metadata(
    cwd: Path,
    fips_enabled: bool = False,
    target_triple: str | None = None,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    cmd = ["cargo", "metadata", "--locked", "--format-version", "1"]
    if manifest_path is not None:
        cmd.extend(["--manifest-path", str(manifest_path)])
    if target_triple:
        cmd.extend(["--filter-platform", target_triple])
    if fips_enabled:
        cmd.extend(["--features", "grdr-crypto/fips"])
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, encoding="utf-8", check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"cargo metadata failed ({proc.returncode}): {(proc.stderr or '').strip()}")
    return json.loads(proc.stdout)


def load_cargo_metadata(
    root: Path = ROOT,
    fips_enabled: bool = False,
    target_triple: str | None = None,
    manifest_paths: list[Path] | None = None,
) -> dict[str, Any]:
    base = _run_cargo_metadata(root, fips_enabled=fips_enabled, target_triple=target_triple)
    if not manifest_paths:
        return base
    pkg_by_id: dict[str, dict[str, Any]] = {p["id"]: p for p in base.get("packages", [])}
    nodes_by_id: dict[str, dict[str, Any]] = {
        n["id"]: n for n in base.get("resolve", {}).get("nodes", [])
    }
    members: list[str] = list(base.get("workspace_members", []))
    seen_members = set(members)
    for mpath in manifest_paths:
        resolved = mpath if mpath.is_absolute() else (root / mpath)
        extra = _run_cargo_metadata(
            root, fips_enabled=False, target_triple=target_triple, manifest_path=resolved
        )
        for p in extra.get("packages", []):
            pkg_by_id.setdefault(p["id"], p)
        for n in extra.get("resolve", {}).get("nodes", []):
            nodes_by_id.setdefault(n["id"], n)
        for mid in extra.get("workspace_members", []):
            if mid not in seen_members:
                seen_members.add(mid)
                members.append(mid)
    merged = dict(base)
    merged["packages"] = list(pkg_by_id.values())
    merged["workspace_members"] = members
    merged.setdefault("resolve", {})
    merged["resolve"] = dict(merged["resolve"])
    merged["resolve"]["nodes"] = list(nodes_by_id.values())
    return merged


def _select_root_package_ids(
    pkg_by_id: dict[str, dict[str, Any]],
    member_ids: set[str],
    packages: list[str] | None,
) -> list[str]:
    if not packages:
        return list(member_ids)
    wanted = set(packages)
    roots = [pid for pid, pkg in pkg_by_id.items() if pkg.get("name") in wanted and pid in member_ids]
    found_names = {pkg_by_id[pid]["name"] for pid in roots}
    if len(found_names) != len(wanted):
        missing = sorted(wanted - found_names)
        raise ValueError(f"requested SBOM root packages not found in workspace: {missing}")
    return roots


def generate_workspace_sbom(
    out_path: Path,
    bundle_version: str,
    target_os: str,
    target_triple: str,
    fips_enabled: bool = False,
    packages: list[str] | None = None,
    root: Path = ROOT,
    cargo_metadata_doc: dict[str, Any] | None = None,
    manifest_paths: list[Path] | None = None,
) -> dict[str, Any]:
    fips_policy = load_fips_policy(root)
    if target_os == "macos" and fips_enabled:
        raise ValueError("macOS carries no FIPS build or claim")

    meta = cargo_metadata_doc or load_cargo_metadata(
        root=root,
        fips_enabled=fips_enabled,
        target_triple=target_triple,
        manifest_paths=manifest_paths,
    )
    lock_hashes = _load_cargo_lock_hashes(root, manifest_paths=manifest_paths)

    pkg_by_id = {pkg["id"]: pkg for pkg in meta.get("packages", [])}
    resolve_nodes = {n["id"]: n for n in meta.get("resolve", {}).get("nodes", [])}

    member_ids = set(meta.get("workspace_members", []))
    selected_roots = _select_root_package_ids(pkg_by_id, member_ids, packages)

    visited: set[str] = set()
    queue = list(selected_roots)
    while queue:
        cur = queue.pop(0)
        if cur in visited or cur not in pkg_by_id:
            continue
        visited.add(cur)
        node = resolve_nodes.get(cur)
        if node:
            for dep in node.get("deps", []):
                dep_id = dep.get("pkg")
                if dep_id and dep_id not in visited:
                    queue.append(dep_id)

    components: list[dict[str, Any]] = []
    bom_refs: dict[str, str] = {}
    seen_purls: set[str] = set()
    for pid in sorted(visited, key=lambda i: (pkg_by_id[i]["name"], pkg_by_id[i]["version"], i)):
        pkg = pkg_by_id[pid]
        name = pkg["name"]
        ver = pkg["version"]
        purl = f"pkg:cargo/{name}@{ver}"
        bom_refs[pid] = purl
        if purl in seen_purls:
            continue
        seen_purls.add(purl)
        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "version": ver,
            "purl": purl,
        }
        lic = pkg.get("license")
        if lic:
            comp["licenses"] = [{"expression": lic}]
        digest = lock_hashes.get((name, ver))
        if digest:
            comp["hashes"] = [{"alg": "SHA-256", "content": digest}]
        components.append(comp)

    dep_map: dict[str, set[str]] = {}
    for pid in visited:
        ref = bom_refs[pid]
        node = resolve_nodes.get(pid, {})
        bucket = dep_map.setdefault(ref, set())
        for d in node.get("deps", []):
            dep_id = d.get("pkg")
            if dep_id in bom_refs:
                bucket.add(bom_refs[dep_id])
    dependencies: list[dict[str, Any]] = [
        {"ref": ref, "dependsOn": sorted(deps)} for ref, deps in sorted(dep_map.items())
    ]

    props: list[dict[str, str]] = [
        {"name": "grdr:target-triple", "value": target_triple},
        {"name": "grdr:target-os", "value": target_os},
    ]
    cmvp_claimed = bool(fips_policy.get("cmvp_validation_claimed", False))
    platform_active = bool(fips_policy.get("platforms", {}).get(target_os, {}).get("cmvp_active", False))
    if fips_enabled and target_os in ("linux", "windows"):
        props.append({"name": "grdr:fips:profile", "value": "fips"})
        if cmvp_claimed and platform_active:
            props.append(
                {
                    "name": fips_policy["sbom"]["component_property"],
                    "value": fips_policy["platforms"][target_os]["module_name"],
                }
            )
            props.append(
                {
                    "name": fips_policy["sbom"]["certificate_property"],
                    "value": fips_policy["platforms"][target_os]["cmvp_certificate"],
                }
            )
        else:
            props.append({"name": "grdr:fips:cmvp-status", "value": "unvalidated-pending-sp-24-2"})

    serial_seed = hashlib.sha256(f"{bundle_version}:{target_triple}:{len(components)}".encode("utf-8")).hexdigest()
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial_seed[:8]}-{serial_seed[8:12]}-4{serial_seed[13:16]}-8{serial_seed[17:20]}-{serial_seed[20:32]}",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "grdr",
                "version": bundle_version,
                "properties": props,
            }
        },
        "components": components,
        "dependencies": dependencies,
    }
    validate_fips_sbom_document(doc, target_os, fips_enabled, root=root)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2) + "\n", "utf-8")
    return doc


def cross_check_sbom(
    sbom_doc: dict[str, Any],
    target_triple: str,
    fips_enabled: bool = False,
    packages: list[str] | None = None,
    root: Path = ROOT,
    cargo_metadata_doc: dict[str, Any] | None = None,
    manifest_paths: list[Path] | None = None,
) -> int:
    if sbom_doc.get("bomFormat") != "CycloneDX":
        raise ValueError("SBOM must use bomFormat='CycloneDX'")
    components = sbom_doc.get("components", [])
    if not isinstance(components, list) or not components:
        raise ValueError("CycloneDX SBOM must contain non-empty 'components'")

    meta = cargo_metadata_doc or load_cargo_metadata(
        root=root,
        fips_enabled=fips_enabled,
        target_triple=target_triple,
        manifest_paths=manifest_paths,
    )
    lock_hashes = _load_cargo_lock_hashes(root, manifest_paths=manifest_paths)
    pkg_by_id = {pkg["id"]: pkg for pkg in meta.get("packages", [])}
    resolve_nodes = {n["id"]: n for n in meta.get("resolve", {}).get("nodes", [])}

    member_ids = set(meta.get("workspace_members", []))
    roots = _select_root_package_ids(pkg_by_id, member_ids, packages)
    expected: set[tuple[str, str]] = set()
    queue = list(roots)
    seen: set[str] = set()
    while queue:
        cur = queue.pop(0)
        if cur in seen or cur not in pkg_by_id:
            continue
        seen.add(cur)
        pkg = pkg_by_id[cur]
        expected.add((pkg["name"], pkg["version"]))
        for dep in resolve_nodes.get(cur, {}).get("deps", []):
            dep_id = dep.get("pkg")
            if dep_id:
                queue.append(dep_id)

    sbom_by_nv: dict[tuple[str, str], dict[str, Any]] = {}
    for comp in components:
        sbom_by_nv[(str(comp.get("name", "")), str(comp.get("version", "")))] = comp

    missing = sorted(expected - set(sbom_by_nv))
    if missing:
        raise ValueError(f"SBOM missing resolved Cargo components: {missing[:10]}")

    for nv in expected:
        expected_hash = lock_hashes.get(nv)
        if not expected_hash:
            continue
        hashes = {h.get("alg"): h.get("content") for h in sbom_by_nv[nv].get("hashes", [])}
        if hashes.get("SHA-256") != expected_hash:
            raise ValueError(f"Cargo.lock SHA-256 mismatch in SBOM for {nv[0]}@{nv[1]}")
    return len(expected)
