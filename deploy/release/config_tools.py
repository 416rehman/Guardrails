# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Release config, Cargo workspace self-dependency checks, and contract drift validation."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import tomllib
from typing import Any

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from component_tools import (
    ROOT,
    confine_repo_path as _confine_repo_path,
    sha256_file,
)
from installer_tools import validate_components_config
from sbom_tools import load_fips_policy
from trust_tools import (
    _extract_dist_oidc,
    max_root_expires_days,
    validate_sigstore_trusted_root,
    validate_tuf_root_doc,
)

SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?\Z")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}\Z")
CARGO_DEP_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")
AGENT_SUPPORT_REL = Path("contracts") / "interface" / "generated" / "agent-support.json"


def _parse_prerelease_token(tok: str) -> tuple[int, int | str]:
    return (0, int(tok)) if tok.isdigit() else (1, tok)


def parse_semver(ver: str) -> tuple[int, int, int]:
    if not SEMVER_RE.match(ver):
        raise ValueError(f"invalid SemVer: {ver}")
    core = ver.split("-", 1)[0]
    parts = core.split(".")
    return (int(parts[0]), int(parts[1]), int(parts[2]))


def compare_semver(a: str, b: str) -> int:
    if not SEMVER_RE.match(a) or not SEMVER_RE.match(b):
        raise ValueError(f"invalid SemVer comparison: {a!r} vs {b!r}")
    a_core, _, a_pre = a.partition("-")
    b_core, _, b_pre = b.partition("-")
    a_nums = tuple(int(x) for x in a_core.split("."))
    b_nums = tuple(int(x) for x in b_core.split("."))
    if a_nums != b_nums:
        return -1 if a_nums < b_nums else 1
    if not a_pre and not b_pre:
        return 0
    if not a_pre:
        return 1
    if not b_pre:
        return -1
    a_ids = [_parse_prerelease_token(t) for t in a_pre.split(".")]
    b_ids = [_parse_prerelease_token(t) for t in b_pre.split(".")]
    for ai, bi in zip(a_ids, b_ids):
        if ai != bi:
            return -1 if ai < bi else 1
    return -1 if len(a_ids) < len(b_ids) else (1 if len(a_ids) > len(b_ids) else 0)


def load_lifecycle_contract(root: Path = ROOT) -> dict[str, Any]:
    return tomllib.loads((root / "lifecycle.toml").read_text("utf-8"))


def load_support_contract(root: Path = ROOT) -> dict[str, Any]:
    return tomllib.loads((root / "contracts" / "support.toml").read_text("utf-8"))


def tier1_agents(root: Path = ROOT) -> list[str]:
    """Agent ids whose catalogue entry declares `support_tier: tier1` (generated list)."""
    doc = json.loads((root / AGENT_SUPPORT_REL).read_text("utf-8"))
    return sorted(a["id"] for a in doc["agents"] if a["support_tier"] == "tier1")


def _cargo_lock_package_version(root: Path, pkg_name: str) -> str:
    lock_path = root / "Cargo.lock"
    if not lock_path.is_file():
        raise FileNotFoundError(f"missing Cargo.lock at {lock_path}")
    in_pkg = False
    cur_name: str | None = None
    cur_ver: str | None = None
    for raw in lock_path.read_text("utf-8").splitlines():
        line = raw.strip()
        if line == "[[package]]":
            if in_pkg and cur_name == pkg_name and cur_ver:
                return cur_ver
            in_pkg = True
            cur_name = None
            cur_ver = None
            continue
        if not in_pkg:
            continue
        if line.startswith("name = "):
            cur_name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("version = "):
            cur_ver = line.split("=", 1)[1].strip().strip('"')
    if in_pkg and cur_name == pkg_name and cur_ver:
        return cur_ver
    raise ValueError(f"package `{pkg_name}` not found in Cargo.lock")


def check_lifecycle_and_support_drift(root: Path = ROOT) -> None:
    version_file = (root / "deploy" / "release" / "VERSION").read_text("utf-8").strip()
    lifecycle = load_lifecycle_contract(root)
    support = load_support_contract(root)
    dist = tomllib.loads((root / "deploy" / "release" / "dist.toml").read_text("utf-8"))

    if support.get("lifecycle_contract") != "lifecycle.toml":
        raise ValueError("contracts/support.toml lifecycle_contract must equal 'lifecycle.toml'")
    if lifecycle.get("support_contract") != "contracts/support.toml":
        raise ValueError("lifecycle.toml support_contract must equal 'contracts/support.toml'")
    if lifecycle.get("upgrade_path_contract") != "contracts/upgrade-path.json":
        raise ValueError("lifecycle.toml upgrade_path_contract must equal 'contracts/upgrade-path.json'")
    if "release_policy" in support:
        raise ValueError("contracts/support.toml must not define [release_policy] (moved to lifecycle.toml)")

    lc_cur = lifecycle["current"]
    sup_cm = support["compatibility_matrix"]
    if "sensor_skew_behind" in sup_cm or "sensor_skew_ahead" in sup_cm:
        raise ValueError("contracts/support.toml must not define sensor_skew_* (moved to lifecycle.toml)")
    if lc_cur["version"] != version_file:
        raise ValueError(f"lifecycle.toml [current].version ({lc_cur['version']}) != VERSION ({version_file})")
    if int(lc_cur["wire_major"]) != int(sup_cm["wire_major"]):
        raise ValueError("lifecycle.toml wire_major diverges from contracts/support.toml")
    if int(lc_cur["schema_rev"]) != int(sup_cm["schema_rev"]):
        raise ValueError("lifecycle.toml schema_rev diverges from contracts/support.toml")

    channels = lifecycle["channels"]
    allowed_channels = list(channels["allowed"])
    default_channel = str(channels["default"])
    if default_channel not in allowed_channels:
        raise ValueError(f"lifecycle.toml default channel {default_channel!r} not in allowed {allowed_channels}")
    if dist.get("channel_default") != default_channel:
        raise ValueError(
            f"deploy/release/dist.toml channel_default ({dist.get('channel_default')!r}) != lifecycle.toml ({default_channel!r})"
        )

    links = dist.get("links", {})
    if links.get("compatibility_matrix") != "contracts/support.toml":
        raise ValueError("deploy/release/dist.toml [links].compatibility_matrix must be 'contracts/support.toml'")
    manifest_schema_rel = str(links.get("release_manifest_schema", ""))
    if support.get("manifest_schema") != manifest_schema_rel:
        raise ValueError(
            f"contracts/support.toml manifest_schema ({support.get('manifest_schema')!r}) != dist.toml ({manifest_schema_rel!r})"
        )

    schema_doc = json.loads(_confine_repo_path(root, manifest_schema_rel).read_text("utf-8"))
    schema_channels = schema_doc.get("properties", {}).get("channel", {}).get("enum", [])
    if list(schema_channels) != allowed_channels:
        raise ValueError(
            f"release-manifest.schema.json channel enum {schema_channels} != lifecycle.toml {allowed_channels}"
        )

    rusqlite_ver = _cargo_lock_package_version(root, "rusqlite")
    expected_sqlite = f"rusqlite-{rusqlite_ver}"
    actual_sqlite = str(support["platform"]["databases"].get("sqlite_embedded_via", ""))
    if actual_sqlite != expected_sqlite:
        raise ValueError(
            f"contracts/support.toml sqlite_embedded_via ({actual_sqlite!r}) != Cargo.lock ({expected_sqlite!r})"
        )

    if (root / "upgrade-path.json").exists():
        raise ValueError("root upgrade-path.json must not exist; single source is contracts/upgrade-path.json")
    up_path = root / "contracts" / "upgrade-path.json"
    if not up_path.is_file():
        raise ValueError("missing contracts/upgrade-path.json")
    up_doc = json.loads(up_path.read_text("utf-8"))
    lc_pol = lifecycle["policy"]
    lc_skew = lifecycle["sensor_skew"]
    if (
        up_doc.get("schema") != "grdr.upgrade-path.v1"
        or up_doc.get("generated_from") != "lifecycle.toml"
        or up_doc.get("current_version") != lc_cur["version"]
        or up_doc.get("current_line") != lc_cur["release_line"]
        or int(up_doc.get("max_upgrade_minor_hop", -1)) != int(lc_pol["max_upgrade_minor_hop"])
        or int(up_doc.get("rollback_window_minors", -1)) != int(lc_pol["rollback_window_minors"])
        or int(up_doc.get("lts_interval_minors", -1)) != int(lc_pol["lts_interval_minors"])
        or up_doc.get("default_channel") != default_channel
        or up_doc.get("channels") != allowed_channels
        or up_doc.get("sensor_skew")
        != {"behind_minors": int(lc_skew["behind_minors"]), "ahead_minors": int(lc_skew["ahead_minors"])}
    ):
        raise ValueError("contracts/upgrade-path.json diverges from lifecycle.toml")

    op_fmt = root / "web" / "apps" / "operator" / "src" / "operatorFormat.ts"
    if op_fmt.is_file():
        text = op_fmt.read_text("utf-8")
        m = re.search(r"export const RELEASE_CHANNEL_OPTIONS[^=]*=\s*\[(.*?)\];", text, re.S)
        if not m:
            raise ValueError("missing RELEASE_CHANNEL_OPTIONS in web/apps/operator/src/operatorFormat.ts")
        ui_channels = re.findall(r'value:\s*"([a-z0-9_-]+)"', m.group(1))
        if ui_channels != allowed_channels:
            raise ValueError(
                f"Operator UI RELEASE_CHANNEL_OPTIONS {ui_channels} != lifecycle.toml {allowed_channels}"
            )


def _expand_workspace_paths(
    root_resolved: Path, raw_patterns: Any, *, require_existing: bool
) -> list[Path]:
    if not isinstance(raw_patterns, list):
        raise ValueError("Cargo.toml [workspace] members/exclude must be lists")
    paths: list[Path] = []
    for raw in raw_patterns:
        pattern = str(raw).strip()
        if not pattern:
            continue
        if any(ch in pattern for ch in "*?["):
            for match in sorted(root_resolved.glob(pattern)):
                resolved = match.resolve()
                if resolved.is_relative_to(root_resolved):
                    paths.append(resolved)
            continue
        candidate = _confine_repo_path(root_resolved, pattern)
        if require_existing and not candidate.exists():
            raise ValueError(f"configured Cargo workspace member does not exist: {pattern}")
        if candidate.exists():
            paths.append(candidate)
    return paths


def _collect_cargo_manifests(root: Path, pkg_paths: list[str]) -> list[Path]:
    root_resolved = root.resolve()
    root_cargo_path = root_resolved / "Cargo.toml"
    if not root_cargo_path.is_file():
        raise FileNotFoundError(f"missing root Cargo.toml at {root_cargo_path}")
    root_cargo = tomllib.loads(root_cargo_path.read_text("utf-8"))
    workspace = root_cargo.get("workspace", {})
    if not isinstance(workspace, dict):
        raise ValueError("root Cargo.toml [workspace] must be a table")
    excluded = set(_expand_workspace_paths(root_resolved, workspace.get("exclude", []), require_existing=False))

    manifests: dict[Path, Path] = {}
    if isinstance(root_cargo.get("package"), dict):
        manifests[root_cargo_path] = root_cargo_path
    for member_dir in _expand_workspace_paths(root_resolved, workspace.get("members", []), require_existing=True):
        if member_dir in excluded or not member_dir.is_dir():
            continue
        manifest = (member_dir / "Cargo.toml").resolve()
        if manifest.is_file():
            manifests[manifest] = manifest
    for pkg_path in pkg_paths:
        manifest = (_confine_repo_path(root_resolved, pkg_path) / "Cargo.toml").resolve()
        if manifest.is_file():
            manifests[manifest] = manifest
    return [manifests[path] for path in sorted(manifests)]


def _iter_cargo_dep_tables(cargo_doc: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    scopes: list[tuple[str, dict[str, Any]]] = [("", cargo_doc)]
    target_table = cargo_doc.get("target")
    if isinstance(target_table, dict):
        for target_cfg, target_sections in target_table.items():
            if isinstance(target_sections, dict):
                scopes.append((f"target.{target_cfg}.", target_sections))
    return [
        (f"{prefix}{section}", scope[section])
        for prefix, scope in scopes
        for section in CARGO_DEP_SECTIONS
        if isinstance(scope.get(section), dict)
    ]


def _check_cargo_self_dependencies(root: Path, pkg_paths: list[str]) -> None:
    root_resolved = root.resolve()
    for manifest_path in _collect_cargo_manifests(root_resolved, pkg_paths):
        cargo_doc = tomllib.loads(manifest_path.read_text("utf-8"))
        pkg_name = cargo_doc.get("package", {}).get("name")
        if not isinstance(pkg_name, str) or not pkg_name:
            continue
        manifest_dir = manifest_path.parent.resolve()
        rel_manifest = manifest_path.relative_to(root_resolved).as_posix()
        for section_label, dep_table in _iter_cargo_dep_tables(cargo_doc):
            for dep_key, dep_spec in dep_table.items():
                if dep_key != pkg_name or not isinstance(dep_spec, dict):
                    continue
                if dep_spec.get("package", dep_key) != pkg_name:
                    continue
                raw_path = dep_spec.get("path")
                same_dir = isinstance(raw_path, str) and (manifest_dir / raw_path).resolve() == manifest_dir
                if same_dir or dep_spec.get("workspace") is True:
                    raise ValueError(
                        f"{rel_manifest} [{section_label}] declares un-aliased self-dependency '{dep_key}' "
                        f"(use a distinct dependency key with package = \"{pkg_name}\" to prevent release-please cycles)"
                    )


def check_release_configs(root: Path = ROOT) -> dict[str, Any]:
    version_file = (root / "deploy" / "release" / "VERSION").read_text("utf-8").strip()
    if not SEMVER_RE.match(version_file):
        raise ValueError(f"invalid deploy/release/VERSION: {version_file}")

    rp_cfg = json.loads((root / "deploy" / "release" / "release-please-config.json").read_text("utf-8"))
    rp_manifest = json.loads((root / "deploy" / "release" / ".release-please-manifest.json").read_text("utf-8"))

    if "bootstrap-sha" in rp_cfg:
        bootstrap_sha = rp_cfg["bootstrap-sha"]
        if not isinstance(bootstrap_sha, str) or not COMMIT_SHA_RE.match(bootstrap_sha):
            raise ValueError(
                f"release-please-config.json bootstrap-sha must be a 40-char lowercase hex commit SHA: {bootstrap_sha!r}"
            )

    packages = rp_cfg.get("packages", {})
    if not packages or "." not in packages:
        raise ValueError("release-please-config.json must configure root '.' and workspace packages")
    if packages["."].get("version-file") != "deploy/release/VERSION":
        raise ValueError("release-please-config.json root '.' must set version-file='deploy/release/VERSION'")
    if rp_manifest.get(".") != version_file:
        raise ValueError(f".release-please-manifest.json['.'] ({rp_manifest.get('.')}) != VERSION ({version_file})")

    surfaces = tomllib.loads((root / "contracts" / "surfaces.toml").read_text("utf-8")).get("crates", {})
    for pkg_path in packages:
        if pkg_path not in rp_manifest:
            raise ValueError(f"package '{pkg_path}' missing from .release-please-manifest.json")
        full = _confine_repo_path(root, pkg_path)
        if not full.exists():
            raise ValueError(f"configured release-please package path does not exist: {pkg_path}")
        if pkg_path.startswith("crates/"):
            crate_name = pkg_path.split("/", 1)[1]
            meta = surfaces.get(crate_name, {})
            if meta.get("publish") is False or not meta:
                raise ValueError(f"unpublished/internal crate '{pkg_path}' must not be in release-please-config.json")

    _check_cargo_self_dependencies(root, list(packages))

    dist = tomllib.loads((root / "deploy" / "release" / "dist.toml").read_text("utf-8"))
    _extract_dist_oidc(dist, root=root)
    tuf_path = _confine_repo_path(root, dist["trust"]["initial_root_path"])
    sigstore_path = _confine_repo_path(root, dist["trust"]["trusted_root_path"])
    validate_tuf_root_doc(
        json.loads(tuf_path.read_text("utf-8")),
        max_expires_days=max_root_expires_days(root),
    )
    validate_sigstore_trusted_root(json.loads(sigstore_path.read_text("utf-8")))

    checklist = tomllib.loads((root / "deploy" / "release" / "checklist.toml").read_text("utf-8"))
    if checklist.get("gates", {}).get("fips", {}).get("forbid_macos_fips_claim") is not True:
        raise ValueError("checklist.toml must forbid macOS FIPS claim")

    fips = load_fips_policy(root)
    if fips["platforms"]["macos"]["fips_supported"] is not False:
        raise ValueError("security/fips-policy.toml must mark macOS fips_supported = false")
    if fips["platforms"]["macos"]["cmvp_certificate"]:
        raise ValueError("security/fips-policy.toml must not specify macOS CMVP certificate")

    check_lifecycle_and_support_drift(root)
    comp_summary = validate_components_config(root=root)

    return {
        "bundle_version": version_file,
        "package_count": len(packages),
        "component_count": comp_summary["component_count"],
        "tuf_root_sha256": sha256_file(tuf_path),
        "sigstore_trusted_root_sha256": sha256_file(sigstore_path),
    }
