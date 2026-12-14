# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Release config, support.toml matrix drift, TUF/Sigstore roots, manifest, and SBOM CLI."""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib
from typing import Any
from urllib.parse import urlsplit

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from archive_tools import (
    check_release_bundle_completeness,
    pack_release_assets,
    stage_release_dist,
    verify_rebuilder_pairs,
)
from component_tools import (
    bundle_tag_for_version,
    classify_artefact_name,
    components_for_installer,
    confine_repo_path as _confine_repo_path,
    list_archive_sbom_targets,
    list_installer_packages_for,
    list_packages_for,
    list_standalone_entries,
    load_components_config,
    release_uri_for_asset,
    sha256_file,
    stage_installer_bins,
    support_triple_map,
    validate_components_config,
)
from sbom_tools import (
    check_fuzz_targets_parity,
    check_grype_report,
    cross_check_sbom,
    generate_workspace_sbom,
    install_grype_verified,
    load_fips_policy,
    validate_fips_sbom_document,
    verify_binary_architecture,
    verify_containerfile_hardening,
)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_HOMEBREW_TEMPLATE = ROOT / "deploy" / "packaging" / "homebrew" / "grdr.rb.in"
DEFAULT_DIST_TOML = ROOT / "deploy" / "release" / "dist.toml"
DEFAULT_BRAND_TOML = ROOT / "contracts" / "interface" / "brand" / "brand.toml"
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?\Z")
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
SHA256_PREFIX_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}\Z")
KID_RE = re.compile(r"^kid_[0-9a-f]{16}\Z")
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
CARGO_DEP_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")
TUF_ROLE_ORDER = (
    "root",
    "timestamp",
    "snapshot",
    "targets",
    "binaries",
    "content",
    "content_detection",
    "content_policy",
    "content_adapters",
    "content_dictionary",
    "intel_base",
    "intel_rapid",
    "rollout",
    "fleet",
    "post_quantum",
    "mirror",
)
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def _canonical_root_signed_message(signed: dict[str, Any]) -> bytes:
    keys = signed.get("keys", {})
    roles = signed.get("roles", {})
    unknown_roles = set(roles) - set(TUF_ROLE_ORDER)
    if unknown_roles:
        raise ValueError(f"unknown TUF role(s) in root: {sorted(unknown_roles)}")
    canonical_keys: dict[str, Any] = {}
    for kid in sorted(keys):
        key_obj = keys[kid]
        entry: dict[str, Any] = {
            "key_id": str(key_obj["key_id"]),
            "public_key_b64": str(key_obj["public_key_b64"]),
        }
        if key_obj.get("purposes"):
            entry["purposes"] = list(key_obj["purposes"])
        canonical_keys[kid] = entry
    canonical_roles: dict[str, Any] = {}
    for role_name in TUF_ROLE_ORDER:
        if role_name in roles:
            role_obj = roles[role_name]
            canonical_roles[role_name] = {
                "key_ids": list(role_obj["key_ids"]),
                "threshold": int(role_obj["threshold"]),
            }
    canonical_signed = {
        "root_kind": str(signed["root_kind"]),
        "version": int(signed["version"]),
        "expires": str(signed["expires"]),
        "keys": canonical_keys,
        "roles": canonical_roles,
    }
    raw = json.dumps(canonical_signed, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return b"grdr.sig.v1\x00tuf.metadata.v1\x00" + raw


def _verify_ed25519_signature(pub_bytes: bytes, message: bytes, sig_bytes: bytes) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        node_bin = shutil.which("node")
        if not node_bin:
            raise RuntimeError("Ed25519 signature verification requires Python cryptography or Node.js")
        spki_der = ED25519_SPKI_PREFIX + pub_bytes
        payload = json.dumps({
            "spki_b64": base64.b64encode(spki_der).decode("ascii"),
            "msg_b64": base64.b64encode(message).decode("ascii"),
            "sig_b64": base64.b64encode(sig_bytes).decode("ascii"),
        })
        js = (
            "const c=require('crypto'),fs=require('fs');"
            "const d=JSON.parse(fs.readFileSync(0,'utf8'));"
            "const k=c.createPublicKey({key:Buffer.from(d.spki_b64,'base64'),format:'der',type:'spki'});"
            "process.exit(c.verify(null,Buffer.from(d.msg_b64,'base64'),k,Buffer.from(d.sig_b64,'base64'))?0:2);"
        )
        proc = subprocess.run(
            [node_bin, "-e", js],
            input=payload,
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0:
            return True
        if proc.returncode == 2:
            return False
        raise RuntimeError(
            f"Node.js Ed25519 verification failed (exit {proc.returncode}): {(proc.stderr or '').strip()}"
        )
    try:
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, message)
        return True
    except (InvalidSignature, ValueError):
        return False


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


def format_utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_timestamp(value: str) -> datetime:
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        raise ValueError(f"timestamp missing UTC timezone: {value}")
    return dt.astimezone(timezone.utc)


def load_lifecycle_contract(root: Path = ROOT) -> dict[str, Any]:
    return tomllib.loads((root / "lifecycle.toml").read_text("utf-8"))


def load_support_contract(root: Path = ROOT) -> dict[str, Any]:
    return tomllib.loads((root / "contracts" / "support.toml").read_text("utf-8"))


AGENT_SUPPORT_REL = Path("contracts") / "interface" / "generated" / "agent-support.json"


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
        raise ValueError(f"deploy/release/dist.toml channel_default ({dist.get('channel_default')!r}) != lifecycle.toml ({default_channel!r})")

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
        or up_doc.get("sensor_skew") != {"behind_minors": int(lc_skew["behind_minors"]), "ahead_minors": int(lc_skew["ahead_minors"])}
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


def max_root_expires_days(root: Path = ROOT) -> int:
    limits = tomllib.loads((root / "contracts" / "limits.toml").read_text("utf-8"))
    value = limits.get("airgap", {}).get("max_root_expires_days")
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError("contracts/limits.toml: airgap.max_root_expires_days must be a positive integer")
    return value


def validate_tuf_root_doc(
    tuf_doc: dict[str, Any],
    now: datetime | None = None,
    max_expires_days: int | None = None,
) -> None:
    if "signed" not in tuf_doc or "signatures" not in tuf_doc:
        raise ValueError("TUF root must contain 'signed' and 'signatures'")
    signed = tuf_doc["signed"]
    if signed.get("root_kind") != "project":
        raise ValueError("deploy/release/tuf/1.root.json must have root_kind='project'")
    if int(signed.get("version", 0)) < 1:
        raise ValueError("TUF root version must be >= 1")
    expires_raw = signed.get("expires")
    if not isinstance(expires_raw, str) or not expires_raw.strip():
        raise ValueError("TUF root missing 'expires'")
    expires = parse_utc_timestamp(expires_raw)
    ref_now = now or datetime.now(timezone.utc)
    if expires <= ref_now:
        raise ValueError(f"TUF root expired at {expires_raw}")
    cap_days = max_expires_days if max_expires_days is not None else max_root_expires_days()
    if isinstance(cap_days, bool) or not isinstance(cap_days, int) or cap_days < 1:
        raise ValueError("TUF root max_expires_days must be a positive integer")
    max_expires = ref_now + timedelta(days=cap_days)
    if expires > max_expires:
        raise ValueError(f"TUF root expiry {expires_raw} exceeds max lifetime {cap_days} days from {ref_now.isoformat()}")

    keys = signed.get("keys", {})
    roles = signed.get("roles", {})
    if "fleet" in roles:
        raise ValueError("D-37 project root must not contain deployment 'fleet' role")

    decoded_keys: dict[str, bytes] = {}
    for kid, key_obj in keys.items():
        if not KID_RE.match(kid) or key_obj.get("key_id") != kid:
            raise ValueError(f"malformed TUF key entry '{kid}'")
        pub_raw = base64.b64decode(str(key_obj.get("public_key_b64", "")), validate=True)
        if len(pub_raw) != 32:
            raise ValueError(f"TUF Ed25519 public key '{kid}' must decode to 32 bytes")
        expected_kid = f"kid_{hashlib.sha256(pub_raw).hexdigest()[:16]}"
        if kid != expected_kid:
            raise ValueError(f"TUF key_id '{kid}' does not match public key SHA-256 ({expected_kid})")
        decoded_keys[kid] = pub_raw

    for critical_role in ("root", "targets", "binaries"):
        role = roles.get(critical_role)
        if not role or int(role.get("threshold", 0)) < 2:
            raise ValueError(f"TUF role '{critical_role}' must enforce threshold >= 2")
        kids = role.get("key_ids", [])
        if len(set(kids)) < int(role["threshold"]):
            raise ValueError(f"TUF role '{critical_role}' distinct key_ids below threshold")
        for kid in kids:
            if kid not in keys:
                raise ValueError(f"TUF role '{critical_role}' references missing key '{kid}'")

    root_kids = set(roles["root"]["key_ids"])
    pipeline_kids = set(roles["targets"]["key_ids"]) | set(roles["binaries"]["key_ids"])
    if root_kids & pipeline_kids:
        raise ValueError("offline 'root' keys must remain separate from targets/binaries keys")

    seen_online_kids: set[str] = set()
    for online_role in ("timestamp", "snapshot", "content", "rollout"):
        role = roles.get(online_role)
        if not role or int(role.get("threshold", 0)) < 1 or not role.get("key_ids"):
            raise ValueError(f"TUF online role '{online_role}' missing key_ids or threshold")
        for kid in role["key_ids"]:
            if kid not in keys:
                raise ValueError(f"TUF online role '{online_role}' references missing key '{kid}'")
            if kid in root_kids or kid in pipeline_kids:
                raise ValueError(f"TUF online role '{online_role}' reused offline/pipeline key '{kid}'")
            if kid in seen_online_kids:
                raise ValueError(f"TUF online role '{online_role}' reused another online role key '{kid}'")
            seen_online_kids.add(kid)

    root_role = roles["root"]
    signed_msg = _canonical_root_signed_message(signed)
    valid_kids: set[str] = set()
    valid_pubkeys: set[bytes] = set()
    for sig in tuf_doc["signatures"]:
        kid = sig.get("keyid")
        if kid in root_kids and kid not in valid_kids and sig.get("sig"):
            sig_bytes = base64.b64decode(str(sig["sig"]), validate=True)
            if len(sig_bytes) != 64:
                raise ValueError(f"TUF signature for '{kid}' must decode to 64 bytes")
            pub_bytes = decoded_keys[kid]
            if pub_bytes in valid_pubkeys:
                continue
            if _verify_ed25519_signature(pub_bytes, signed_msg, sig_bytes):
                valid_kids.add(kid)
                valid_pubkeys.add(pub_bytes)
    if len(valid_pubkeys) < int(root_role["threshold"]):
        raise ValueError("TUF root signatures count below root role threshold")


def validate_sigstore_trusted_root(doc: dict[str, Any]) -> None:
    if doc.get("mediaType") != "application/vnd.dev.sigstore.trustedroot+json;version=0.1":
        raise ValueError("unexpected sigstore trusted_root mediaType")
    for log_section in ("tlogs", "ctlogs"):
        entries = doc.get(log_section)
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"sigstore trusted_root missing non-empty '{log_section}'")
        for idx, entry in enumerate(entries):
            raw_b64 = entry.get("publicKey", {}).get("rawBytes", "")
            spki_der = base64.b64decode(str(raw_b64), validate=True) if raw_b64 else b""
            if len(spki_der) < 44 or spki_der[0] != 0x30:
                raise ValueError(f"sigstore '{log_section}[{idx}].publicKey.rawBytes' must be non-empty ASN.1 DER SPKI")
            kid_b64 = entry.get("logId", {}).get("keyId", "")
            kid_raw = base64.b64decode(str(kid_b64), validate=True) if kid_b64 else b""
            if len(kid_raw) != 32:
                raise ValueError(f"sigstore '{log_section}[{idx}].logId.keyId' must decode to 32 bytes")
            base_url = str(entry.get("baseUrl", ""))
            if (log_section == "ctlogs" or base_url == "https://rekor.sigstore.dev") and kid_raw != hashlib.sha256(spki_der).digest():
                raise ValueError(f"sigstore '{log_section}[{idx}].logId.keyId' must equal base64 SHA-256(SPKI)")

    for auth_section in ("certificateAuthorities", "timestampAuthorities"):
        entries = doc.get(auth_section)
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"sigstore trusted_root missing non-empty '{auth_section}'")
        for idx, entry in enumerate(entries):
            certs = entry.get("certChain", {}).get("certificates", [])
            if not isinstance(certs, list) or not certs:
                raise ValueError(f"sigstore '{auth_section}[{idx}].certChain.certificates' must not be empty")
            for c_idx, cert in enumerate(certs):
                cert_b64 = cert.get("rawBytes", "")
                cert_der = base64.b64decode(str(cert_b64), validate=True) if cert_b64 else b""
                if len(cert_der) < 100 or cert_der[0] != 0x30:
                    raise ValueError(
                        f"sigstore '{auth_section}[{idx}].certChain.certificates[{c_idx}].rawBytes' invalid DER X.509 cert"
                    )


def _extract_dist_oidc(dist: dict[str, Any], root: Path | None = None) -> dict[str, str]:
    signing = dist.get("signing")
    if not isinstance(signing, dict):
        raise ValueError("deploy/release/dist.toml missing [signing] section")
    fields = ("sigstore_oidc_issuer", "workflow_repository", "workflow_path", "source_ref")
    values: dict[str, str] = {}
    for field in fields:
        val = str(signing.get(field, "")).strip()
        if not val:
            raise ValueError(f"deploy/release/dist.toml [signing].{field} must be non-empty")
        values[field] = val
    if not values["sigstore_oidc_issuer"].startswith("https://"):
        raise ValueError("deploy/release/dist.toml [signing].sigstore_oidc_issuer must use https://")
    if root is not None:
        wf_path = _confine_repo_path(root, values["workflow_path"])
        if not wf_path.is_file():
            raise ValueError(
                f"deploy/release/dist.toml [signing].workflow_path not found: {values['workflow_path']}"
            )
    return {
        "issuer": values["sigstore_oidc_issuer"],
        "repository": values["workflow_repository"],
        "workflow_path": values["workflow_path"],
        "source_ref": values["source_ref"],
    }


PLACEHOLDER_TOKEN_RE = re.compile(r"@([A-Z0-9_]+)@")
DEFAULT_BRAND_REL = "contracts/interface/brand/brand.toml"
DEFAULT_DIST_REL = "deploy/release/dist.toml"


def _sh_single_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def _sh_write_file_body(value: str, sentinel: str) -> str:
    normalized = value.replace("\r\n", "\n")
    if normalized.endswith("\n") and f"\n{sentinel}\n" not in f"\n{normalized}":
        return f"  cat <<'{sentinel}' > \"$1\"\n{normalized}{sentinel}"
    return f"  printf '%s' {_sh_single_quote(normalized)} > \"$1\""


def _escape_identity_regex(uri: str) -> str:
    return re.sub(r"([.^$*+?()\[\]{}|\\])", r"\\\1", uri)


def _render_token_template(template_text: str, mapping: dict[str, str], label: str) -> str:
    missing_keys = [k for k in mapping if f"@{k}@" not in template_text]
    if missing_keys:
        raise ValueError(f"{label} template missing expected placeholder(s): {', '.join(missing_keys)}")

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in mapping:
            raise ValueError(f"{label} template contains unsupported placeholder @{key}@")
        return mapping[key]

    return PLACEHOLDER_TOKEN_RE.sub(_replace, template_text).replace("\r\n", "\n")


def render_user_install(
    manifest_path: Path,
    out_dir: Path,
    *,
    root: Path = ROOT,
    brand_path: Path | None = None,
    dist_path: Path | None = None,
    script_template_path: Path | None = None,
    unit_template_path: Path | None = None,
) -> tuple[Path, Path]:
    manifest = json.loads(manifest_path.read_text("utf-8"))
    bundle_version = str(manifest.get("bundle_version", "")).strip()
    if not SEMVER_RE.match(bundle_version):
        raise ValueError(f"release manifest has invalid bundle_version: {bundle_version!r}")

    components_cfg = load_components_config(root)
    templates_cfg = components_cfg.get("templates", {})
    default_script_rel = str(templates_cfg.get("user_install_script", "")).strip()
    default_unit_rel = str(templates_cfg.get("user_systemd_unit", "")).strip()
    if not default_script_rel or not default_unit_rel:
        raise ValueError("components.toml missing [templates] entries for user install")

    resolved_brand_path = brand_path or (root / DEFAULT_BRAND_REL)
    resolved_dist_path = dist_path or (root / DEFAULT_DIST_REL)
    resolved_script_tpl = script_template_path or _confine_repo_path(root, default_script_rel)
    resolved_unit_tpl = unit_template_path or _confine_repo_path(root, default_unit_rel)

    brand = tomllib.loads(resolved_brand_path.read_text("utf-8"))
    dist = tomllib.loads(resolved_dist_path.read_text("utf-8"))

    namespace = str(brand.get("identity", {}).get("namespace", "")).strip()
    display_name = str(
        brand.get("display", {}).get("name")
        or brand.get("identity", {}).get("product_name")
        or ""
    ).strip()
    unit_prefix = str(brand.get("os_identity", {}).get("linux_systemd_unit_prefix", "")).strip()
    if not namespace or not display_name or not unit_prefix:
        raise ValueError("brand contract must define namespace, display name, and linux_systemd_unit_prefix")

    release_origin = str(dist.get("endpoints", {}).get("release_origin", "")).strip().rstrip("/")
    if not release_origin:
        raise ValueError("distribution config missing [endpoints].release_origin")
    oidc = _extract_dist_oidc(dist, root=None if dist_path is not None else root)
    parsed_origin = urlsplit(release_origin)
    origin_base = (
        f"{parsed_origin.scheme}://{parsed_origin.netloc}"
        if parsed_origin.scheme and parsed_origin.netloc
        else release_origin
    )
    identity_uri = f"{origin_base}/{oidc['repository']}/{oidc['workflow_path'].lstrip('/')}@{oidc['source_ref']}"
    identity_regexp = f"^{_escape_identity_regex(identity_uri)}$"

    trusted_root_rel = str(dist.get("trust", {}).get("trusted_root_path", "")).strip()
    if not trusted_root_rel:
        raise ValueError("distribution config missing [trust].trusted_root_path")
    if dist_path is not None and (dist_path.parent / trusted_root_rel).is_file():
        trusted_root_path = _confine_repo_path(dist_path.parent, trusted_root_rel)
    else:
        trusted_root_path = _confine_repo_path(root, trusted_root_rel)
    trusted_root_bytes = trusted_root_path.read_bytes()
    json.loads(trusted_root_bytes.decode("utf-8"))
    trusted_root_sha256 = sha256_file(trusted_root_path)

    linux_triples = {
        arch: triple
        for triple, (target_os, arch) in support_triple_map(root).items()
        if target_os == "linux"
    }
    linux_user_archives: dict[str, dict[str, Any]] = {}
    for entry in manifest.get("artefacts", []):
        if (
            isinstance(entry, dict)
            and entry.get("kind") == "user-archive"
            and entry.get("os") == "linux"
        ):
            arch = str(entry.get("arch", "")).strip()
            if arch in linux_triples:
                linux_user_archives[arch] = entry
    if not linux_user_archives:
        raise ValueError("release manifest contains no Linux user-archive artefact")

    def _archive_fields(arch: str) -> tuple[str, str, str, str]:
        triple = linux_triples.get(arch, "")
        entry = linux_user_archives.get(arch)
        if entry is None:
            return triple, "", "", ""
        name = str(entry.get("name", "")).strip()
        digest = str(entry.get("sha256", "")).strip()
        bundle_name = str(entry.get("sigstore_bundle") or f"{name}.sigstore.json").strip()
        if not name or not HEX64_RE.match(digest) or not bundle_name:
            raise ValueError(f"invalid Linux {arch} user-archive manifest entry: {entry!r}")
        return triple, name, digest, bundle_name

    triple_x86_64, archive_x86_64, sha_x86_64, sig_x86_64 = _archive_fields("x86_64")
    triple_aarch64, archive_aarch64, sha_aarch64, sig_aarch64 = _archive_fields("aarch64")

    cli_bin = namespace
    hook_bin = f"{namespace}-hook"
    daemon_bin = f"{namespace}-daemon"
    unit_name = f"{unit_prefix}-daemon.service"
    user_daemon_exec_target = f"%h/.local/share/{namespace}/bin/{daemon_bin}"

    unit_text = _render_token_template(
        resolved_unit_tpl.read_text("utf-8"),
        {
            "PRODUCT_NAME": display_name,
            "DAEMON_BIN": user_daemon_exec_target,
        },
        "systemd user unit",
    )

    script_filename = "install.sh"
    script_text = _render_token_template(
        resolved_script_tpl.read_text("utf-8"),
        {
            "DISPLAY_NAME": display_name,
            "NAMESPACE": namespace,
            "CLI_BIN": cli_bin,
            "HOOK_BIN": hook_bin,
            "DAEMON_BIN": daemon_bin,
            "SYSTEMD_UNIT_NAME": unit_name,
            "BUNDLE_VERSION": bundle_version,
            "TAG_PREFIX": f"{namespace}-v",
            "SCRIPT_FILENAME": script_filename,
            "RELEASE_ORIGIN": release_origin,
            "TRIPLE_X86_64": triple_x86_64,
            "ARCHIVE_X86_64": archive_x86_64,
            "SHA256_X86_64": sha_x86_64,
            "SIG_BUNDLE_X86_64": sig_x86_64,
            "TRIPLE_AARCH64": triple_aarch64,
            "ARCHIVE_AARCH64": archive_aarch64,
            "SHA256_AARCH64": sha_aarch64,
            "SIG_BUNDLE_AARCH64": sig_aarch64,
            "COSIGN_OIDC_ISSUER": oidc["issuer"],
            "COSIGN_IDENTITY_REGEXP": identity_regexp,
            "EXPECTED_REPOSITORY": oidc["repository"],
            "EXPECTED_WORKFLOW": oidc["workflow_path"],
            "EXPECTED_REF": oidc["source_ref"],
            "TRUSTED_ROOT_SHA256": trusted_root_sha256,
            "WRITE_TRUSTED_ROOT_BODY": _sh_write_file_body(
                trusted_root_bytes.decode("utf-8"),
                "__USER_INSTALL_TRUSTED_ROOT_EOF__",
            ),
            "WRITE_USER_UNIT_BODY": _sh_write_file_body(
                unit_text,
                "__USER_INSTALL_SYSTEMD_UNIT_EOF__",
            ),
        },
        "user-install script",
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    script_out = out_dir / script_filename
    unit_out = out_dir / unit_name
    script_out.write_bytes(script_text.encode("utf-8"))
    unit_out.write_bytes(unit_text.encode("utf-8"))
    try:
        os.chmod(script_out, 0o755)
        os.chmod(unit_out, 0o644)
    except OSError:
        pass
    return script_out, unit_out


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


def build_release_manifest(
    bundle_version: str,
    commit_sha: str,
    channel: str,
    artefacts: list[dict[str, Any]],
    root: Path = ROOT,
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
        "components": {
            "grdr-bundle": {
                "version": bundle_version,
                "sha256": bundle_sha256,
                "signed": all(bool(a.get("sigstore_bundle")) for a in artefacts),
            }
        },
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


def _escape_ruby_string(value: str, field_name: str) -> str:
    if any(ch in value for ch in ("\n", "\r", "\0")):
        raise ValueError(f"{field_name} contains forbidden control characters")
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("#{", "\\#{")


def _ruby_formula_class(formula_name: str) -> str:
    parts = [part for part in re.split(r"[^A-Za-z0-9]+", formula_name) if part]
    if not parts:
        raise ValueError(f"cannot derive Ruby Formula class name from {formula_name!r}")
    class_name = "".join(part[0].upper() + part[1:] for part in parts)
    if not class_name[0].isalpha():
        raise ValueError(f"Ruby Formula class name must start with a letter: {class_name!r}")
    return class_name


def homebrew_tap_github_repo(homebrew_tap: str) -> str:
    tap = homebrew_tap.strip()
    if not REPO_SLUG_RE.match(tap):
        raise ValueError(f"invalid registries.homebrew_tap slug: {homebrew_tap!r}")
    owner, repo = tap.split("/", 1)
    tap_repo = repo if repo.startswith("homebrew-") else f"homebrew-{repo}"
    return f"{owner}/{tap_repo}"


def _resolve_homebrew_archive_entry(
    artefacts: list[dict[str, Any]],
    arch_kind: str,
    bundle_version: str,
    release_origin: str,
) -> tuple[str, str]:
    matches = [
        item
        for item in artefacts
        if isinstance(item, dict)
        and item.get("kind") == "user-archive"
        and item.get("os") == "macos"
        and item.get("arch") == arch_kind
    ]
    if not matches:
        raise ValueError(f"release manifest missing macos {arch_kind} user-archive artefact")
    if len(matches) > 1:
        raise ValueError(f"release manifest contains multiple macos {arch_kind} user-archive artefacts")
    entry = matches[0]
    sha256 = str(entry.get("sha256", "")).strip().lower()
    if not HEX64_RE.match(sha256):
        raise ValueError(f"invalid macos {arch_kind} user-archive sha256: {sha256!r}")
    raw_uri = str(entry.get("uri", "")).strip()
    if not raw_uri:
        name = str(entry.get("name", "")).strip()
        if not name:
            raise ValueError(f"macos {arch_kind} user-archive entry missing uri and name")
        url = f"{release_origin.rstrip('/')}/{bundle_tag_for_version(bundle_version)}/{name.lstrip('/')}"
    elif "://" in raw_uri:
        url = raw_uri
    else:
        url = f"{release_origin.rstrip('/')}/{raw_uri.lstrip('/')}"
    if not url.startswith("https://"):
        raise ValueError(f"macos {arch_kind} user-archive URL must use https://: {url!r}")
    return url, sha256


def render_homebrew_formula(
    manifest_path: Path,
    out_path: Path | None = None,
    *,
    dist_path: Path = DEFAULT_DIST_TOML,
    brand_path: Path = DEFAULT_BRAND_TOML,
    template_path: Path = DEFAULT_HOMEBREW_TEMPLATE,
) -> str:
    manifest = json.loads(manifest_path.read_text("utf-8"))
    bundle_version = str(manifest.get("bundle_version", "")).strip()
    parse_semver(bundle_version)

    dist = tomllib.loads(dist_path.read_text("utf-8"))
    brand = tomllib.loads(brand_path.read_text("utf-8"))

    tap_slug = str(dist.get("registries", {}).get("homebrew_tap", "")).strip()
    homebrew_tap_github_repo(tap_slug)
    release_origin = str(dist.get("endpoints", {}).get("release_origin", "")).strip()
    if not release_origin.startswith("https://"):
        raise ValueError(f"dist.toml endpoints.release_origin must use https://: {release_origin!r}")

    identity = brand.get("identity", {})
    links = brand.get("links", {})
    legal = brand.get("legal", {})
    namespace = str(identity.get("namespace", "")).strip()
    product_name = str(identity.get("product_name", "")).strip()
    description = str(identity.get("description", "")).strip()
    homepage = str(links.get("homepage", "")).strip()
    licence = str(legal.get("licence", "")).strip()
    for field_name, val in (
        ("identity.namespace", namespace),
        ("identity.product_name", product_name),
        ("identity.description", description),
        ("links.homepage", homepage),
        ("legal.licence", licence),
    ):
        if not val:
            raise ValueError(f"brand.toml missing required field {field_name}")
    if not homepage.startswith("https://"):
        raise ValueError(f"brand.toml links.homepage must use https://: {homepage!r}")
    if not re.match(r"^[a-z0-9][a-z0-9-]*\Z", namespace):
        raise ValueError(f"brand.toml identity.namespace invalid for Homebrew formula: {namespace!r}")

    artefacts = manifest.get("artefacts")
    if not isinstance(artefacts, list):
        raise ValueError("release manifest missing artefacts array")

    arm64_url, arm64_sha256 = _resolve_homebrew_archive_entry(
        artefacts, "aarch64", bundle_version, release_origin
    )
    x86_64_url, x86_64_sha256 = _resolve_homebrew_archive_entry(
        artefacts, "x86_64", bundle_version, release_origin
    )

    template = template_path.read_text("utf-8")
    replacements = {
        "@FORMULA_CLASS@": _ruby_formula_class(namespace),
        "@FORMULA_NAME@": namespace,
        "@NAMESPACE@": namespace,
        "@CLI_BIN@": namespace,
        "@DAEMON_BIN@": f"{namespace}-daemon",
        "@PRODUCT_NAME@": product_name,
        "@DESCRIPTION@": _escape_ruby_string(description, "identity.description"),
        "@HOMEPAGE@": _escape_ruby_string(homepage, "links.homepage"),
        "@LICENSE@": _escape_ruby_string(licence, "legal.licence"),
        "@ARM64_URL@": _escape_ruby_string(arm64_url, "aarch64.uri"),
        "@ARM64_SHA256@": arm64_sha256,
        "@X86_64_URL@": _escape_ruby_string(x86_64_url, "x86_64.uri"),
        "@X86_64_SHA256@": x86_64_sha256,
    }
    rendered = template
    for token, value in replacements.items():
        rendered = rendered.replace(token, value)
    unresolved = re.findall(r"@[A-Z0-9_]+@", rendered)
    if unresolved:
        raise ValueError(f"unsubstituted template placeholders in Homebrew formula: {unresolved}")

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, "utf-8", newline="\n")
    return rendered


def collect_release_artefacts(
    dist_dir: Path,
    bundle_version: str,
    repo: str,
    out_file: Path | None = None,
    root: Path = ROOT,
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
        items.append(entry)

    if out_file is not None:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(json.dumps(items, indent=2) + "\n", "utf-8")
    return items


def _ensure_rust_target(target_triple: str, root: Path = ROOT) -> None:
    tc_cfg = tomllib.loads((root / "rust-toolchain.toml").read_text("utf-8"))
    pinned_channel = str(tc_cfg["toolchain"]["channel"])
    proc = subprocess.run(["rustup", "target", "add", "--toolchain", pinned_channel, target_triple], check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"failed adding pinned target {target_triple} on toolchain {pinned_channel}")


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(newline="\n")
    parser = argparse.ArgumentParser(description="Guardrails ADR release pipeline utilities")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check-config")

    sm = sub.add_parser("support-matrix")
    sm.add_argument("--out", type=Path)
    sm.add_argument("--check-workflow", type=Path, action="append", default=[])

    fs = sub.add_parser("validate-fips-sbom")
    fs.add_argument("--sbom", type=Path, required=True)
    fs.add_argument("--os", choices=["linux", "windows", "macos"], required=True)
    fs.add_argument("--fips", action="store_true")

    rm = sub.add_parser("build-manifest")
    rm.add_argument("--version", required=True)
    rm.add_argument("--commit", required=True)
    rm.add_argument("--channel", default="stable")
    rm.add_argument("--artefacts-json", type=Path, required=True)
    rm.add_argument("--out-manifest", type=Path, required=True)
    rm.add_argument("--out-upgrade-path", type=Path, required=True)

    ca = sub.add_parser("collect-artefacts")
    ca.add_argument("--dist-dir", type=Path, required=True)
    ca.add_argument("--version", required=True)
    ca.add_argument("--repo", required=True)
    ca.add_argument("--out", type=Path, required=True)

    et = sub.add_parser("ensure-rust-target")
    et.add_argument("--target", required=True)

    va = sub.add_parser("verify-binary-arch")
    va.add_argument("--target", required=True)
    va.add_argument("--binary", type=Path, action="append", required=True)

    gs = sub.add_parser("generate-workspace-sbom")
    gs.add_argument("--out", type=Path, required=True)
    gs.add_argument("--version", required=True)
    gs.add_argument("--os", choices=["linux", "windows", "macos"], required=True)
    gs.add_argument("--target", required=True)
    gs.add_argument("--fips", action="store_true")
    gs.add_argument("--package", action="append", default=[])
    gs.add_argument("--manifest-path", type=Path, action="append", default=[])

    cs = sub.add_parser("cross-check-sbom")
    cs.add_argument("--sbom", type=Path, required=True)
    cs.add_argument("--target", required=True)
    cs.add_argument("--fips", action="store_true")
    cs.add_argument("--package", action="append", default=[])
    cs.add_argument("--manifest-path", type=Path, action="append", default=[])

    bt = sub.add_parser("bundle-tag")
    bt.add_argument("--version", required=True)

    lp = sub.add_parser("list-packages")
    lp_target = lp.add_mutually_exclusive_group(required=True)
    lp_target.add_argument("--os", choices=["linux", "windows", "macos"])
    lp_target.add_argument("--installer")
    lp.add_argument("--archive")
    lp.add_argument("--scope", choices=["workspace", "standalone", "fips-test", "all"], default="all")

    sb = sub.add_parser("stage-installer-bins")
    sb.add_argument("--installer", required=True)
    sb.add_argument("--target", required=True)
    sb.add_argument("--dest", type=Path, required=True)
    sb.add_argument("--bin-dir", type=Path, action="append", default=[])
    sb.add_argument("--no-verify-arch", action="store_true")

    lm = sub.add_parser("list-manifests")
    lm.add_argument("--os", choices=["linux", "windows", "macos"], required=True)
    lm.add_argument("--archive")

    ls = sub.add_parser("list-archive-sboms")
    ls.add_argument("--os", choices=["linux", "windows", "macos"], required=True)
    ls.add_argument("--target", required=True)
    ls.add_argument("--version", required=True)
    ls.add_argument("--fips", action="store_true")

    pa = sub.add_parser("pack-release-assets")
    pa.add_argument("--os", choices=["linux", "windows", "macos"], required=True)
    pa.add_argument("--target", required=True)
    pa.add_argument("--version", required=True)
    pa.add_argument("--source-date-epoch", type=int, required=True)
    pa.add_argument("--out-dir", type=Path, required=True)
    pa.add_argument("--fips", action="store_true")

    vr = sub.add_parser("verify-rebuilder")
    vr.add_argument("--version", required=True)
    vr.add_argument("--pair", action="append", required=True)
    vr.add_argument("--out", type=Path, required=True)

    sr = sub.add_parser("stage-release-dist")
    sr.add_argument("--in-dir", type=Path, required=True)
    sr.add_argument("--dist-dir", type=Path, required=True)
    sr.add_argument("--version", required=True)
    sr.add_argument("--attestation", type=Path)

    cb = sub.add_parser("check-release-bundle")
    cb.add_argument("--manifest", type=Path, required=True)
    cb.add_argument("--dist-dir", type=Path, required=True)
    cb.add_argument("--bundle-dir", type=Path, required=True)
    cb.add_argument("--no-require-signatures", action="store_true")
    cb.add_argument("--print-upload-files", action="store_true")

    vc = sub.add_parser("verify-containerfile")
    vc.add_argument("--path", type=Path, action="append", required=True)

    ru = sub.add_parser("render-user-install")
    ru.add_argument("--manifest", type=Path, required=True)
    ru.add_argument("--out", type=Path, required=True)
    ru.add_argument("--brand", type=Path)
    ru.add_argument("--dist", type=Path)

    fp = sub.add_parser("check-fuzz-parity")
    fp.add_argument("--targets", type=Path, default=ROOT / "security" / "fuzz-targets.toml")
    fp.add_argument("--build-script", type=Path, default=ROOT / ".clusterfuzzlite" / "build.sh")

    ig = sub.add_parser("install-grype")
    ig.add_argument("--version", required=True)
    ig.add_argument("--dest", type=Path, required=True)

    cg = sub.add_parser("check-grype-report")
    cg.add_argument("--report", type=Path, required=True)

    hf = sub.add_parser("homebrew-formula")
    hf.add_argument("--manifest", type=Path, required=True)
    hf.add_argument("--out", type=Path, required=True)
    hf.add_argument("--dist", type=Path, default=DEFAULT_DIST_TOML)
    hf.add_argument("--brand", type=Path, default=DEFAULT_BRAND_TOML)
    hf.add_argument("--template", type=Path, default=DEFAULT_HOMEBREW_TEMPLATE)
    hf.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "check-config":
        summary = check_release_configs()
        print(f"release config PASS (version={summary['bundle_version']}, packages={summary['package_count']})")
        return 0
    if args.cmd == "support-matrix":
        matrix = build_support_matrix()
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(matrix, indent=2) + "\n", "utf-8")
        if args.check_workflow:
            missing = check_workflow_matrix_coverage(matrix, args.check_workflow)
            if missing:
                for item in missing:
                    print(f"ERROR: {item}", file=sys.stderr)
                return 1
        print(f"support-matrix PASS ({len(matrix['tier1_cells'])} Tier 1 targets verified)")
        return 0
    if args.cmd == "validate-fips-sbom":
        validate_fips_sbom_document(json.loads(args.sbom.read_text("utf-8")), args.os, args.fips)
        print(f"fips-sbom PASS (os={args.os}, fips={args.fips})")
        return 0
    if args.cmd == "build-manifest":
        artefacts = json.loads(args.artefacts_json.read_text("utf-8"))
        support = load_support_contract()
        manifest = build_release_manifest(args.version, args.commit, args.channel, artefacts)
        args.out_manifest.parent.mkdir(parents=True, exist_ok=True)
        args.out_manifest.write_text(json.dumps(manifest, indent=2) + "\n", "utf-8")
        upgrade_path = {
            "version": args.version,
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
        args.out_upgrade_path.parent.mkdir(parents=True, exist_ok=True)
        args.out_upgrade_path.write_text(json.dumps(upgrade_path, indent=2) + "\n", "utf-8")
        print(f"release-manifest PASS ({args.out_manifest})")
        return 0
    if args.cmd == "collect-artefacts":
        items = collect_release_artefacts(args.dist_dir, args.version, args.repo, args.out)
        print(f"collect-artefacts PASS ({len(items)} artefacts -> {args.out})")
        return 0
    if args.cmd == "ensure-rust-target":
        _ensure_rust_target(args.target)
        print(f"ensure-rust-target PASS ({args.target})")
        return 0
    if args.cmd == "verify-binary-arch":
        for bin_path in args.binary:
            verify_binary_architecture(bin_path, args.target)
        print(f"verify-binary-arch PASS ({args.target}, {len(args.binary)} binaries)")
        return 0
    if args.cmd == "generate-workspace-sbom":
        doc = generate_workspace_sbom(
            out_path=args.out,
            bundle_version=args.version,
            target_os=args.os,
            target_triple=args.target,
            fips_enabled=args.fips,
            packages=args.package or None,
            manifest_paths=args.manifest_path or None,
        )
        print(f"workspace-sbom PASS ({len(doc['components'])} components -> {args.out})")
        return 0
    if args.cmd == "cross-check-sbom":
        count = cross_check_sbom(
            sbom_doc=json.loads(args.sbom.read_text("utf-8")),
            target_triple=args.target,
            fips_enabled=args.fips,
            packages=args.package or None,
            manifest_paths=args.manifest_path or None,
        )
        print(f"cross-check-sbom PASS ({count} dependencies verified)")
        return 0
    if args.cmd == "bundle-tag":
        print(bundle_tag_for_version(args.version))
        return 0
    if args.cmd == "list-packages":
        cfg = load_components_config()
        if args.installer:
            if args.scope == "standalone":
                for entry in components_for_installer(cfg, args.installer, scope="standalone"):
                    fips_flag = "true" if entry.get("fips_capable") else "false"
                    print(f"{entry['manifest_path']}\t{entry['package']}\t{fips_flag}")
                return 0
            scope_arg = None if args.scope == "all" else args.scope
            for pkg in list_installer_packages_for(cfg, args.installer, scope=scope_arg):
                print(pkg)
            return 0
        if args.scope == "standalone":
            for entry in list_standalone_entries(cfg, args.os, archive=args.archive):
                fips_flag = "true" if entry.get("fips_capable") else "false"
                print(f"{entry['manifest_path']}\t{entry['package']}\t{fips_flag}")
            return 0
        scope_arg = None if args.scope == "all" else args.scope
        for pkg in list_packages_for(cfg, args.os, archive=args.archive, scope=scope_arg):
            print(pkg)
        return 0
    if args.cmd == "stage-installer-bins":
        verify_fn = None if args.no_verify_arch else verify_binary_architecture
        staged = stage_installer_bins(
            installer=args.installer,
            target_triple=args.target,
            dest_dir=args.dest,
            bin_dirs=args.bin_dir or None,
            verify_arch_fn=verify_fn,
        )
        print(f"stage-installer-bins PASS ({args.installer}, {len(staged)} files -> {args.dest})")
        return 0
    if args.cmd == "list-manifests":
        cfg = load_components_config()
        seen: set[str] = set()
        for entry in list_standalone_entries(cfg, args.os, archive=args.archive):
            mpath = str(entry["manifest_path"])
            if mpath not in seen:
                seen.add(mpath)
                print(mpath)
        return 0
    if args.cmd == "list-archive-sboms":
        for arc_name, sbom_name in list_archive_sbom_targets(args.os, args.target, args.version, args.fips):
            print(f"{arc_name}\t{sbom_name}")
        return 0
    if args.cmd == "pack-release-assets":
        written = pack_release_assets(
            args.os,
            args.target,
            args.version,
            args.fips,
            args.source_date_epoch,
            args.out_dir,
            verify_arch_fn=verify_binary_architecture,
        )
        print(f"pack-release-assets PASS ({args.target}, {len(written)} files written)")
        return 0
    if args.cmd == "verify-rebuilder":
        parsed_pairs: list[tuple[str, bool, Path]] = []
        for raw in args.pair:
            parts = raw.split(":", 2)
            if len(parts) != 3 or parts[1] not in ("true", "false"):
                raise ValueError(f"invalid --pair {raw!r}; expected <triple>:<true|false>:<dir>")
            parsed_pairs.append((parts[0], parts[1] == "true", Path(parts[2])))
        verify_rebuilder_pairs(args.version, parsed_pairs, out_file=args.out)
        print(f"verify-rebuilder PASS ({len(parsed_pairs)} targets -> {args.out})")
        return 0
    if args.cmd == "stage-release-dist":
        staged = stage_release_dist(args.in_dir, args.dist_dir, args.version, attestation_path=args.attestation)
        print(f"stage-release-dist PASS ({len(staged)} assets)")
        return 0
    if args.cmd == "check-release-bundle":
        uploads = check_release_bundle_completeness(
            args.manifest,
            args.dist_dir,
            args.bundle_dir,
            require_signatures=not args.no_require_signatures,
        )
        if args.print_upload_files:
            for p in uploads:
                print(p)
        else:
            print(f"check-release-bundle PASS ({len(uploads)} verified upload paths)")
        return 0
    if args.cmd == "verify-containerfile":
        for p in args.path:
            verify_containerfile_hardening(p)
        print(f"verify-containerfile PASS ({len(args.path)} Containerfiles verified)")
        return 0
    if args.cmd == "check-fuzz-parity":
        names = check_fuzz_targets_parity(args.targets, args.build_script)
        print(f"fuzz-parity PASS ({len(names)} targets verified)")
        return 0
    if args.cmd == "install-grype":
        bin_path = install_grype_verified(args.version, args.dest)
        print(f"install-grype PASS ({bin_path})")
        return 0
    if args.cmd == "check-grype-report":
        total = check_grype_report(json.loads(args.report.read_text("utf-8")))
        print(f"check-grype-report PASS ({total} matches checked, 0 KEV/High/Critical)")
        return 0
    if args.cmd == "homebrew-formula":
        rendered = render_homebrew_formula(
            args.manifest,
            args.out,
            dist_path=args.dist,
            brand_path=args.brand,
            template_path=args.template,
        )
        dist = tomllib.loads(args.dist.read_text("utf-8"))
        brand = tomllib.loads(args.brand.read_text("utf-8"))
        manifest_doc = json.loads(args.manifest.read_text("utf-8"))
        tap_slug = str(dist["registries"]["homebrew_tap"]).strip()
        formula_name = str(brand["identity"]["namespace"]).strip()
        if args.json:
            print(
                json.dumps(
                    {
                        "formula_name": formula_name,
                        "formula_path": str(args.out),
                        "version": str(manifest_doc["bundle_version"]),
                        "tap_slug": tap_slug,
                        "tap_repo": homebrew_tap_github_repo(tap_slug),
                        "bytes": len(rendered.encode("utf-8")),
                    }
                )
            )
        else:
            print(f"homebrew-formula PASS ({formula_name} {manifest_doc['bundle_version']} -> {args.out})")
        return 0
    if args.cmd == "render-user-install":
        script_out, unit_out = render_user_install(
            args.manifest,
            args.out,
            brand_path=args.brand,
            dist_path=args.dist,
        )
        print(f"render-user-install PASS ({script_out}, {unit_out})")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
