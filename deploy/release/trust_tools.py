# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""TUF project root, Sigstore trusted root, OIDC metadata, and UTC validation."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib
from typing import Any

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from component_tools import ROOT, confine_repo_path as _confine_repo_path

KID_RE = re.compile(r"^kid_[0-9a-f]{16}\Z")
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
# Node start-up on a loaded CI runner can pass 10 s; one process checks every signature.
NODE_VERIFY_TIMEOUT_SECONDS = 120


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


def max_root_expires_days(root: Path = ROOT) -> int:
    limits = tomllib.loads((root / "contracts" / "limits.toml").read_text("utf-8"))
    value = limits.get("airgap", {}).get("max_root_expires_days")
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError("contracts/limits.toml: airgap.max_root_expires_days must be a positive integer")
    return value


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


def _verify_ed25519_signatures(items: list[tuple[bytes, bytes, bytes]]) -> list[bool]:
    """Verify (public key, message, signature) triples; one result per triple."""
    if not items:
        return []
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return _verify_ed25519_with_node(items)
    results: list[bool] = []
    for pub_bytes, message, sig_bytes in items:
        try:
            Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, message)
            results.append(True)
        except (InvalidSignature, ValueError):
            results.append(False)
    return results


def _verify_ed25519_with_node(items: list[tuple[bytes, bytes, bytes]]) -> list[bool]:
    node_bin = shutil.which("node")
    if not node_bin:
        raise RuntimeError("Ed25519 signature verification requires Python cryptography or Node.js")
    payload = json.dumps([
        {
            "spki_b64": base64.b64encode(ED25519_SPKI_PREFIX + pub_bytes).decode("ascii"),
            "msg_b64": base64.b64encode(message).decode("ascii"),
            "sig_b64": base64.b64encode(sig_bytes).decode("ascii"),
        }
        for pub_bytes, message, sig_bytes in items
    ])
    js = (
        "const c=require('crypto'),fs=require('fs');"
        "const d=JSON.parse(fs.readFileSync(0,'utf8'));"
        "process.stdout.write(JSON.stringify(d.map(e=>{"
        "const k=c.createPublicKey({key:Buffer.from(e.spki_b64,'base64'),format:'der',type:'spki'});"
        "return c.verify(null,Buffer.from(e.msg_b64,'base64'),k,Buffer.from(e.sig_b64,'base64'));})));"
    )
    try:
        proc = subprocess.run(
            [node_bin, "-e", js],
            input=payload,
            text=True,
            capture_output=True,
            timeout=NODE_VERIFY_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"Node.js Ed25519 verification did not finish within {NODE_VERIFY_TIMEOUT_SECONDS} s"
        ) from exc
    if proc.returncode != 0:
        raise RuntimeError(
            f"Node.js Ed25519 verification failed (exit {proc.returncode}): {(proc.stderr or '').strip()}"
        )
    try:
        results = json.loads(proc.stdout)
    except ValueError as exc:
        raise RuntimeError("Node.js Ed25519 verification returned unreadable output") from exc
    if not isinstance(results, list) or len(results) != len(items) or not all(isinstance(r, bool) for r in results):
        raise RuntimeError("Node.js Ed25519 verification returned the wrong number of results")
    return results


def _verify_ed25519_signature(pub_bytes: bytes, message: bytes, sig_bytes: bytes) -> bool:
    return _verify_ed25519_signatures([(pub_bytes, message, sig_bytes)])[0]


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
    candidates: list[tuple[str, bytes, bytes]] = []
    for sig in tuf_doc["signatures"]:
        kid = sig.get("keyid")
        if kid in root_kids and sig.get("sig"):
            sig_bytes = base64.b64decode(str(sig["sig"]), validate=True)
            if len(sig_bytes) != 64:
                raise ValueError(f"TUF signature for '{kid}' must decode to 64 bytes")
            candidates.append((kid, decoded_keys[kid], sig_bytes))
    verdicts = _verify_ed25519_signatures([(pub, signed_msg, sig_bytes) for _, pub, sig_bytes in candidates])
    valid_kids: set[str] = set()
    valid_pubkeys: set[bytes] = set()
    for (kid, pub_bytes, _), ok in zip(candidates, verdicts):
        if ok and kid not in valid_kids and pub_bytes not in valid_pubkeys:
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
