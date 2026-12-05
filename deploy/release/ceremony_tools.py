# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Plans and checks the project root ceremony that .github/workflows/root-ceremony.yml runs.

The rounds themselves are `grdr server keys init --ceremony --phase ...`; this tool only reads the
ceremony request (deploy/release/ceremony/ceremony.toml), turns it into the workflow's job matrices,
and checks the combined root and transcript before they are proposed or committed.
"""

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

import release_tools as rt

REQUEST_PATH = "deploy/release/ceremony/ceremony.toml"
REQUEST_SCHEMA = "grdr.ceremony.v1alpha1"
KINDS = ("project",)
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}\Z")
SIGNATURE_DOMAIN_PREFIX = b"grdr.sig.v1\x00tuf.metadata.v1\x00"
# Words that only a private key file or a leaked key would put into a public ceremony output.
SECRET_MARKERS = ("PRIVATE KEY", "seed_b64", "secret_key", "private_key")


def load_request(root: Path = rt.ROOT, rel: str = REQUEST_PATH) -> dict[str, Any]:
    request = tomllib.loads(rt._confine_repo_path(root, rel).read_text("utf-8"))
    if request.get("schema") != REQUEST_SCHEMA:
        raise ValueError(f"{rel}: schema must be {REQUEST_SCHEMA}")
    for field in ("ceremony_id", "kind", "transcript_path"):
        if not isinstance(request.get(field), str) or not request[field]:
            raise ValueError(f"{rel}: `{field}` must be a non-empty string")
    if not NAME_RE.match(request["ceremony_id"]):
        raise ValueError(f"{rel}: ceremony_id must be lowercase letters, digits and dashes")
    if request["kind"] not in KINDS:
        raise ValueError(f"{rel}: kind must be one of {', '.join(KINDS)}")
    expires_days = request.get("expires_days")
    if not isinstance(expires_days, int) or isinstance(expires_days, bool) or expires_days < 1:
        raise ValueError(f"{rel}: expires_days must be a positive integer")
    rt._confine_repo_path(root, request["transcript_path"])
    custodians = request.get("custodians")
    if not isinstance(custodians, list) or not custodians:
        raise ValueError(f"{rel}: list at least one [[custodians]] entry")
    roles: set[str] = set()
    for custodian in custodians:
        role, environment = custodian.get("role"), custodian.get("environment")
        for label, value in (("role", role), ("environment", environment)):
            if not isinstance(value, str) or not NAME_RE.match(value):
                raise ValueError(f"{rel}: custodian {label} must be lowercase letters, digits and dashes")
        if role in roles:
            raise ValueError(f"{rel}: custodian role `{role}` is listed twice")
        roles.add(role)
    return request


def environment_matrix(custodians: list[dict[str, Any]]) -> str:
    """A job matrix with one entry per environment, naming the custodian roles it holds."""
    roles_by_env: dict[str, list[str]] = {}
    for custodian in custodians:
        roles_by_env.setdefault(custodian["environment"], []).append(custodian["role"])
    entries = [{"environment": env, "roles": " ".join(roles)} for env, roles in sorted(roles_by_env.items())]
    return json.dumps({"include": entries})


def root_paths(root: Path, request: dict[str, Any]) -> tuple[str, str]:
    """The committed root path (from dist.toml, its one source) and the transcript path."""
    dist = tomllib.loads((root / "deploy" / "release" / "dist.toml").read_text("utf-8"))
    root_rel = dist["trust"]["initial_root_path"]
    rt._confine_repo_path(root, root_rel)
    return root_rel, request["transcript_path"]


def plan(dry_run: bool, root: Path = rt.ROOT) -> dict[str, str]:
    """The workflow outputs for the ceremony: identifiers, paths and the per-environment matrix."""
    request = load_request(root)
    root_rel, transcript_rel = root_paths(root, request)
    if not dry_run and (root / transcript_rel).exists():
        raise ValueError(
            f"{transcript_rel} already records a ceremony for this root; a new root is a rotation, "
            "which this ceremony does not run. Run it as a dry run, or change ceremony_id and transcript_path."
        )
    return {
        "ceremony_id": request["ceremony_id"],
        "kind": request["kind"],
        "expires_days": str(request["expires_days"]),
        "root_path": root_rel,
        "transcript_path": transcript_rel,
        "environments": environment_matrix(request["custodians"]),
    }


def root_signers(draft: dict[str, Any], root: Path = rt.ROOT) -> dict[str, str]:
    """The sign matrix: per environment, the custodians whose key the draft names in its root role."""
    request = load_request(root)
    if draft.get("ceremony_id") != request["ceremony_id"]:
        raise ValueError("draft belongs to a different ceremony than the request")
    root_kids = set(draft["root"]["roles"]["root"]["key_ids"])
    by_role = {c["role"]: c["key_id"] for c in draft["contributions"]}
    signers = [c for c in request["custodians"] if by_role.get(c["role"]) in root_kids]
    if len(signers) < int(draft["root"]["roles"]["root"]["threshold"]):
        raise ValueError("the request's custodians cannot reach the draft's root threshold")
    return {"signers": environment_matrix(signers)}


def canonical_root_sha256(signed: dict[str, Any]) -> str:
    """SHA-256 of the root's canonical bytes, the value the ceremony transcript records."""
    message = rt._canonical_root_signed_message(signed)
    return hashlib.sha256(message[len(SIGNATURE_DOMAIN_PREFIX):]).hexdigest()


def check_root(root_doc: dict[str, Any], transcript: dict[str, Any], request: dict[str, Any]) -> str:
    """Checks a combined root against its transcript and the request; returns the root fingerprint."""
    rt.validate_tuf_root_doc(root_doc)
    signed = root_doc["signed"]
    digest = canonical_root_sha256(signed)
    if transcript.get("root_sha256") != digest or transcript.get("root_fingerprint") != f"fp_{digest}":
        raise ValueError("transcript does not describe this root")
    if transcript.get("ceremony_id") != request["ceremony_id"] or transcript.get("root_kind") != signed["root_kind"]:
        raise ValueError("transcript belongs to a different ceremony or root kind")
    if int(transcript.get("root_version", 0)) != int(signed["version"]):
        raise ValueError("transcript root version differs from the root")
    expected = {(c["role"], c["environment"]) for c in request["custodians"]}
    participants = transcript.get("participants", [])
    recorded = {(p.get("role"), p.get("environment")) for p in participants}
    if recorded != expected or len(participants) != len(expected):
        raise ValueError("transcript participants differ from the request's custodians")
    root_kids = signed["roles"]["root"]["key_ids"]
    for participant in participants:
        if participant.get("key_id") not in signed["keys"]:
            raise ValueError(f"participant `{participant.get('role')}` key is not in the root")
        if (participant.get("key_id") in root_kids) != bool(participant.get("signed_root")):
            raise ValueError(f"participant `{participant.get('role')}` signing record differs from the root role")
    if sorted(transcript.get("signature_key_ids", [])) != sorted(s["keyid"] for s in root_doc["signatures"]):
        raise ValueError("transcript signature key ids differ from the root signatures")
    for name, doc in (("root", root_doc), ("transcript", transcript)):
        text = json.dumps(doc)
        if any(marker in text for marker in SECRET_MARKERS):
            raise ValueError(f"{name} holds private key material")
    return transcript["root_fingerprint"]


def check_committed(root: Path = rt.ROOT) -> str | None:
    """Checks the committed root against its committed transcript once the ceremony has run."""
    request = load_request(root)
    root_rel, transcript_rel = root_paths(root, request)
    transcript_path = root / transcript_rel
    if not transcript_path.exists():
        return None
    root_doc = json.loads((root / root_rel).read_text("utf-8"))
    return check_root(root_doc, json.loads(transcript_path.read_text("utf-8")), request)


def _bool_arg(value: str) -> bool:
    if value not in ("true", "false"):
        raise argparse.ArgumentTypeError("expected true or false")
    return value == "true"


def _print_outputs(outputs: dict[str, str]) -> None:
    for key, value in outputs.items():
        print(f"{key}={value}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Project root ceremony planning and checks")
    sub = parser.add_subparsers(dest="cmd", required=True)
    pl = sub.add_parser("plan", help="print the workflow outputs for the ceremony request")
    pl.add_argument("--dry-run", type=_bool_arg, required=True)
    sg = sub.add_parser("signers", help="print the sign matrix for a root draft")
    sg.add_argument("--draft", type=Path, required=True)
    cr = sub.add_parser("check-root", help="check a combined root and its transcript")
    cr.add_argument("--root", type=Path, required=True)
    cr.add_argument("--transcript", type=Path, required=True)
    sub.add_parser("check-committed", help="check the committed root against its transcript")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "plan":
            _print_outputs(plan(args.dry_run))
        elif args.cmd == "signers":
            _print_outputs(root_signers(json.loads(args.draft.read_text("utf-8"))))
        elif args.cmd == "check-root":
            fingerprint = check_root(
                json.loads(args.root.read_text("utf-8")),
                json.loads(args.transcript.read_text("utf-8")),
                load_request(),
            )
            print(f"root_fingerprint={fingerprint}")
        else:
            fingerprint = check_committed()
            print(fingerprint or "no ceremony transcript committed yet; the committed root predates the ceremony")
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
