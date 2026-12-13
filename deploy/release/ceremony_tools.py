# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Plans and checks the project root ceremony that .github/workflows/root-ceremony.yml runs.

The rounds themselves are `grdr server keys init --ceremony --phase ...`; this tool only reads the
ceremony request (deploy/release/ceremony/ceremony.toml), turns it into the workflow's job matrices
and secret names, checks the files the rounds hand each other, and checks the combined root and
transcript before they are proposed or committed.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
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
WORKFLOWS_DIR = ".github/workflows"
KINDS = ("project",)
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}\Z")
SECRET_RE = re.compile(r"^GRDR_TUF_[A-Z0-9_]{1,80}\Z")
SECRET_PREFIX = "GRDR_TUF_"
DRY_RUN_SECRET_PREFIX = "GRDR_TUF_DRYRUN_"
SIGNATURE_DOMAIN_PREFIX = b"grdr.sig.v1\x00tuf.metadata.v1\x00"
# Roles that need one key from each custodian environment (docs/design/22 section 6.1, D-37).
TWO_ENVIRONMENT_ROLES = ("root", "targets", "binaries")
ENVIRONMENT_LINE_RE = re.compile(r"^(\s*)environment:\s*(.*?)\s*$")
NAME_LINE_RE = re.compile(r"^\s*name:\s*(.*?)\s*$")
# Words that only a private key file or a leaked key would put into a public ceremony output.
SECRET_MARKERS = ("PRIVATE KEY", "seed_b64", "secret_key", "private_key")


def load_request(root: Path = rt.ROOT, rel: str = REQUEST_PATH) -> dict[str, Any]:
    request = tomllib.loads(rt._confine_repo_path(root, rel).read_text("utf-8"))
    if request.get("schema") != REQUEST_SCHEMA:
        raise ValueError(f"{rel}: schema must be {REQUEST_SCHEMA}")
    for field in ("ceremony_id", "kind", "transcript_path", "proposer_environment"):
        if not isinstance(request.get(field), str) or not request[field]:
            raise ValueError(f"{rel}: `{field}` must be a non-empty string")
    if not NAME_RE.match(request["ceremony_id"]):
        raise ValueError(f"{rel}: ceremony_id must be lowercase letters, digits and dashes")
    if request["kind"] not in KINDS:
        raise ValueError(f"{rel}: kind must be one of {', '.join(KINDS)}")
    expires_days = request.get("expires_days")
    max_days = rt.max_root_expires_days(root)
    if isinstance(expires_days, bool) or not isinstance(expires_days, int) or expires_days < 1 or expires_days > max_days:
        raise ValueError(f"{rel}: expires_days must be an integer between 1 and {max_days}")
    rt._confine_repo_path(root, request["transcript_path"])
    workflows = request.get("workflows")
    if not isinstance(workflows, list) or not workflows or not all(isinstance(w, str) for w in workflows):
        raise ValueError(f"{rel}: `workflows` must list the workflow files that may use a custodian environment")
    for workflow in workflows:
        rt._confine_repo_path(root, workflow)
    custodians = request.get("custodians")
    if not isinstance(custodians, list) or not custodians:
        raise ValueError(f"{rel}: list at least one [[custodians]] entry")
    roles: set[str] = set()
    secrets: set[tuple[str, str]] = set()
    for custodian in custodians:
        role, environment, secret = custodian.get("role"), custodian.get("environment"), custodian.get("secret")
        for label, value in (("role", role), ("environment", environment)):
            if not isinstance(value, str) or not NAME_RE.match(value):
                raise ValueError(f"{rel}: custodian {label} must be lowercase letters, digits and dashes")
        if role in roles:
            raise ValueError(f"{rel}: custodian role `{role}` is listed twice")
        roles.add(role)
        if not isinstance(secret, str) or not SECRET_RE.match(secret) or secret.startswith(DRY_RUN_SECRET_PREFIX):
            raise ValueError(f"{rel}: custodian `{role}` secret must be GRDR_TUF_ and capitals, digits or underscores")
        if (environment, secret) in secrets:
            raise ValueError(f"{rel}: two custodians of the {environment} environment share the secret {secret}")
        secrets.add((environment, secret))
    if request["proposer_environment"] not in custodian_environments(request):
        raise ValueError(f"{rel}: proposer_environment must be one of the custodian environments")
    return request


def custodian_environments(request: dict[str, Any]) -> list[str]:
    return sorted({c["environment"] for c in request["custodians"]})


def secret_name(custodian: dict[str, Any], dry_run: bool) -> str:
    """The environment secret that keeps a custodian's private key; a dry run uses a throwaway one."""
    secret = custodian["secret"]
    return DRY_RUN_SECRET_PREFIX + secret[len(SECRET_PREFIX):] if dry_run else secret


def environment_matrix(request: dict[str, Any], dry_run: bool) -> str:
    """A job matrix with one entry per environment, naming its custodian roles and their secrets."""
    keys_by_env: dict[str, list[str]] = {}
    for custodian in request["custodians"]:
        secret = secret_name(custodian, dry_run)
        keys_by_env.setdefault(custodian["environment"], []).append(f"{custodian['role']}={secret}")
    entries = [{"environment": env, "keys": " ".join(keys)} for env, keys in sorted(keys_by_env.items())]
    return json.dumps({"include": entries})


def root_paths(root: Path, request: dict[str, Any]) -> tuple[str, str]:
    """The committed root path (from dist.toml, its one source) and the transcript path."""
    dist = tomllib.loads((root / "deploy" / "release" / "dist.toml").read_text("utf-8"))
    root_rel = dist["trust"]["initial_root_path"]
    rt._confine_repo_path(root, root_rel)
    return root_rel, request["transcript_path"]


def _check_no_existing_transcript(root: Path, request: dict[str, Any], dry_run: bool) -> None:
    transcript_rel = request["transcript_path"]
    if not dry_run and (root / transcript_rel).exists():
        raise ValueError(
            f"{transcript_rel} already records a ceremony for this root; a new root is a rotation, "
            "which this ceremony does not run. Run it as a dry run, or change ceremony_id and transcript_path."
        )


def plan(dry_run: bool, root: Path = rt.ROOT) -> dict[str, str]:
    """The workflow outputs for the ceremony: identifiers, paths and the per-environment matrix."""
    request = load_request(root)
    root_rel, transcript_rel = root_paths(root, request)
    _check_no_existing_transcript(root, request, dry_run)
    return {
        "ceremony_id": request["ceremony_id"],
        "kind": request["kind"],
        "expires_days": str(request["expires_days"]),
        "root_path": root_rel,
        "transcript_path": transcript_rel,
        "proposer_environment": request["proposer_environment"],
        "environments": environment_matrix(request, dry_run),
    }


def environment_terms(
    environment: str,
    dry_run: bool,
    role: str | None = None,
    secret: str | None = None,
    root: Path = rt.ROOT,
) -> dict[str, str]:
    """Ceremony terms and custodian keys for one environment, read directly from the request."""
    request = load_request(root)
    _check_no_existing_transcript(root, request, dry_run)
    if secret is not None and role is None:
        raise ValueError("--secret requires --role")
    env_custodians = [c for c in request["custodians"] if c["environment"] == environment]
    if not env_custodians:
        raise ValueError(f"the ceremony request has no custodian in the {environment} environment")
    if role is not None:
        match = next((c for c in env_custodians if c["role"] == role), None)
        if match is None:
            raise ValueError(f"`{role}` is not a custodian of the {environment} environment")
        if match["secret"] != "GRDR_TUF_ROOT_KEY" or not match["role"].endswith("-root"):
            raise ValueError(f"`{role}` is not a root-signing custodian")
        expected_secret = secret_name(match, dry_run)
        if secret != expected_secret:
            raise ValueError(f"`{role}` keeps its root key in {expected_secret}, not {secret}")
    env_keys = " ".join(f"{c['role']}={secret_name(c, dry_run)}" for c in env_custodians)
    return {
        "ceremony_id": request["ceremony_id"],
        "kind": request["kind"],
        "expires_days": str(request["expires_days"]),
        "env_keys": env_keys,
    }


def check_fresh(environment: str, existing: list[str], dry_run: bool, root: Path = rt.ROOT) -> None:
    """Refuses a ceremony that would overwrite a key secret this environment already holds.

    A re-run, a second push or a partial run would otherwise replace keys that a proposed root
    already names, leaving a root nobody can sign with. Dry-run secrets are throwaway.
    """
    if dry_run:
        return
    request = load_request(root)
    planned = {secret_name(c, False) for c in request["custodians"] if c["environment"] == environment}
    if not planned:
        raise ValueError(f"the ceremony request has no custodian in the {environment} environment")
    clash = sorted(planned & {name.strip() for name in existing})
    if clash:
        raise ValueError(
            f"the {environment} environment already holds {', '.join(clash)}: a ceremony stored its "
            "keys before, and they are never overwritten. If that ceremony's root was never "
            "committed, delete those secrets by hand and run it again; a committed root is changed "
            "only by rotation."
        )


def root_signers(draft: dict[str, Any], dry_run: bool, root: Path = rt.ROOT) -> dict[str, str]:
    """The sign matrix: one entry per custodian whose key the draft names in its root role."""
    request = load_request(root)
    if draft.get("ceremony_id") != request["ceremony_id"]:
        raise ValueError("draft belongs to a different ceremony than the request")
    if draft.get("root", {}).get("root_kind") != request["kind"]:
        raise ValueError("draft belongs to a different root kind than the request")
    env_keys: dict[str, list[str]] = {}
    for custodian in request["custodians"]:
        env_keys.setdefault(custodian["environment"], []).append(
            f"{custodian['role']}={secret_name(custodian, dry_run)}"
        )
    root_kids = set(draft["root"]["roles"]["root"]["key_ids"])
    contributions = {c["role"]: c for c in draft["contributions"]}
    entries = []
    for custodian in request["custodians"]:
        contribution = contributions.get(custodian["role"])
        if contribution is None or contribution.get("key_id") not in root_kids:
            continue
        if contribution.get("environment") != custodian["environment"]:
            raise ValueError(f"`{custodian['role']}` contributed from another environment than the request names")
        entries.append({
            "environment": custodian["environment"],
            "role": custodian["role"],
            "secret": secret_name(custodian, dry_run),
            "env_keys": " ".join(env_keys[custodian["environment"]]),
        })
    if len(entries) < int(draft["root"]["roles"]["root"]["threshold"]):
        raise ValueError("the request's custodians cannot reach the draft's root threshold")
    return {"signers": json.dumps({"include": entries})}


def _read_round_file(path: Path) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{path.name} is not a regular file")
    doc = json.loads(path.read_text("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError(f"{path.name} is not a JSON object")
    return doc


def _expect_tree(base: Path, expected: dict[str, set[str]]) -> None:
    """`base` holds exactly the directories in `expected`, each holding exactly its listed files."""
    found = {d.name for d in base.iterdir()} if base.is_dir() else set()
    if found != set(expected):
        raise ValueError(f"expected artefacts {sorted(expected)}, found {sorted(found)}")
    for name, files in expected.items():
        directory = base / name
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError(f"artefact {name} is not a directory")
        present = {f.name for f in directory.iterdir()}
        if present != files:
            raise ValueError(f"artefact {name} holds {sorted(present)}, expected {sorted(files)}")


def collect_contributions(base: Path, root: Path = rt.ROOT) -> list[Path]:
    """The contribution of every custodian, from the `contribution-<environment>` artefacts.

    A contribution must sit in the artefact of the environment the request names for its role and
    claim exactly that ceremony, role and environment; any other or extra file is refused.
    """
    request = load_request(root)
    expected: dict[str, set[str]] = {}
    for custodian in request["custodians"]:
        expected.setdefault(f"contribution-{custodian['environment']}", set()).add(f"{custodian['role']}.json")
    _expect_tree(base, expected)
    paths = []
    for custodian in request["custodians"]:
        path = base / f"contribution-{custodian['environment']}" / f"{custodian['role']}.json"
        doc = _read_round_file(path)
        claimed = (doc.get("ceremony_id"), doc.get("role"), doc.get("environment"))
        if claimed != (request["ceremony_id"], custodian["role"], custodian["environment"]):
            raise ValueError(f"{path.parent.name}/{path.name} claims {claimed}, not the request's custodian")
        paths.append(path)
    return paths


def collect_signatures(base: Path, draft: dict[str, Any], root: Path = rt.ROOT) -> list[Path]:
    """The root signatures, from the `signature-<role>` artefacts of the sign matrix only.

    Each must be over this ceremony's draft by the key its role contributed.
    """
    signers = json.loads(root_signers(draft, dry_run=False, root=root)["signers"])["include"]
    _expect_tree(base, {f"signature-{s['role']}": {f"{s['role']}.json"} for s in signers})
    key_ids = {c["role"]: c["key_id"] for c in draft["contributions"]}
    paths = []
    for signer in signers:
        path = base / f"signature-{signer['role']}" / f"{signer['role']}.json"
        doc = _read_round_file(path)
        if doc.get("ceremony_id") != draft["ceremony_id"]:
            raise ValueError(f"{path.name} signs another ceremony")
        if doc.get("signature", {}).get("keyid") != key_ids.get(signer["role"]):
            raise ValueError(f"{path.name} is not signed by the key `{signer['role']}` contributed")
        paths.append(path)
    return paths


def canonical_root_sha256(signed: dict[str, Any]) -> str:
    """SHA-256 of the root's canonical bytes, the value the ceremony transcript records."""
    message = rt._canonical_root_signed_message(signed)
    return hashlib.sha256(message[len(SIGNATURE_DOMAIN_PREFIX):]).hexdigest()


def check_root(
    root_doc: dict[str, Any],
    transcript: dict[str, Any],
    request: dict[str, Any],
    root: Path = rt.ROOT,
) -> str:
    """Checks a combined root against its transcript and the request; returns the root fingerprint."""
    ref_now = datetime.now(timezone.utc)
    req_days = request.get("expires_days")
    if isinstance(req_days, bool) or not isinstance(req_days, int) or req_days < 1:
        raise ValueError("request expires_days must be a positive integer")
    max_days = min(rt.max_root_expires_days(root), req_days)
    rt.validate_tuf_root_doc(root_doc, now=ref_now, max_expires_days=max_days)
    signed = root_doc["signed"]
    expires = rt.parse_utc_timestamp(str(signed["expires"]))
    created_raw = transcript.get("created_at")
    if not isinstance(created_raw, str) or not created_raw.strip():
        raise ValueError("transcript missing 'created_at'")
    created_at = rt.parse_utc_timestamp(created_raw)
    if expires <= created_at:
        raise ValueError(
            f"root expiry {signed['expires']} is not after transcript created_at {created_raw}"
        )
    if expires > created_at + timedelta(days=max_days):
        raise ValueError(
            f"root expiry {signed['expires']} exceeds max lifetime {max_days} days from transcript created_at"
        )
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
    by_kid = {p.get("key_id"): p for p in participants}
    if set(by_kid) != set(signed["keys"]):
        raise ValueError("the root's keys are not exactly the participants' keys")
    root_kids = signed["roles"]["root"]["key_ids"]
    for participant in participants:
        key = signed["keys"][participant["key_id"]]
        if key.get("public_key_b64") != participant.get("public_key_b64"):
            raise ValueError(f"participant `{participant.get('role')}` public key differs from the root's key")
        if (participant.get("key_id") in root_kids) != bool(participant.get("signed_root")):
            raise ValueError(f"participant `{participant.get('role')}` signing record differs from the root role")
    environments = custodian_environments(request)
    for role_name in TWO_ENVIRONMENT_ROLES:
        holders = sorted(by_kid[kid]["environment"] for kid in signed["roles"][role_name]["key_ids"])
        if holders != environments:
            raise ValueError(
                f"`{role_name}` must hold exactly one key from each custodian environment "
                f"({', '.join(environments)}), found {', '.join(holders)}"
            )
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
    return check_root(root_doc, json.loads(transcript_path.read_text("utf-8")), request, root=root)


def _environment_values(text: str) -> list[tuple[int, str]]:
    """`(line, value)` of every job `environment:`, inline or as the `name:` of a mapping."""
    lines = text.splitlines()
    values = []
    for index, line in enumerate(lines):
        match = ENVIRONMENT_LINE_RE.match(line)
        if not match:
            continue
        value = match.group(2)
        if not value:
            indent = len(match.group(1))
            for nested in lines[index + 1:]:
                if nested.strip() and len(nested) - len(nested.lstrip()) <= indent:
                    break
                name = NAME_LINE_RE.match(nested)
                if name:
                    value = name.group(1)
                    break
        values.append((index + 1, value.split("#", 1)[0].strip().strip("'\"")))
    return values


def check_workflows(root: Path = rt.ROOT) -> list[str]:
    """Only the workflows the request lists may run in a custodian environment.

    Any other workflow merged to main could otherwise declare a custodian environment and read its
    key secrets (docs/design/22 section 6.1). A workflow outside the list may name other
    environments, but not one chosen by an expression.
    """
    request = load_request(root)
    allowed = {Path(w).as_posix() for w in request["workflows"]}
    custodian_envs = set(custodian_environments(request))
    problems = []
    for path in sorted((root / WORKFLOWS_DIR).glob("*.y*ml")):
        rel = path.relative_to(root).as_posix()
        if rel in allowed:
            continue
        for line, value in _environment_values(path.read_text("utf-8")):
            if value in custodian_envs:
                problems.append(f"{rel}:{line} uses the custodian environment `{value}`")
            elif "${{" in value:
                problems.append(f"{rel}:{line} chooses its environment by an expression")
    return problems


def _bool_arg(value: str) -> bool:
    if value not in ("true", "false"):
        raise argparse.ArgumentTypeError("expected true or false")
    return value == "true"


def _print_outputs(outputs: dict[str, str]) -> None:
    for key, value in outputs.items():
        print(f"{key}={value}")


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Project root ceremony planning and checks")
    sub = parser.add_subparsers(dest="cmd", required=True)
    pl = sub.add_parser("plan", help="print the workflow outputs for the ceremony request")
    pl.add_argument("--dry-run", type=_bool_arg, required=True)
    et = sub.add_parser("env-terms", help="print ceremony terms and keys for one custodian environment")
    et.add_argument("--environment", required=True)
    et.add_argument("--dry-run", type=_bool_arg, required=True)
    et.add_argument("--role")
    et.add_argument("--secret")
    fr = sub.add_parser("check-fresh", help="refuse to overwrite key secrets an environment holds (names on stdin)")
    fr.add_argument("--environment", required=True)
    fr.add_argument("--dry-run", type=_bool_arg, required=True)
    sg = sub.add_parser("signers", help="print the sign matrix for a root draft")
    sg.add_argument("--draft", type=Path, required=True)
    sg.add_argument("--dry-run", type=_bool_arg, required=True)
    cc = sub.add_parser("collect-contributions", help="print the checked contribution files, one per line")
    cc.add_argument("--dir", type=Path, required=True)
    cs = sub.add_parser("collect-signatures", help="print the checked signature files, one per line")
    cs.add_argument("--dir", type=Path, required=True)
    cs.add_argument("--draft", type=Path, required=True)
    cr = sub.add_parser("check-root", help="check a combined root and its transcript")
    cr.add_argument("--root", type=Path, required=True)
    cr.add_argument("--transcript", type=Path, required=True)
    sub.add_parser("check-committed", help="check the committed root against its transcript")
    sub.add_parser("check-workflows", help="check that only the ceremony workflow uses custodian environments")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "plan":
            _print_outputs(plan(args.dry_run))
        elif args.cmd == "env-terms":
            _print_outputs(environment_terms(args.environment, args.dry_run, args.role, args.secret))
        elif args.cmd == "check-fresh":
            check_fresh(args.environment, sys.stdin.read().split(), args.dry_run)
        elif args.cmd == "signers":
            _print_outputs(root_signers(_read_json(args.draft), args.dry_run))
        elif args.cmd == "collect-contributions":
            print("\n".join(str(p) for p in collect_contributions(args.dir)))
        elif args.cmd == "collect-signatures":
            print("\n".join(str(p) for p in collect_signatures(args.dir, _read_json(args.draft))))
        elif args.cmd == "check-root":
            fingerprint = check_root(_read_json(args.root), _read_json(args.transcript), load_request())
            print(f"root_fingerprint={fingerprint}")
        elif args.cmd == "check-workflows":
            problems = check_workflows()
            if problems:
                raise ValueError("custodian environments outside the ceremony workflow:\n" + "\n".join(problems))
            print("only the ceremony workflows use the custodian environments")
        else:
            fingerprint = check_committed()
            print(fingerprint or "no ceremony transcript committed yet; the committed root predates the ceremony")
    except (ValueError, KeyError, TypeError, OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
