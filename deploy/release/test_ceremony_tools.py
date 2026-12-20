# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Unit tests for deploy/release/ceremony_tools.py."""

from __future__ import annotations

import base64
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ceremony_tools as ct
import release_tools as rt

# Generates Ed25519 keys and signs one message with the chosen ones, in Node's crypto, so the
# test needs no Python package beyond the standard library.
NODE_KEYGEN = (
    "const c=require('crypto'),fs=require('fs');"
    "const d=JSON.parse(fs.readFileSync(0,'utf8'));"
    "const out=[];"
    "for(let i=0;i<d.count;i++){"
    "const {publicKey,privateKey}=c.generateKeyPairSync('ed25519');"
    "const pub=publicKey.export({format:'der',type:'spki'}).subarray(-32);"
    "out.push({pub_b64:pub.toString('base64'),key:privateKey.export({format:'der',type:'pkcs8'}).toString('base64')});}"
    "process.stdout.write(JSON.stringify(out));"
)
NODE_SIGN = (
    "const c=require('crypto'),fs=require('fs');"
    "const d=JSON.parse(fs.readFileSync(0,'utf8'));"
    "const k=c.createPrivateKey({key:Buffer.from(d.key,'base64'),format:'der',type:'pkcs8'});"
    "process.stdout.write(c.sign(null,Buffer.from(d.msg_b64,'base64'),k).toString('base64'));"
)
# The committed request, under a test ceremony id: the layout under test is the real one.
REQUEST = {**ct.load_request(), "ceremony_id": "project-root-test"}
ROOT_SIGNERS = ("release-signer-root", "rebuilder-root")
WORKFLOW = ".github/workflows/root-ceremony.yml"


def _node(script: str, payload: dict) -> str:
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("Node.js is needed to make Ed25519 test keys")
    proc = subprocess.run([node, "-e", script], input=json.dumps(payload), text=True,
                          capture_output=True, timeout=30, check=True)
    return proc.stdout


def _kid(pub_b64: str) -> str:
    return f"kid_{hashlib.sha256(base64.b64decode(pub_b64)).hexdigest()[:16]}"


def _tuf_role(role: str) -> str:
    """The TUF role a ceremony role's key signs for: the part after the custodian's name."""
    return role.split("-")[-1]


def _ceremony(
    signing_roles: tuple[str, ...] = ROOT_SIGNERS,
    roles_override=None,
    expires_days: int | None = None,
) -> tuple[dict, dict]:
    """A root in the ceremony's layout, signed by `signing_roles`, and its transcript."""
    custodians = REQUEST["custodians"]
    keys = json.loads(_node(NODE_KEYGEN, {"count": len(custodians)}))
    by_role = {c["role"]: k for c, k in zip(custodians, keys)}
    kids = {role: _kid(k["pub_b64"]) for role, k in by_role.items()}
    roles: dict[str, dict] = {}
    for custodian in custodians:
        role = roles.setdefault(_tuf_role(custodian["role"]), {"key_ids": [], "threshold": 0})
        role["key_ids"].append(kids[custodian["role"]])
        role["threshold"] += 1
    if roles_override:
        roles_override(roles, kids)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    lifetime = REQUEST["expires_days"] if expires_days is None else expires_days
    signed = {
        "root_kind": "project",
        "version": 1,
        "expires": (now + timedelta(days=lifetime)).isoformat().replace("+00:00", "Z"),
        "keys": {kids[r]: {"key_id": kids[r], "public_key_b64": k["pub_b64"]} for r, k in by_role.items()},
        "roles": roles,
    }
    message = rt._canonical_root_signed_message(signed)
    signatures = [
        {"keyid": kids[role],
         "sig": _node(NODE_SIGN, {"key": by_role[role]["key"], "msg_b64": base64.b64encode(message).decode()})}
        for role in signing_roles
    ]
    digest = ct.canonical_root_sha256(signed)
    root_kids = set(roles["root"]["key_ids"])
    transcript = {
        "ceremony_id": REQUEST["ceremony_id"],
        "root_kind": "project",
        "root_version": 1,
        "created_at": now.isoformat().replace("+00:00", "Z"),
        "root_sha256": digest,
        "root_fingerprint": f"fp_{digest}",
        "participants": [
            {"participant_id": f"{c['role']}@{c['environment']}", "role": c["role"],
             "environment": c["environment"], "key_id": kids[c["role"]],
             "public_key_b64": by_role[c["role"]]["pub_b64"], "algorithm": "ed25519",
             "signed_root": c["role"] in signing_roles and kids[c["role"]] in root_kids}
            for c in custodians
        ],
        "signature_key_ids": [s["keyid"] for s in signatures],
        "redaction_verified": True,
    }
    return {"signed": signed, "signatures": signatures}, transcript


def _draft(root_doc: dict, transcript: dict) -> dict:
    return {
        "ceremony_id": REQUEST["ceremony_id"],
        "root": root_doc["signed"],
        "contributions": [{"role": p["role"], "environment": p["environment"], "key_id": p["key_id"]}
                          for p in transcript["participants"]],
    }


def _repo(tmp: Path, request: dict | None = None) -> Path:
    """A repository root holding contracts/limits.toml, dist.toml, a ceremony request and workflow."""
    (tmp / "contracts").mkdir(parents=True)
    shutil.copy(rt.ROOT / "contracts" / "limits.toml", tmp / "contracts" / "limits.toml")
    (tmp / "deploy" / "release" / "ceremony").mkdir(parents=True)
    (tmp / "deploy" / "release" / "tuf").mkdir(parents=True)
    (tmp / ct.WORKFLOWS_DIR).mkdir(parents=True)
    (tmp / WORKFLOW).write_text("jobs:\n  sign:\n    environment: ${{ matrix.environment }}\n", "utf-8")
    shutil.copy(rt.ROOT / "deploy" / "release" / "dist.toml", tmp / "deploy" / "release" / "dist.toml")
    request = request or REQUEST
    lines = [f"{k} = {json.dumps(request[k])}" for k in ("schema", "ceremony_id", "kind", "expires_days",
                                                         "transcript_path", "proposer_environment")
             if k in request]
    workflows = request.get("workflows")
    if isinstance(workflows, list):
        for workflow in workflows:
            lines += ["[[workflows]]"] + [f"{k} = {json.dumps(v)}" for k, v in workflow.items()]
    for custodian in request["custodians"]:
        lines += ["[[custodians]]"] + [f"{k} = {json.dumps(v)}" for k, v in custodian.items()]
    (tmp / ct.REQUEST_PATH).write_text("\n".join(lines) + "\n", "utf-8")
    return tmp


def _write(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), "utf-8")


class LayoutTests(unittest.TestCase):
    def test_the_ceremony_layout_passes_the_committed_root_gate(self) -> None:
        root_doc, transcript = _ceremony()
        rt.validate_tuf_root_doc(root_doc)
        self.assertEqual(ct.check_root(root_doc, transcript, REQUEST), transcript["root_fingerprint"])
        for role in ct.TWO_ENVIRONMENT_ROLES:
            self.assertEqual(root_doc["signed"]["roles"][role]["threshold"], 2)

    def test_a_single_environment_targets_role_fails_the_gate(self) -> None:
        def one_key_targets(roles, kids):
            roles["targets"] = {"key_ids": [kids["release-signer-targets"]], "threshold": 1}
        root_doc, _ = _ceremony(roles_override=one_key_targets)
        with self.assertRaises(ValueError):
            rt.validate_tuf_root_doc(root_doc)

    def test_root_keys_that_also_sign_binaries_fail_the_gate(self) -> None:
        def shared(roles, kids):
            roles["binaries"] = copy.deepcopy(roles["root"])
        root_doc, _ = _ceremony(roles_override=shared)
        with self.assertRaises(ValueError):
            rt.validate_tuf_root_doc(root_doc)

    def test_online_roles_sharing_a_key_fail_the_gate(self) -> None:
        def shared(roles, kids):
            roles["rollout"] = copy.deepcopy(roles["content"])
        root_doc, _ = _ceremony(roles_override=shared)
        with self.assertRaises(ValueError):
            rt.validate_tuf_root_doc(root_doc)

    def test_root_lifetime_above_limit_fails_both_gates(self) -> None:
        root_doc, transcript = _ceremony(expires_days=rt.max_root_expires_days() + 1)
        with self.assertRaisesRegex(ValueError, "exceeds max lifetime"):
            rt.validate_tuf_root_doc(root_doc)
        with self.assertRaisesRegex(ValueError, "exceeds max lifetime"):
            ct.check_root(root_doc, transcript, REQUEST)

    def test_root_lifetime_above_request_fails_check_root(self) -> None:
        root_doc, transcript = _ceremony(expires_days=400)
        shorter = {**REQUEST, "expires_days": 365}
        with self.assertRaisesRegex(ValueError, "exceeds max lifetime"):
            ct.check_root(root_doc, transcript, shorter)

    def test_check_root_requires_created_at_and_enforces_creation_anchored_bounds(self) -> None:
        root_doc, transcript = _ceremony(expires_days=REQUEST["expires_days"])
        missing = copy.deepcopy(transcript)
        del missing["created_at"]
        with self.assertRaisesRegex(ValueError, "missing 'created_at'"):
            ct.check_root(root_doc, missing, REQUEST)

        empty = copy.deepcopy(transcript)
        empty["created_at"] = "   "
        with self.assertRaisesRegex(ValueError, "missing 'created_at'"):
            ct.check_root(root_doc, empty, REQUEST)

        historical = copy.deepcopy(transcript)
        created_at = rt.parse_utc_timestamp(historical["created_at"]) - timedelta(days=10)
        historical["created_at"] = created_at.isoformat().replace("+00:00", "Z")
        with self.assertRaisesRegex(ValueError, "exceeds max lifetime"):
            ct.check_root(root_doc, historical, REQUEST)

        not_after = copy.deepcopy(transcript)
        expires_at = rt.parse_utc_timestamp(root_doc["signed"]["expires"])
        not_after["created_at"] = (expires_at + timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
        with self.assertRaisesRegex(ValueError, "not after transcript created_at"):
            ct.check_root(root_doc, not_after, REQUEST)

    def test_check_committed_uses_custom_root_limits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(Path(tmp), {**REQUEST, "expires_days": 90})
            limits_path = repo / "contracts" / "limits.toml"
            limits_text = limits_path.read_text("utf-8").replace(
                "max_root_expires_days = 730",
                "max_root_expires_days = 100",
            )
            limits_path.write_text(limits_text, "utf-8")
            root_doc, transcript = _ceremony(expires_days=120)
            (repo / "deploy/release/tuf/1.root.json").write_text(json.dumps(root_doc), "utf-8")
            (repo / REQUEST["transcript_path"]).write_text(json.dumps(transcript), "utf-8")
            with self.assertRaisesRegex(ValueError, "exceeds max lifetime"):
                ct.check_committed(root=repo)


class CheckRootTests(unittest.TestCase):
    def test_a_root_signed_by_one_environment_only_fails(self) -> None:
        for only in ROOT_SIGNERS:
            root_doc, transcript = _ceremony(signing_roles=(only,))
            with self.assertRaises(ValueError):
                ct.check_root(root_doc, transcript, REQUEST)

    def test_a_two_environment_role_with_both_keys_in_one_environment_fails(self) -> None:
        def same_env(roles, kids):
            roles["binaries"]["key_ids"] = [kids["release-signer-binaries"], kids["release-signer-content"]]
            roles["content"]["key_ids"] = [kids["rebuilder-binaries"]]
        root_doc, transcript = _ceremony(roles_override=same_env)
        with self.assertRaisesRegex(ValueError, "one key from each custodian environment"):
            ct.check_root(root_doc, transcript, REQUEST)

    def test_a_participant_whose_public_key_differs_from_the_root_fails(self) -> None:
        root_doc, transcript = _ceremony()
        _, other_transcript = _ceremony()
        transcript["participants"][2]["public_key_b64"] = other_transcript["participants"][2]["public_key_b64"]
        with self.assertRaisesRegex(ValueError, "public key differs"):
            ct.check_root(root_doc, transcript, REQUEST)

    def test_a_transcript_that_does_not_match_the_root_fails(self) -> None:
        root_doc, transcript = _ceremony()
        other = copy.deepcopy(transcript)
        other["root_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            ct.check_root(root_doc, other, REQUEST)
        moved = copy.deepcopy(transcript)
        rebuilder = next(p for p in moved["participants"] if p["role"] == "rebuilder-root")
        rebuilder["environment"] = "release-signer"
        with self.assertRaises(ValueError):
            ct.check_root(root_doc, moved, REQUEST)
        unsigned = copy.deepcopy(transcript)
        next(p for p in unsigned["participants"] if p["signed_root"])["signed_root"] = False
        with self.assertRaises(ValueError):
            ct.check_root(root_doc, unsigned, REQUEST)

    def test_a_transcript_holding_key_material_fails(self) -> None:
        root_doc, transcript = _ceremony()
        transcript["participants"][0]["seed_b64"] = "AAAA"
        with self.assertRaises(ValueError):
            ct.check_root(root_doc, transcript, REQUEST)


class RoundTests(unittest.TestCase):
    def test_the_committed_request_plans_one_job_per_environment(self) -> None:
        outputs = ct.plan(dry_run=True)
        matrix = json.loads(outputs["environments"])["include"]
        self.assertEqual([m["environment"] for m in matrix], ["rebuilder", "release-signer"])
        rebuilder_keys = matrix[0]["keys"].split()
        self.assertIn("rebuilder-root=GRDR_TUF_DRYRUN_ROOT_KEY", rebuilder_keys)
        self.assertEqual(len(rebuilder_keys) + len(matrix[1]["keys"].split()), len(REQUEST["custodians"]))
        self.assertEqual(outputs["root_path"], "deploy/release/tuf/1.root.json")
        self.assertEqual(outputs["proposer_environment"], "release-signer")

    def test_a_dry_run_never_names_a_kept_secret(self) -> None:
        for custodian in REQUEST["custodians"]:
            kept, throwaway = ct.secret_name(custodian, False), ct.secret_name(custodian, True)
            self.assertEqual(kept, custodian["secret"])
            self.assertTrue(throwaway.startswith(ct.DRY_RUN_SECRET_PREFIX))
            self.assertNotIn(throwaway, {c["secret"] for c in REQUEST["custodians"]})

    def test_a_rerun_never_overwrites_stored_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(Path(tmp))
            stored = "GRDR_TUF_ROOT_KEY"
            ct.check_fresh("rebuilder", ["GRDR_CEREMONY_APP_KEY"], dry_run=False, root=repo)
            with self.assertRaisesRegex(ValueError, "never overwritten"):
                ct.check_fresh("rebuilder", ["GRDR_CEREMONY_APP_KEY", stored], dry_run=False, root=repo)
            ct.check_fresh("release-signer", ["GRDR_TUF_DRYRUN_ROOT_KEY"], dry_run=False, root=repo)
            ct.check_fresh("rebuilder", [stored], dry_run=True, root=repo)
            with self.assertRaises(ValueError):
                ct.check_fresh("unknown", [], dry_run=False, root=repo)

    def test_only_root_key_holders_sign(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(Path(tmp))
            draft = _draft(*_ceremony())
            signers = json.loads(ct.root_signers(draft, dry_run=False, root=repo)["signers"])["include"]
            self.assertEqual([s["role"] for s in signers], ["release-signer-root", "rebuilder-root"])
            self.assertEqual({s["secret"] for s in signers}, {"GRDR_TUF_ROOT_KEY"})
            self.assertEqual(len(signers[0]["env_keys"].split()), 7)
            self.assertIn("release-signer-content=GRDR_TUF_CONTENT_KEY", signers[0]["env_keys"].split())
            self.assertEqual(len(signers[1]["env_keys"].split()), 3)
            self.assertIn("rebuilder-binaries=GRDR_TUF_BINARIES_KEY", signers[1]["env_keys"].split())
            dry_signers = json.loads(ct.root_signers(draft, dry_run=True, root=repo)["signers"])["include"]
            self.assertIn("release-signer-content=GRDR_TUF_DRYRUN_CONTENT_KEY", dry_signers[0]["env_keys"].split())
            moved = copy.deepcopy(draft)
            next(c for c in moved["contributions"] if c["role"] == "rebuilder-root")["environment"] = "release-signer"
            with self.assertRaises(ValueError):
                ct.root_signers(moved, dry_run=False, root=repo)
            draft["ceremony_id"] = "another-ceremony"
            with self.assertRaises(ValueError):
                ct.root_signers(draft, dry_run=False, root=repo)
            wrong_kind = _draft(*_ceremony())
            wrong_kind["root"]["root_kind"] = "deployment"
            with self.assertRaisesRegex(ValueError, "different root kind"):
                ct.root_signers(wrong_kind, dry_run=False, root=repo)

    def test_environment_terms_derives_all_keys_and_validates_signer_role_and_secret(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(Path(tmp))
            rs_terms = ct.environment_terms(
                "release-signer",
                dry_run=False,
                role="release-signer-root",
                secret="GRDR_TUF_ROOT_KEY",
                root=repo,
            )
            self.assertEqual(rs_terms["ceremony_id"], REQUEST["ceremony_id"])
            self.assertEqual(rs_terms["kind"], "project")
            self.assertEqual(rs_terms["expires_days"], str(REQUEST["expires_days"]))
            self.assertEqual(len(rs_terms["env_keys"].split()), 7)
            self.assertIn("release-signer-content=GRDR_TUF_CONTENT_KEY", rs_terms["env_keys"].split())

            dry_terms = ct.environment_terms(
                "rebuilder",
                dry_run=True,
                role="rebuilder-root",
                secret="GRDR_TUF_DRYRUN_ROOT_KEY",
                root=repo,
            )
            self.assertEqual(len(dry_terms["env_keys"].split()), 3)
            self.assertIn("rebuilder-binaries=GRDR_TUF_DRYRUN_BINARIES_KEY", dry_terms["env_keys"].split())

            for kwargs in (
                {"environment": "unknown-env", "dry_run": False},
                {"environment": "release-signer", "dry_run": False, "role": "release-signer-content", "secret": "GRDR_TUF_CONTENT_KEY"},
                {"environment": "release-signer", "dry_run": False, "role": "rebuilder-root", "secret": "GRDR_TUF_ROOT_KEY"},
                {"environment": "release-signer", "dry_run": False, "role": "../evil", "secret": "GRDR_TUF_ROOT_KEY"},
                {"environment": "release-signer", "dry_run": True, "role": "release-signer-root", "secret": "GRDR_TUF_ROOT_KEY"},
                {"environment": "release-signer", "dry_run": False, "role": "release-signer-root", "secret": "GRDR_TUF_DRYRUN_ROOT_KEY"},
                {"environment": "release-signer", "dry_run": False, "role": "release-signer-root", "secret": None},
            ):
                with self.subTest(kwargs), self.assertRaises(ValueError):
                    ct.environment_terms(root=repo, **kwargs)

    def test_contributions_must_come_from_their_own_environment_artefact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(Path(tmp) / "repo")
            base = Path(tmp) / "contributions"

            def lay_out() -> None:
                shutil.rmtree(base, ignore_errors=True)
                for c in REQUEST["custodians"]:
                    _write(base / f"contribution-{c['environment']}" / f"{c['role']}.json",
                           {"ceremony_id": REQUEST["ceremony_id"], "role": c["role"], "environment": c["environment"]})

            lay_out()
            self.assertEqual(len(ct.collect_contributions(base, root=repo)), len(REQUEST["custodians"]))
            _write(base / "contribution-rebuilder" / "release-signer-root.json", {})
            with self.assertRaises(ValueError):
                ct.collect_contributions(base, root=repo)
            lay_out()
            _write(base / "contribution-intruder" / "rebuilder-root.json", {})
            with self.assertRaises(ValueError):
                ct.collect_contributions(base, root=repo)
            lay_out()
            _write(base / "contribution-rebuilder" / "rebuilder-root.json",
                   {"ceremony_id": REQUEST["ceremony_id"], "role": "rebuilder-root", "environment": "release-signer"})
            with self.assertRaises(ValueError):
                ct.collect_contributions(base, root=repo)

    def test_signatures_must_be_by_the_contributed_root_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(Path(tmp) / "repo")
            base = Path(tmp) / "signatures"
            draft = _draft(*_ceremony())
            kids = {c["role"]: c["key_id"] for c in draft["contributions"]}
            for role in ROOT_SIGNERS:
                _write(base / f"signature-{role}" / f"{role}.json",
                       {"ceremony_id": REQUEST["ceremony_id"], "signature": {"keyid": kids[role]}})
            self.assertEqual(len(ct.collect_signatures(base, draft, root=repo)), 2)
            _write(base / "signature-rebuilder-root" / "rebuilder-root.json",
                   {"ceremony_id": REQUEST["ceremony_id"], "signature": {"keyid": kids["release-signer-root"]}})
            with self.assertRaises(ValueError):
                ct.collect_signatures(base, draft, root=repo)
            _write(base / "signature-rebuilder-root" / "rebuilder-root.json",
                   {"ceremony_id": REQUEST["ceremony_id"], "signature": {"keyid": kids["rebuilder-root"]}})
            _write(base / "signature-rebuilder-binaries" / "rebuilder-binaries.json", {})
            with self.assertRaises(ValueError):
                ct.collect_signatures(base, draft, root=repo)

    def test_a_kept_root_is_never_made_twice(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(Path(tmp))
            ct.plan(dry_run=False, root=repo)
            root_doc, transcript = _ceremony()
            (repo / "deploy/release/tuf/1.root.json").write_text(json.dumps(root_doc), "utf-8")
            (repo / REQUEST["transcript_path"]).write_text(json.dumps(transcript), "utf-8")
            with self.assertRaises(ValueError):
                ct.plan(dry_run=False, root=repo)
            ct.plan(dry_run=True, root=repo)
            self.assertEqual(ct.check_committed(root=repo), transcript["root_fingerprint"])

    def test_malformed_requests_are_refused(self) -> None:
        cases = {
            "duplicate role": {"custodians": REQUEST["custodians"] + [REQUEST["custodians"][0]]},
            "bad environment": {"custodians": [{"role": "release-signer-root", "environment": "Release Signer",
                                                "secret": "GRDR_TUF_ROOT_KEY"}]},
            "no custodians": {"custodians": []},
            "unknown kind": {"kind": "deployment"},
            "escaping transcript": {"transcript_path": "../transcript.json"},
            "no workflows": {"workflows": []},
            "workflow without a path": {"workflows": [{"jobs": ["sign"]}]},
            "workflow listed twice": {"workflows": [{"path": WORKFLOW}, {"path": WORKFLOW}]},
            "workflow escaping the repository": {"workflows": [{"path": "../outside.yml"}]},
            "empty job list": {"workflows": [{"path": WORKFLOW, "jobs": []}]},
            "job listed twice": {"workflows": [{"path": WORKFLOW, "jobs": ["sign", "sign"]}]},
            "job that is not an id": {"workflows": [{"path": WORKFLOW, "jobs": ["sign now"]}]},
            "unknown workflow key": {"workflows": [{"path": WORKFLOW, "extra": "x"}]},
            "duplicate normalized workflow path": {
                "workflows": [{"path": WORKFLOW}, {"path": f"./{WORKFLOW}"}]
            },
            "proposer outside the custodians": {"proposer_environment": "elsewhere"},
            "shared secret": {"custodians": [
                {"role": "a-root", "environment": "e", "secret": "GRDR_TUF_ROOT_KEY"},
                {"role": "b-root", "environment": "e", "secret": "GRDR_TUF_ROOT_KEY"}]},
            "dry-run secret kept": {"custodians": [
                {"role": "a-root", "environment": "e", "secret": "GRDR_TUF_DRYRUN_ROOT_KEY"}]},
            "excessive expires_days": {"expires_days": rt.max_root_expires_days() + 1},
        }
        for name, change in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                repo = _repo(Path(tmp), {**REQUEST, **change})
                with self.assertRaises(ValueError):
                    ct.load_request(root=repo)

    def test_the_committed_root_matches_its_transcript_once_made(self) -> None:
        ct.check_committed()


class SigningSecretTests(unittest.TestCase):
    def test_each_environment_names_the_secret_that_keeps_the_key_of_a_role(self) -> None:
        self.assertEqual(ct.signing_secret("release-signer", "binaries", dry_run=False), "GRDR_TUF_BINARIES_KEY")
        self.assertEqual(ct.signing_secret("rebuilder", "targets", dry_run=True), "GRDR_TUF_DRYRUN_TARGETS_KEY")
        self.assertEqual(ct.signing_secret("release-signer", "timestamp", dry_run=False), "GRDR_TUF_TIMESTAMP_KEY")

    def test_an_environment_that_keeps_no_key_for_a_role_is_refused(self) -> None:
        for environment, role in (("rebuilder", "timestamp"), ("rebuilder", "snapshot"), ("elsewhere", "binaries")):
            with self.subTest(environment, role=role), self.assertRaises(ValueError):
                ct.signing_secret(environment, role, dry_run=False)


class WorkflowTests(unittest.TestCase):
    def test_the_committed_workflows_keep_custodian_environments_to_the_ceremony(self) -> None:
        self.assertEqual(ct.check_workflows(), [])

    def test_another_workflow_cannot_use_a_custodian_environment(self) -> None:
        cases = {
            "inline": "jobs:\n  steal:\n    environment: release-signer\n",
            "quoted": "jobs:\n  steal:\n    environment: 'rebuilder' # comment\n",
            "mapping": "jobs:\n  steal:\n    environment:\n      url: https://example.test\n      name: rebuilder\n",
            "expression": "jobs:\n  steal:\n    environment: ${{ inputs.env }}\n",
        }
        for name, text in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                repo = _repo(Path(tmp))
                (repo / ct.WORKFLOWS_DIR / "other.yml").write_text(text, "utf-8")
                self.assertEqual(len(ct.check_workflows(root=repo)), 1)

    def test_a_listed_workflow_may_use_a_custodian_environment_only_in_its_listed_jobs(self) -> None:
        release = ".github/workflows/release.yml"
        text = (
            "name: release\njobs:\n"
            "  verify:\n    runs-on: x\n    steps:\n      - run: echo\n"
            "  tuf-sign-release:\n    environment: release-signer\n    steps:\n      - run: echo\n"
            "  tuf-cosign-rebuilder:\n    environment:\n      name: rebuilder\n    steps:\n      - run: echo\n"
        )
        request = {**REQUEST, "workflows": [
            {"path": WORKFLOW}, {"path": release, "jobs": ["tuf-sign-release", "tuf-cosign-rebuilder"]}]}
        cases = {
            "only the listed jobs": (text, []),
            "another job": (text + "  rebuild:\n    environment: rebuilder\n", ["job `rebuild`"]),
            "an inline environment on the first job": (
                text.replace("  verify:\n", "  verify:\n    environment: release-signer\n"), ["job `verify`"]),
            "an expression in a listed job": (
                text.replace("environment: release-signer", "environment: ${{ inputs.env }}"), ["expression"]),
        }
        for name, (workflow_text, expected) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                repo = _repo(Path(tmp), request)
                (repo / release).write_text(workflow_text, "utf-8")
                problems = ct.check_workflows(root=repo)
                self.assertEqual(len(problems), len(expected), problems)
                for fragment, problem in zip(expected, problems):
                    self.assertIn(fragment, problem)

    def test_a_listed_workflow_without_jobs_may_use_them_in_any_job(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(Path(tmp))
            (repo / WORKFLOW).write_text("jobs:\n  one:\n    environment: rebuilder\n  two:\n    environment: release-signer\n", "utf-8")
            self.assertEqual(ct.check_workflows(root=repo), [])

    def test_the_committed_release_workflow_names_a_custodian_environment_in_exactly_its_signing_jobs(self) -> None:
        request = ct.load_request()
        listed = ct.workflow_jobs(request)[".github/workflows/release.yml"]
        self.assertEqual(listed, {"tuf-sign-release", "tuf-cosign-rebuilder"})
        text = (rt.ROOT / ".github" / "workflows" / "release.yml").read_text("utf-8")
        owners = ct._owning_jobs(text)
        by_job = {owners[line]: value for line, value in ct._environment_values(text) if value in ct.custodian_environments(request)}
        self.assertEqual(by_job, {"tuf-sign-release": "release-signer", "tuf-cosign-rebuilder": "rebuilder"})

    def test_the_signing_jobs_run_only_on_main_of_the_public_repository(self) -> None:
        text = (rt.ROOT / ".github" / "workflows" / "release.yml").read_text("utf-8")
        dist = tomllib.loads((rt.ROOT / "deploy" / "release" / "dist.toml").read_text("utf-8"))
        main_ref = dist["signing"]["source_ref"]
        for job in sorted(ct.workflow_jobs(ct.load_request())[".github/workflows/release.yml"]):
            with self.subTest(job):
                block = re.search(rf"^  {re.escape(job)}:\n((?:    .*\n|\n)+)", text, re.M)
                self.assertIsNotNone(block)
                condition = re.search(r"^    if: (.*)$", block.group(1), re.M)
                self.assertIsNotNone(condition, f"{job} has no job-level if")
                self.assertIn(f"github.ref == '{main_ref}'", condition.group(1))
                self.assertIn("github.event.repository.private == false", condition.group(1))

    def test_other_environments_stay_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(Path(tmp))
            (repo / ct.WORKFLOWS_DIR / "release.yml").write_text(
                "jobs:\n  sign:\n    environment: kernel-object-signing\n", "utf-8")
            self.assertEqual(ct.check_workflows(root=repo), [])

    def test_ambiguous_yaml_constructs_fail_closed(self) -> None:
        cases = {
            "flow mapping": "jobs:\n  steal:\n    environment: { name: release-signer }\n",
            "quoted environment key": 'jobs:\n  steal:\n    "environment": release-signer\n',
            "block scalar": "jobs:\n  steal:\n    environment: |\n      release-signer\n",
            "anchor and alias": "jobs:\n  steal:\n    environment: &e release-signer\n",
            "tab indentation": "jobs:\n\tsteal:\n\t\tenvironment: release-signer\n",
            "quoted job id after valid job": (
                "jobs:\n  allowed:\n    runs-on: ubuntu-latest\n"
                '  "evil":\n    environment: release-signer\n'
            ),
        }
        release = ".github/workflows/release.yml"
        request = {**REQUEST, "workflows": [{"path": WORKFLOW}, {"path": release, "jobs": ["allowed"]}]}
        for name, text in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                repo = _repo(Path(tmp), request)
                (repo / release).write_text(text, "utf-8")
                self.assertTrue(ct.check_workflows(root=repo), f"{name} should fail closed")


if __name__ == "__main__":
    unittest.main()
