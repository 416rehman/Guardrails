# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Unit tests for deploy/release/ceremony_tools.py."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ceremony_tools as ct
import release_tools as rt

# Generates Ed25519 keys and signs one message with the chosen ones, in Node's crypto, so the
# test needs no Python package beyond the standard library.
NODE_SIGNER = (
    "const c=require('crypto'),fs=require('fs');"
    "const d=JSON.parse(fs.readFileSync(0,'utf8'));"
    "const msg=Buffer.from(d.msg_b64,'base64');"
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
REQUEST = {
    "schema": ct.REQUEST_SCHEMA,
    "ceremony_id": "project-root-test",
    "kind": "project",
    "expires_days": 730,
    "transcript_path": "deploy/release/tuf/1.root.transcript.json",
    "custodians": [
        {"role": "release-signer", "environment": "release-signer"},
        {"role": "release-ops", "environment": "release-signer"},
        {"role": "rebuilder", "environment": "rebuilder"},
    ],
}


def _node(script: str, payload: dict) -> str:
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("Node.js is needed to make Ed25519 test keys")
    proc = subprocess.run([node, "-e", script], input=json.dumps(payload), text=True,
                          capture_output=True, timeout=30, check=True)
    return proc.stdout


def _kid(pub_b64: str) -> str:
    return f"kid_{hashlib.sha256(base64.b64decode(pub_b64)).hexdigest()[:16]}"


def _ceremony(signing_roles: tuple[str, ...] = ("release-signer", "rebuilder")) -> tuple[dict, dict]:
    """A root in the ceremony layout signed by `signing_roles`, and its transcript."""
    keys = json.loads(_node(NODE_SIGNER, {"count": 3, "msg_b64": ""}))
    by_role = dict(zip(("release-signer", "release-ops", "rebuilder"), keys))
    kids = {role: _kid(k["pub_b64"]) for role, k in by_role.items()}
    offline = [kids["release-signer"], kids["rebuilder"]]
    online = [kids["release-ops"]]
    roles = {name: {"key_ids": offline, "threshold": 2} for name in ("root", "binaries", "content")}
    roles.update({name: {"key_ids": online, "threshold": 1}
                  for name in ("timestamp", "snapshot", "targets", "rollout", "mirror")})
    signed = {
        "root_kind": "project",
        "version": 1,
        "expires": "2099-01-01T00:00:00Z",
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
    transcript = {
        "ceremony_id": REQUEST["ceremony_id"],
        "root_kind": "project",
        "root_version": 1,
        "created_at": "2026-12-05T00:00:00Z",
        "root_sha256": digest,
        "root_fingerprint": f"fp_{digest}",
        "participants": [
            {"participant_id": f"{c['role']}@{c['environment']}", "role": c["role"],
             "environment": c["environment"], "key_id": kids[c["role"]],
             "public_key_b64": by_role[c["role"]]["pub_b64"], "algorithm": "ed25519",
             "signed_root": c["role"] in signing_roles}
            for c in REQUEST["custodians"]
        ],
        "signature_key_ids": [s["keyid"] for s in signatures],
        "redaction_verified": True,
    }
    return {"signed": signed, "signatures": signatures}, transcript


def _repo(tmp: Path, request: dict | None = None) -> Path:
    """A repository root holding dist.toml and a ceremony request, for plan and check-committed."""
    (tmp / "deploy" / "release" / "ceremony").mkdir(parents=True)
    (tmp / "deploy" / "release" / "tuf").mkdir(parents=True)
    shutil.copy(rt.ROOT / "deploy" / "release" / "dist.toml", tmp / "deploy" / "release" / "dist.toml")
    request = request or REQUEST
    lines = [f'{k} = {json.dumps(request[k])}' for k in ("schema", "ceremony_id", "kind", "expires_days",
                                                         "transcript_path")]
    for custodian in request["custodians"]:
        lines += ["[[custodians]]", f'role = {json.dumps(custodian["role"])}',
                  f'environment = {json.dumps(custodian["environment"])}']
    (tmp / ct.REQUEST_PATH).write_text("\n".join(lines) + "\n", "utf-8")
    return tmp


class CeremonyToolsTests(unittest.TestCase):
    def test_the_committed_request_plans_one_job_per_environment(self) -> None:
        outputs = ct.plan(dry_run=True)
        matrix = json.loads(outputs["environments"])["include"]
        self.assertEqual(
            matrix,
            [{"environment": "rebuilder", "roles": "rebuilder"},
             {"environment": "release-signer", "roles": "release-signer release-ops"}],
        )
        self.assertEqual(outputs["root_path"], "deploy/release/tuf/1.root.json")

    def test_a_ceremony_root_signed_in_both_environments_passes(self) -> None:
        root_doc, transcript = _ceremony()
        self.assertEqual(ct.check_root(root_doc, transcript, REQUEST), transcript["root_fingerprint"])

    def test_a_root_signed_by_one_environment_only_fails(self) -> None:
        for only in ("release-signer", "rebuilder"):
            root_doc, transcript = _ceremony(signing_roles=(only,))
            with self.assertRaises(ValueError):
                ct.check_root(root_doc, transcript, REQUEST)

    def test_a_transcript_that_does_not_match_the_root_fails(self) -> None:
        root_doc, transcript = _ceremony()
        other = copy.deepcopy(transcript)
        other["root_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            ct.check_root(root_doc, other, REQUEST)
        moved = copy.deepcopy(transcript)
        moved["participants"][2]["environment"] = "release-signer"
        with self.assertRaises(ValueError):
            ct.check_root(root_doc, moved, REQUEST)
        unsigned = copy.deepcopy(transcript)
        unsigned["participants"][0]["signed_root"] = False
        with self.assertRaises(ValueError):
            ct.check_root(root_doc, unsigned, REQUEST)

    def test_a_transcript_holding_key_material_fails(self) -> None:
        root_doc, transcript = _ceremony()
        transcript["participants"][0]["seed_b64"] = "AAAA"
        with self.assertRaises(ValueError):
            ct.check_root(root_doc, transcript, REQUEST)

    def test_a_tampered_root_fails(self) -> None:
        root_doc, transcript = _ceremony()
        root_doc["signed"]["roles"]["targets"]["key_ids"] = list(root_doc["signed"]["roles"]["root"]["key_ids"][:1])
        with self.assertRaises(ValueError):
            ct.check_root(root_doc, transcript, REQUEST)

    def test_only_root_key_holders_sign(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(Path(tmp))
            root_doc, transcript = _ceremony()
            draft = {
                "ceremony_id": REQUEST["ceremony_id"],
                "root": root_doc["signed"],
                "contributions": [{"role": p["role"], "key_id": p["key_id"]} for p in transcript["participants"]],
            }
            signers = json.loads(ct.root_signers(draft, root=repo)["signers"])["include"]
            self.assertEqual(signers, [{"environment": "rebuilder", "roles": "rebuilder"},
                                       {"environment": "release-signer", "roles": "release-signer"}])
            draft["root"]["roles"]["root"]["key_ids"] = [draft["contributions"][1]["key_id"]]
            with self.assertRaises(ValueError):
                ct.root_signers(draft, root=repo)
            draft["ceremony_id"] = "another-ceremony"
            with self.assertRaises(ValueError):
                ct.root_signers(draft, root=repo)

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
            "bad environment": {"custodians": [{"role": "release-signer", "environment": "Release Signer"}]},
            "no custodians": {"custodians": []},
            "unknown kind": {"kind": "deployment"},
            "escaping transcript": {"transcript_path": "../transcript.json"},
        }
        for name, change in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                repo = _repo(Path(tmp), {**REQUEST, **change})
                with self.assertRaises(ValueError):
                    ct.load_request(root=repo)

    def test_the_committed_root_matches_its_transcript_once_made(self) -> None:
        ct.check_committed()


if __name__ == "__main__":
    unittest.main()
