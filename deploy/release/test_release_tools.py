# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Unit tests for deploy/release modules."""

from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import inspect
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tomllib
import tempfile
import tomllib
import unittest
import unittest.mock
import xml.etree.ElementTree as ET
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import archive_tools as at
import asset_kind_tools as ak
import component_tools as ct
import config_tools as cfg_tools
import installer_tools as it
import manifest_tools as mt
import msix_build as mb
import msix_tools as mx
import release_tools as rt
import sbom_tools as st
import security_tools as sec_tools
import template_tools as tpl_tools
import trust_tools as tt


def _assert_matches_schema(doc: object, schema: dict, path: str = "$") -> None:
    expected_type = schema.get("type")
    if expected_type is not None:
        allowed = expected_type if isinstance(expected_type, list) else [expected_type]
        type_ok = any(
            (t == "null" and doc is None)
            or (t == "boolean" and isinstance(doc, bool))
            or (t == "integer" and isinstance(doc, int) and not isinstance(doc, bool))
            or (t == "string" and isinstance(doc, str))
            or (t == "array" and isinstance(doc, list))
            or (t == "object" and isinstance(doc, dict))
            for t in allowed
        )
        if not type_ok:
            raise AssertionError(f"{path}: expected type {allowed}, got {type(doc).__name__}")
    if doc is None:
        return
    if "const" in schema and doc != schema["const"]:
        raise AssertionError(f"{path}: expected const {schema['const']!r}, got {doc!r}")
    if "enum" in schema and doc not in schema["enum"]:
        raise AssertionError(f"{path}: {doc!r} not in enum {schema['enum']}")
    if isinstance(doc, str) and "pattern" in schema:
        if not re.match(schema["pattern"], doc):
            raise AssertionError(f"{path}: {doc!r} failed pattern {schema['pattern']}")
    if isinstance(doc, str) and "minLength" in schema:
        if len(doc) < schema["minLength"]:
            raise AssertionError(f"{path}: string len {len(doc)} < minLength {schema['minLength']}")
    if isinstance(doc, int) and not isinstance(doc, bool) and "minimum" in schema:
        if doc < schema["minimum"]:
            raise AssertionError(f"{path}: {doc} < minimum {schema['minimum']}")
    if isinstance(doc, list):
        if "minItems" in schema and len(doc) < schema["minItems"]:
            raise AssertionError(f"{path}: array len {len(doc)} < minItems {schema['minItems']}")
        if "items" in schema:
            for idx, item in enumerate(doc):
                _assert_matches_schema(item, schema["items"], f"{path}[{idx}]")
    if isinstance(doc, dict):
        if "minProperties" in schema and len(doc) < schema["minProperties"]:
            raise AssertionError(f"{path}: object keys {len(doc)} < minProperties {schema['minProperties']}")
        for req in schema.get("required", []):
            if req not in doc:
                raise AssertionError(f"{path}: missing required key {req!r}")
        props = schema.get("properties", {})
        addl = schema.get("additionalProperties", True)
        for key, val in doc.items():
            if key in props:
                _assert_matches_schema(val, props[key], f"{path}.{key}")
            elif addl is False:
                raise AssertionError(f"{path}: unexpected additionalProperty {key!r}")
            elif isinstance(addl, dict):
                _assert_matches_schema(val, addl, f"{path}.{key}")


def _fake_cargo_metadata(root_name: str = "grdr") -> dict:
    return {
        "workspace_members": [f"{root_name} 0.1.0 (path+file:///repo)"],
        "packages": [
            {
                "id": f"{root_name} 0.1.0 (path+file:///repo)",
                "name": root_name,
                "version": "0.1.0",
                "license": "Apache-2.0",
            },
            {
                "id": "grdr-crypto 0.1.0 (path+file:///repo/crates/grdr-crypto)",
                "name": "grdr-crypto",
                "version": "0.1.0",
                "license": "Apache-2.0",
            },
        ],
        "resolve": {
            "nodes": [
                {
                    "id": f"{root_name} 0.1.0 (path+file:///repo)",
                    "deps": [{"pkg": "grdr-crypto 0.1.0 (path+file:///repo/crates/grdr-crypto)"}],
                },
                {
                    "id": "grdr-crypto 0.1.0 (path+file:///repo/crates/grdr-crypto)",
                    "deps": [],
                },
            ]
        },
    }


def _copy_release_config_fixture(dst_root: Path) -> None:
    rel_files = [
        "Cargo.toml",
        "Cargo.lock",
        "lifecycle.toml",
        ".github/workflows/release.yml",
        "security/fips-policy.toml",
        "contracts/support.toml",
        "contracts/upgrade-path.json",
        "contracts/surfaces.toml",
        "contracts/limits.toml",
        "contracts/interface/brand/brand.toml",
        "deploy/release/VERSION",
        "deploy/release/release-please-config.json",
        "deploy/release/.release-please-manifest.json",
        "deploy/release/dist.toml",
        "deploy/release/checklist.toml",
        "deploy/release/components.toml",
        "deploy/release/release-manifest.schema.json",
        "deploy/release/tuf/1.root.json",
        "deploy/release/sigstore/trusted_root.json",
        "deploy/packaging/wix/Package.wxs",
        "deploy/packaging/deb/nfpm.yaml",
        "deploy/packaging/deb/nfpm-server.yaml",
        "deploy/packaging/rpm/nfpm.yaml",
        "deploy/packaging/rpm/nfpm-server.yaml",
        "deploy/packaging/windows/grdr-services.json",
    ]
    for manifest in sorted((rt.ROOT / "crates").glob("*/Cargo.toml")) + sorted((rt.ROOT / "programs").glob("*/Cargo.toml")):
        rel_files.append(manifest.relative_to(rt.ROOT).as_posix())
    cfg = ct.load_components_config(rt.ROOT)
    for comp in cfg.get("components", []):
        mpath = str(comp["manifest_path"])
        rel_files.append(mpath)
        if not bool(comp.get("workspace")):
            rel_files.append((Path(mpath).parent / "Cargo.lock").as_posix())

    for rel in sorted(set(rel_files)):
        dst = dst_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(rt.ROOT / rel, dst)

    rp_cfg = json.loads((rt.ROOT / "deploy" / "release" / "release-please-config.json").read_text("utf-8"))
    for pkg_path in rp_cfg.get("packages", {}):
        pkg_dir = dst_root / pkg_path
        pkg_dir.mkdir(parents=True, exist_ok=True)
        src_cargo = rt.ROOT / pkg_path / "Cargo.toml"
        if src_cargo.is_file() and not (pkg_dir / "Cargo.toml").is_file():
            shutil.copy2(src_cargo, pkg_dir / "Cargo.toml")


class ReleaseToolsTests(unittest.TestCase):
    def test_release_configs_and_real_roots_pass(self) -> None:
        summary = rt.check_release_configs()
        self.assertEqual(summary["bundle_version"], "0.1.0")
        self.assertGreaterEqual(summary["package_count"], 20)

    def test_release_configs_reject_unaliased_self_dep_and_bad_bootstrap_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "repo"
            _copy_release_config_fixture(fake)
            rt.check_release_configs(fake)

            keys_cargo = fake / "crates" / "grdr-keys" / "Cargo.toml"
            orig_keys_toml = keys_cargo.read_text("utf-8")
            keys_cargo.write_text(
                orig_keys_toml.replace(
                    'grdr_keys = { package = "grdr-keys", path = ".", features = ["testkit"] }',
                    'grdr-keys = { path = ".", features = ["testkit"] }',
                    1,
                ),
                "utf-8",
            )
            with self.assertRaisesRegex(ValueError, "un-aliased self-dependency"):
                rt.check_release_configs(fake)

            for bad_block in (
                '\n[dependencies]\ngrdr-keys = { path = "." }\n',
                '\n[build-dependencies]\ngrdr-keys = { path = "./" }\n',
                '\n[dev-dependencies]\ngrdr-keys = { package = "grdr-keys", path = "." }\n',
                '\n[target."cfg(unix)".dev-dependencies]\ngrdr-keys = { path = "." }\n',
                '\n[dev-dependencies]\ngrdr-keys = { workspace = true }\n',
            ):
                base_toml = orig_keys_toml.split("[dependencies]", 1)[0]
                keys_cargo.write_text(base_toml + bad_block, "utf-8")
                with self.assertRaisesRegex(ValueError, "un-aliased self-dependency"):
                    rt.check_release_configs(fake)

            keys_cargo.write_text(orig_keys_toml, "utf-8")
            rt.check_release_configs(fake)

            desktop_cargo = fake / "desktop" / "grdr-desktop" / "Cargo.toml"
            orig_desktop_toml = desktop_cargo.read_text("utf-8")
            desktop_cargo.write_text(
                orig_desktop_toml.replace(
                    "[dev-dependencies]\n",
                    '[dev-dependencies]\ngrdr-desktop = { path = "." }\n',
                    1,
                ),
                "utf-8",
            )
            with self.assertRaisesRegex(ValueError, "un-aliased self-dependency"):
                rt.check_release_configs(fake)
            desktop_cargo.write_text(orig_desktop_toml, "utf-8")

            rp_path = fake / "deploy" / "release" / "release-please-config.json"
            orig_rp = json.loads(rp_path.read_text("utf-8"))
            for bad_sha in ("7c09315", "7C093154CE7FFAE6C02D2165C176F4BBEE2A2C3C", "z" * 40, "", 12345, None):
                broken_rp = copy.deepcopy(orig_rp)
                broken_rp["bootstrap-sha"] = bad_sha
                rp_path.write_text(json.dumps(broken_rp, indent=2) + "\n", "utf-8")
                with self.assertRaisesRegex(ValueError, "bootstrap-sha"):
                    rt.check_release_configs(fake)

            no_bootstrap_rp = copy.deepcopy(orig_rp)
            no_bootstrap_rp.pop("bootstrap-sha", None)
            rp_path.write_text(json.dumps(no_bootstrap_rp, indent=2) + "\n", "utf-8")
            rt.check_release_configs(fake)

    def test_support_matrix_and_semver_prerelease_rules(self) -> None:
        matrix = rt.build_support_matrix()
        targets = {cell["target"] for cell in matrix["tier1_cells"]}
        self.assertIn("x86_64-unknown-linux-musl", targets)
        self.assertIn("aarch64-apple-darwin", targets)
        self.assertIn("x86_64-pc-windows-msvc", targets)
        self.assertEqual(matrix["postgresql_major"], 18)
        self.assertIn("claude-code", matrix["agents_tier1"])
        self.assertIn("github-copilot", matrix["agents_tier1"])
        self.assertNotIn("copilot-cli", matrix["agents_tier1"])

        hops = rt.compute_upgrade_hops("1.0.0", "1.5.2", lts_versions=["1.3.0"])
        self.assertEqual(hops, ["1.2.0", "1.3.0", "1.5.2"])
        self.assertEqual(rt.compute_upgrade_hops("0.1.0-rc.1", "0.1.0"), ["0.1.0"])
        with self.assertRaises(ValueError):
            rt.compute_upgrade_hops("0.1.0", "0.1.0-rc.1")
        with self.assertRaises(ValueError):
            rt.parse_semver("0.1.0\n")

    def test_support_matrix_drift_checks_yaml_matrix_and_unconditional_target(self) -> None:
        matrix = rt.build_support_matrix()
        self.assertEqual(
            rt.check_workflow_matrix_coverage(matrix, [rt.ROOT / ".github" / "workflows" / "release.yml"]),
            [],
        )
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / "partial.yml"
            wf.write_text("  - target: x86_64-unknown-linux-musl\n", "utf-8")
            missing = rt.check_workflow_matrix_coverage(matrix, [wf])
            self.assertTrue(missing)

    def test_fips_sbom_validation_honesty_and_macos_prohibition(self) -> None:
        honest_linux_fips = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "name": "grdr",
                    "properties": [
                        {"name": "grdr:fips:profile", "value": "fips"},
                        {"name": "grdr:fips:cmvp-status", "value": "unvalidated-pending-sp-24-2"},
                    ],
                }
            },
        }
        st.validate_fips_sbom_document(honest_linux_fips, "linux", True)
        st.validate_fips_sbom_document(honest_linux_fips, "windows", True)
        with self.assertRaises(ValueError):
            st.validate_fips_sbom_document(honest_linux_fips, "macos", False)

        fabricated_cmvp = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "name": "grdr-server",
                    "properties": [
                        {"name": "grdr:fips:module", "value": "AWS-LC Cryptographic Module"},
                        {"name": "grdr:fips:cmvp-certificate", "value": "#5314"},
                    ],
                }
            },
        }
        with self.assertRaises(ValueError):
            st.validate_fips_sbom_document(fabricated_cmvp, "linux", True)

    def test_workspace_sbom_generation_and_crosscheck(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sbom_path = Path(tmp) / "out.cdx.json"
            fake_meta = _fake_cargo_metadata()
            doc = st.generate_workspace_sbom(
                out_path=sbom_path,
                bundle_version="0.1.0",
                target_os="linux",
                target_triple="x86_64-unknown-linux-gnu",
                fips_enabled=True,
                packages=["grdr"],
                cargo_metadata_doc=fake_meta,
            )
            self.assertEqual(len(doc["components"]), 2)
            self.assertEqual(st.cross_check_sbom(doc, "x86_64-unknown-linux-gnu", True, ["grdr"], cargo_metadata_doc=fake_meta), 2)

            tampered = copy.deepcopy(doc)
            tampered["components"] = [c for c in tampered["components"] if c["name"] != "grdr-crypto"]
            with self.assertRaises(ValueError):
                st.cross_check_sbom(tampered, "x86_64-unknown-linux-gnu", True, ["grdr"], cargo_metadata_doc=fake_meta)

    def test_tuf_and_sigstore_root_tampering_rejected(self) -> None:
        real_tuf = json.loads((rt.ROOT / "deploy" / "release" / "tuf" / "1.root.json").read_text("utf-8"))
        rt.validate_tuf_root_doc(real_tuf)

        with_fleet = copy.deepcopy(real_tuf)
        with_fleet["signed"]["roles"]["fleet"] = {"key_ids": ["kid_00df61b945c6e257"], "threshold": 1}
        with self.assertRaises(ValueError):
            rt.validate_tuf_root_doc(with_fleet)

        tampered_exp = copy.deepcopy(real_tuf)
        tampered_exp["signed"]["expires"] = "2029-11-27T00:00:00Z"
        with self.assertRaises(ValueError):
            rt.validate_tuf_root_doc(tampered_exp)

        with self.assertRaisesRegex(ValueError, "exceeds max lifetime"):
            rt.validate_tuf_root_doc(real_tuf, max_expires_days=1)
        for bad_cap in (0, -1, True, 1.5):
            with self.assertRaisesRegex(ValueError, "positive integer"):
                rt.validate_tuf_root_doc(real_tuf, max_expires_days=bad_cap)  # type: ignore[arg-type]

        tampered_sig = copy.deepcopy(real_tuf)
        sig_raw = bytearray(base64.b64decode(tampered_sig["signatures"][0]["sig"]))
        sig_raw[0] ^= 0x01
        tampered_sig["signatures"][0]["sig"] = base64.b64encode(bytes(sig_raw)).decode("ascii")
        with self.assertRaises(ValueError):
            rt.validate_tuf_root_doc(tampered_sig)

        real_sigstore = json.loads((rt.ROOT / "deploy" / "release" / "sigstore" / "trusted_root.json").read_text("utf-8"))
        rt.validate_sigstore_trusted_root(real_sigstore)

        empty_cert = copy.deepcopy(real_sigstore)
        empty_cert["certificateAuthorities"][0]["certChain"]["certificates"] = []
        with self.assertRaises(ValueError):
            rt.validate_sigstore_trusted_root(empty_cert)

    def test_release_manifest_bundle_aggregation_schema_and_upgrade_k8s(self) -> None:
        schema = json.loads((rt.ROOT / "deploy" / "release" / "release-manifest.schema.json").read_text("utf-8"))
        art_a = {
            "name": "grdr-0.4.0-x86_64-unknown-linux-musl.tar.gz",
            "kind": "binary-tarball",
            "os": "linux",
            "arch": "x86_64",
            "uri": "https://github.com/416rehman/Guardrails/releases/download/grdr-v0.4.0/grdr-0.4.0-x86_64-unknown-linux-musl.tar.gz",
            "sha256": "b" * 64,
            "size_bytes": 1234,
            "platform_signature_present": False,
            "sigstore_bundle": "grdr-0.4.0-x86_64-unknown-linux-musl.tar.gz.sigstore.json",
        }
        art_b = {
            "name": "grdr-0.4.0-x86_64-unknown-linux-musl.cdx.json",
            "kind": "sbom",
            "os": "linux",
            "arch": "x86_64",
            "uri": "https://github.com/416rehman/Guardrails/releases/download/grdr-v0.4.0/grdr-0.4.0-x86_64-unknown-linux-musl.cdx.json",
            "sha256": "a" * 64,
            "size_bytes": 567,
            "platform_signature_present": False,
        }
        manifest = rt.build_release_manifest("0.4.0", "1" * 40, "stable", [art_a, art_b])
        _assert_matches_schema(manifest, schema)
        for legacy_channel in ("broad", "edge"):
            with self.assertRaises(ValueError):
                rt.build_release_manifest("0.4.0", "1" * 40, legacy_channel, [art_a, art_b])
        expected_agg = hashlib.sha256(
            f"{art_b['name']}:{'a' * 64}\n{art_a['name']}:{'b' * 64}".encode("utf-8")
        ).hexdigest()
        self.assertEqual(manifest["components"]["grdr-bundle"]["sha256"], expected_agg)
        self.assertFalse(manifest["components"]["grdr-bundle"]["signed"])
        self.assertIsNone(manifest["fips_module"])
        self.assertEqual(manifest["fips_status"], "unvalidated-pending-sp-24-2")
        self.assertEqual(manifest["compat"]["min_upgrade_from"], "0.2.0")
        self.assertEqual(
            manifest["oidc"],
            {
                "issuer": "https://token.actions.githubusercontent.com",
                "repository": "416rehman/Guardrails",
                "workflow_path": ".github/workflows/release.yml",
                "source_ref": "refs/heads/main",
            },
        )

    def test_grype_report_rejects_kev_and_high_critical(self) -> None:
        st.check_grype_report({"matches": [{"vulnerability": {"id": "CVE-2026-0001", "severity": "Low"}}]})
        with self.assertRaises(ValueError):
            st.check_grype_report(
                {
                    "matches": [
                        {
                            "vulnerability": {
                                "id": "CVE-2026-0002",
                                "severity": "Low",
                                "knownExploited": [{"cve": "CVE-2026-0002"}],
                            }
                        }
                    ]
                }
            )
        with self.assertRaises(ValueError):
            st.check_grype_report({"matches": [{"vulnerability": {"id": "CVE-2026-0003", "severity": "High"}}]})

    def test_binary_arch_inspection_and_fuzz_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            elf = Path(tmp) / "grdr"
            buf = bytearray(64)
            buf[0:4] = b"\x7fELF"
            buf[5] = 1
            struct.pack_into("<H", buf, 18, 62)
            elf.write_bytes(bytes(buf))
            self.assertEqual(st.verify_binary_architecture(elf, "x86_64-unknown-linux-gnu"), "x86_64")
            with self.assertRaises(ValueError):
                st.verify_binary_architecture(elf, "aarch64-unknown-linux-gnu")

        names = st.check_fuzz_targets_parity(
            rt.ROOT / "security" / "fuzz-targets.toml",
            rt.ROOT / ".clusterfuzzlite" / "build.sh",
        )
        expected = sorted(p.stem for p in (rt.ROOT / "fuzz" / "fuzz_targets").glob("*.rs"))
        self.assertTrue(expected)
        self.assertEqual(sorted(names), expected)
        self.assertIn("fuzz_hook_capture", names)
        fuzz_cargo = tomllib.loads((rt.ROOT / "fuzz" / "Cargo.toml").read_text("utf-8"))
        cargo_bins = sorted(str(entry["name"]) for entry in fuzz_cargo.get("bin", []))
        self.assertEqual(cargo_bins, expected)
        st.verify_containerfile_hardening(rt.ROOT / "deploy" / "docker" / "Containerfile.server")
        st.verify_containerfile_hardening(rt.ROOT / "deploy" / "release" / "fips" / "Containerfile.server-fips")

    def test_collect_release_artefacts_and_repo_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dist = tmp_path / "dist"
            dist.mkdir()
            linux_arc = dist / "grdr-0.4.0-x86_64-unknown-linux-musl-user.tar.zst"
            linux_arc.write_bytes(b"tar-zst-bytes")
            (dist / "grdr-0.4.0-x86_64-unknown-linux-musl-user.tar.zst.sigstore.json").write_text("{}", "utf-8")
            win_arc = dist / "grdr-0.4.0-x86_64-pc-windows-msvc-user.zip"
            win_arc.write_bytes(b"zip-bytes")
            (dist / "grdr-server-0.4.0-x86_64-unknown-linux-gnu-fips").write_bytes(b"elf-srv")
            (dist / "grdr-server-0.4.0-aarch64-pc-windows-msvc.exe").write_bytes(b"pe-srv")
            (dist / "grdr-0.4.0-x86_64-unknown-linux-musl-user.cdx.json").write_text("{}", "utf-8")
            (dist / "grdr-0.4.0-x86_64-unknown-linux-musl-user.bins.sha256").write_text("abc  grdr\n", "utf-8")
            (dist / "grdr-0.4.0.tar.gz").write_bytes(b"legacy-tar-gz")
            (dist / "ignored.tmp").write_text("x", "utf-8")
            out_json = tmp_path / "bundle" / "artefacts.json"
            items = rt.collect_release_artefacts(dist, "0.4.0", "416rehman/Guardrails", out_json)
            by_name = {i["name"]: i for i in items}
            self.assertEqual(len(items), 6)
            self.assertNotIn("grdr-0.4.0.tar.gz", by_name)
            self.assertTrue(out_json.is_file())
            self.assertEqual(by_name["grdr-0.4.0-x86_64-unknown-linux-musl-user.tar.zst"]["kind"], "user-archive")
            self.assertEqual(by_name["grdr-0.4.0-x86_64-unknown-linux-musl-user.tar.zst"]["os"], "linux")
            self.assertEqual(
                by_name["grdr-0.4.0-x86_64-unknown-linux-musl-user.tar.zst"]["sigstore_bundle"],
                "grdr-0.4.0-x86_64-unknown-linux-musl-user.tar.zst.sigstore.json",
            )
            self.assertEqual(
                by_name["grdr-0.4.0-x86_64-unknown-linux-musl-user.tar.zst"]["uri"],
                "https://github.com/416rehman/Guardrails/releases/download/grdr-v0.4.0/grdr-0.4.0-x86_64-unknown-linux-musl-user.tar.zst",
            )
            self.assertEqual(by_name["grdr-0.4.0-x86_64-pc-windows-msvc-user.zip"]["kind"], "user-archive")
            self.assertEqual(by_name["grdr-0.4.0-x86_64-pc-windows-msvc-user.zip"]["os"], "windows")
            self.assertEqual(by_name["grdr-server-0.4.0-x86_64-unknown-linux-gnu-fips"]["kind"], "server-binary")
            self.assertEqual(by_name["grdr-server-0.4.0-x86_64-unknown-linux-gnu-fips"]["os"], "linux")
            self.assertEqual(by_name["grdr-server-0.4.0-aarch64-pc-windows-msvc.exe"]["kind"], "server-binary")
            self.assertEqual(by_name["grdr-server-0.4.0-aarch64-pc-windows-msvc.exe"]["os"], "windows")
            self.assertEqual(by_name["grdr-server-0.4.0-aarch64-pc-windows-msvc.exe"]["arch"], "aarch64")
            self.assertFalse(by_name["grdr-server-0.4.0-aarch64-pc-windows-msvc.exe"]["platform_signature_present"])
            self.assertEqual(by_name["grdr-0.4.0-x86_64-unknown-linux-musl-user.cdx.json"]["kind"], "sbom")
            self.assertEqual(by_name["grdr-0.4.0-x86_64-unknown-linux-musl-user.bins.sha256"]["kind"], "checksums")
            with self.assertRaises(ValueError):
                rt.collect_release_artefacts(dist, "0.4.0", "416rehman/Guardrails/extra", out_json)

    def test_collect_release_artefacts_names_the_signed_kernel_object(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            stem = "grdr-kernel-object-0.4.0-aarch64.o"
            for suffix in ("", ".sha256", ".manifest.json", ".manifest.sig"):
                (dist / f"{stem}{suffix}").write_bytes(b"x")
            (dist / f"{stem}.sigstore.json").write_text("{}", "utf-8")
            items = {i["name"]: i for i in rt.collect_release_artefacts(dist, "0.4.0", "416rehman/Guardrails")}
            self.assertEqual(items[stem]["kind"], "kernel-object")
            self.assertEqual(items[stem]["arch"], "aarch64")
            self.assertEqual(items[stem]["sigstore_bundle"], f"{stem}.sigstore.json")
            self.assertEqual(items[f"{stem}.sha256"]["kind"], "checksums")
            self.assertEqual(items[f"{stem}.manifest.json"]["kind"], "kernel-object-manifest")
            self.assertEqual(items[f"{stem}.manifest.sig"]["kind"], "kernel-object-manifest")

    def test_lifecycle_and_support_drift_checks_fail_closed(self) -> None:
        rt.check_release_configs(rt.ROOT)

        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp)
            (fake / "deploy" / "release").mkdir(parents=True)
            (fake / "contracts").mkdir(parents=True)
            (fake / "web" / "apps" / "operator" / "src").mkdir(parents=True)
            for rel in (
                "lifecycle.toml",
                "Cargo.lock",
                "contracts/support.toml",
                "contracts/upgrade-path.json",
                "deploy/release/VERSION",
                "deploy/release/dist.toml",
                "deploy/release/release-manifest.schema.json",
                "web/apps/operator/src/operatorFormat.ts",
            ):
                (fake / rel).write_text((rt.ROOT / rel).read_text("utf-8"), "utf-8")

            rt.check_lifecycle_and_support_drift(fake)

            # Root upgrade-path.json must be rejected.
            (fake / "upgrade-path.json").write_text("{}", "utf-8")
            with self.assertRaises(ValueError):
                rt.check_lifecycle_and_support_drift(fake)
            (fake / "upgrade-path.json").unlink()

            # Cargo.lock rusqlite version drift must fail.
            sup_path = fake / "contracts" / "support.toml"
            orig_sup = sup_path.read_text("utf-8")
            sup_path.write_text(orig_sup.replace("rusqlite-0.43.0", "rusqlite-0.31.0"), "utf-8")
            with self.assertRaises(ValueError):
                rt.check_lifecycle_and_support_drift(fake)
            sup_path.write_text(orig_sup, "utf-8")

            # dist.toml channel_default drift must fail.
            dist_path = fake / "deploy" / "release" / "dist.toml"
            orig_dist = dist_path.read_text("utf-8")
            dist_path.write_text(orig_dist.replace('channel_default = "stable"', 'channel_default = "broad"'), "utf-8")
            with self.assertRaises(ValueError):
                rt.check_lifecycle_and_support_drift(fake)
            dist_path.write_text(orig_dist, "utf-8")

            # release-manifest.schema.json channel enum drift must fail.
            sch_path = fake / "deploy" / "release" / "release-manifest.schema.json"
            orig_sch = sch_path.read_text("utf-8")
            sch_path.write_text(orig_sch.replace('"stable"', '"broad"'), "utf-8")
            with self.assertRaises(ValueError):
                rt.check_lifecycle_and_support_drift(fake)

    def test_components_config_and_packaging_manifest_drift(self) -> None:
        summary = ct.validate_components_config()
        self.assertEqual(summary["component_count"], 18)
        self.assertEqual(summary["user_count"], 16)
        it_summary = it.validate_components_config()
        self.assertEqual(it_summary["component_count"], 18)
        self.assertEqual(it_summary["user_count"], 16)
        self.assertEqual(it_summary["server_count"], 1)
        self.assertEqual(summary["server_count"], 1)

        cfg = ct.load_components_config()
        win_pkgs = set(ct.list_packages_for(cfg, "windows", archive="user"))
        linux_pkgs = set(ct.list_packages_for(cfg, "linux", archive="user"))
        self.assertIn("grdr-tray", win_pkgs)
        self.assertIn("grdr-wsl-plugin", win_pkgs)
        self.assertIn("grdr-amsi", win_pkgs)
        self.assertIn("grdr-desktop", win_pkgs)
        self.assertIn("grdr-desktop", linux_pkgs)
        self.assertIn("grdr-tray", linux_pkgs)
        self.assertNotIn("grdr-wsl-plugin", linux_pkgs)
        self.assertNotIn("grdr-amsi", linux_pkgs)
        self.assertNotIn("grdr-wsl-guest", linux_pkgs)
        self.assertNotIn("grdr-wsl-guest", win_pkgs)
        self.assertEqual(ct.list_packages_for(cfg, "linux", archive="server"), ["grdr-server"])

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad_nfpm = tmp_path / "nfpm.yaml"
            orig_nfpm = (rt.ROOT / "deploy" / "packaging" / "deb" / "nfpm.yaml").read_text("utf-8")
            bad_nfpm.write_text(orig_nfpm + '  - src: "${GRDR_BIN_DIR}/grdr-nonexistent"\n    dst: /usr/bin/grdr-nonexistent\n', "utf-8")
            with self.assertRaisesRegex(ValueError, "grdr-nonexistent"):
                it.check_component_manifest_drift(nfpm_paths=[bad_nfpm])

            bad_wxs = tmp_path / "Package.wxs"
            orig_wxs = (rt.ROOT / "deploy" / "packaging" / "wix" / "Package.wxs").read_text("utf-8")
            bad_wxs.write_text(
                orig_wxs.replace(
                    '<File Id="GrdrCliExe" Source="$(var.BinDir)\\grdr.exe" KeyPath="yes" />',
                    '<File Id="GrdrCliExe" Source="$(var.BinDir)\\grdr.exe" KeyPath="yes" />\n'
                    '      <File Id="FakeExtra" Source="$(var.BinDir)\\grdr-fake-helper.exe" />',
                ),
                "utf-8",
            )
            with self.assertRaisesRegex(ValueError, "grdr-fake-helper.exe"):
                it.check_component_manifest_drift(wix_paths=[bad_wxs])

            unknown_var_wxs = tmp_path / "Package-unknown-var.wxs"
            unknown_var_wxs.write_text(
                orig_wxs.replace("$(var.WindowsWslPluginDll)", "$(var.UnknownWslPluginDll)"),
                "utf-8",
            )
            with self.assertRaisesRegex(ValueError, re.escape("$(var.UnknownWslPluginDll)")):
                it.check_component_manifest_drift(wix_paths=[unknown_var_wxs])

            fake_root = tmp_path / "repo"
            for rel in (
                "deploy/release/components.toml",
                "deploy/packaging/wix/Package.wxs",
                "deploy/packaging/deb/nfpm.yaml",
                "deploy/packaging/deb/nfpm-server.yaml",
                "deploy/packaging/rpm/nfpm.yaml",
                "deploy/packaging/rpm/nfpm-server.yaml",
                "deploy/packaging/windows/grdr-services.json",
            ):
                dst = fake_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text((rt.ROOT / rel).read_text("utf-8"), "utf-8")
            referenced = ct.check_component_manifest_drift(root=fake_root)
            self.assertIn("grdr_wsl.dll", referenced)
            self.assertIn("grdr_amsi.dll", referenced)
            self.assertIn("grdr-wsl-guest", referenced)
            comp_text = (rt.ROOT / "deploy" / "release" / "components.toml").read_text("utf-8")
            tray_at = comp_text.index('package = "grdr-tray"')
            os_at = comp_text.index('os = ["linux", "macos", "windows"]', tray_at)
            tray_windows_only = tmp_path / "components-tray-windows-only.toml"
            tray_windows_only.write_text(
                comp_text[:os_at] + 'os = ["windows"]' + comp_text[os_at + len('os = ["linux", "macos", "windows"]'):],
                "utf-8",
            )
            with self.assertRaisesRegex(ValueError, "grdr-tray.*declares os"):
                it.validate_components_config(components_path=tray_windows_only)
            svc_path = fake_root / "deploy" / "packaging" / "windows" / "grdr-services.json"
            for section, field, bogus in (
                ("wsl_plugin", "dll_name", "grdr-bogus-wsl.dll"),
                ("amsi_provider", "dll_name", "grdr-bogus-amsi.dll"),
                ("wsl_guest", "package", "grdr-bogus-guest"),
            ):
                svc_doc = json.loads(svc_path.read_text("utf-8"))
                svc_doc[section][field] = bogus
                svc_path.write_text(json.dumps(svc_doc), "utf-8")
                with self.assertRaisesRegex(ValueError, re.escape(bogus)):
                    ct.check_component_manifest_drift(root=fake_root)

    def test_brand_and_dist_contracts_drive_release_uris_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_root = Path(tmp) / "repo"
            for rel in (
                "deploy/release/components.toml",
                "deploy/release/dist.toml",
                "contracts/interface/brand/brand.toml",
            ):
                dst = fake_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text((rt.ROOT / rel).read_text("utf-8"), "utf-8")

            self.assertEqual(
                ct.release_uri_for_asset("grdr-v0.4.0.tar.zst", "0.4.0", "416rehman/Guardrails", root=fake_root),
                "https://github.com/416rehman/Guardrails/releases/download/grdr-v0.4.0/grdr-v0.4.0.tar.zst",
            )
            self.assertEqual(
                ct.release_uri_for_asset("grdr-v0.4.0.tar.zst", "0.4.0", "fork-org/Guardrails", root=fake_root),
                "https://github.com/fork-org/Guardrails/releases/download/grdr-v0.4.0/grdr-v0.4.0.tar.zst",
            )

            brand_path = fake_root / "contracts" / "interface" / "brand" / "brand.toml"
            orig_brand = brand_path.read_text("utf-8")
            brand_path.write_text(orig_brand + '\n[repository]\nfull = "416rehman/Guardrails"\n', "utf-8")
            with self.assertRaisesRegex(ValueError, "must not define \\[repository\\]"):
                ct.load_brand_contract(root=fake_root)
            brand_path.write_text(
                orig_brand.replace(
                    "[hosts]\n",
                    '[hosts]\nreleases = { value = "github.com/416rehman/Guardrails/releases", on_domain = false }\n',
                    1,
                ),
                "utf-8",
            )
            with self.assertRaisesRegex(ValueError, "must not define hosts\\.releases"):
                ct.load_brand_contract(root=fake_root)
            brand_path.write_text(orig_brand, "utf-8")

            dist_path = fake_root / "deploy" / "release" / "dist.toml"
            orig_dist = dist_path.read_text("utf-8")
            dist_path.write_text(
                orig_dist.replace(
                    'brand_manifest = "contracts/interface/brand/brand.toml"',
                    'brand_manifest = "contracts/interface/brand/other.toml"',
                    1,
                ),
                "utf-8",
            )
            with self.assertRaisesRegex(ValueError, "brand_manifest"):
                ct.load_dist_contract(root=fake_root)

            custom_dist = orig_dist.replace(
                'uri = "https://github.com/416rehman/Guardrails/releases/download"',
                'uri = "https://downloads.shield.example/releases"',
                1,
            ).replace(
                'workflow_repository = "416rehman/Guardrails"',
                'workflow_repository = "acme/Shield"',
                1,
            )
            dist_path.write_text(custom_dist, "utf-8")
            self.assertEqual(
                ct.release_uri_for_asset("grdr-v0.4.0.tar.zst", "0.4.0", "acme/Shield", root=fake_root),
                "https://downloads.shield.example/releases/grdr-v0.4.0/grdr-v0.4.0.tar.zst",
            )
            with self.assertRaisesRegex(ValueError, "cannot substitute repo"):
                ct.release_uri_for_asset("grdr-v0.4.0.tar.zst", "0.4.0", "other/Shield", root=fake_root)

    def test_sbom_merges_out_of_workspace_manifest_packages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            combined_meta = {
                "workspace_members": [
                    "grdr 0.1.0 (path+file:///repo/programs/grdr)",
                    "grdr-desktop 0.1.0 (path+file:///repo/desktop/grdr-desktop)",
                ],
                "packages": [
                    {
                        "id": "grdr 0.1.0 (path+file:///repo/programs/grdr)",
                        "name": "grdr",
                        "version": "0.1.0",
                        "license": "Apache-2.0",
                    },
                    {
                        "id": "grdr-desktop 0.1.0 (path+file:///repo/desktop/grdr-desktop)",
                        "name": "grdr-desktop",
                        "version": "0.1.0",
                        "license": "Apache-2.0",
                    },
                    {
                        "id": "shared-crate 1.2.3 (registry+https://github.com/rust-lang/crates.io-index)",
                        "name": "shared-crate",
                        "version": "1.2.3",
                        "license": "MIT",
                    },
                ],
                "resolve": {
                    "nodes": [
                        {
                            "id": "grdr 0.1.0 (path+file:///repo/programs/grdr)",
                            "deps": [{"pkg": "shared-crate 1.2.3 (registry+https://github.com/rust-lang/crates.io-index)"}],
                        },
                        {
                            "id": "grdr-desktop 0.1.0 (path+file:///repo/desktop/grdr-desktop)",
                            "deps": [{"pkg": "shared-crate 1.2.3 (registry+https://github.com/rust-lang/crates.io-index)"}],
                        },
                        {
                            "id": "shared-crate 1.2.3 (registry+https://github.com/rust-lang/crates.io-index)",
                            "deps": [],
                        },
                    ]
                },
            }
            sbom_path = tmp_path / "merged.cdx.json"
            doc = st.generate_workspace_sbom(
                out_path=sbom_path,
                bundle_version="0.1.0",
                target_os="windows",
                target_triple="x86_64-pc-windows-msvc",
                fips_enabled=False,
                packages=["grdr", "grdr-desktop"],
                cargo_metadata_doc=combined_meta,
            )
            names = [c["name"] for c in doc["components"]]
            self.assertEqual(names, ["grdr", "grdr-desktop", "shared-crate"])
            self.assertEqual(len({c["bom-ref"] for c in doc["components"]}), 3)
            verified = st.cross_check_sbom(
                doc,
                "x86_64-pc-windows-msvc",
                packages=["grdr", "grdr-desktop"],
                cargo_metadata_doc=combined_meta,
            )
            self.assertEqual(verified, 3)

    def test_asset_kinds_say_whether_they_are_binaries_targets(self) -> None:
        cfg = ct.load_components_config()
        self.assertEqual(ak.validate_binaries_targets(cfg), ["user-archive", "server-binary"])
        self.assertEqual(ak.binaries_target_component(cfg, "user-archive"), "grdr-endpoint")
        self.assertEqual(ak.binaries_target_component(cfg, "server-binary"), "grdr-server")
        for kind in ("sbom", "provenance", "checksums", "helm-chart", "kernel-object", "binary-tarball", "unknown"):
            self.assertIsNone(ak.binaries_target_component(cfg, kind), kind)

        def broken(change) -> dict:
            doc = copy.deepcopy(cfg)
            change(doc)
            return doc

        cases = {
            "an archive without the field": lambda d: d["archives"]["user"].pop("binaries_target"),
            "an artefact kind without the field": lambda d: d["artefact_kinds"]["sbom"].pop("binaries_target"),
            "a field that is not a boolean": lambda d: d["archives"]["user"].update(binaries_target="yes"),
            "a target without a component": lambda d: d["archives"]["user"].pop("component"),
            "a component that is not a name": lambda d: d["archives"]["user"].update(component="Grdr Endpoint"),
            "a component on a kind that is no target": lambda d: d["artefact_kinds"]["sbom"].update(component="x"),
            "one component for two kinds": lambda d: d["archives"]["server"].update(component="grdr-endpoint"),
            "no target at all": lambda d: [
                (spec.update(binaries_target=False), spec.pop("component", None)) for spec in d["archives"].values()
            ],
        }
        for name, change in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                ak.validate_binaries_targets(broken(change))

    def test_the_release_manifest_states_which_assets_a_self_updating_install_may_install(self) -> None:
        schema = json.loads((rt.ROOT / "deploy" / "release" / "release-manifest.schema.json").read_text("utf-8"))
        def artefact(name: str, kind: str) -> dict:
            return {
                "name": name, "kind": kind, "os": "linux", "arch": "x86_64", "uri": f"https://example.invalid/{name}",
                "sha256": "a" * 64, "size_bytes": 1, "platform_signature_present": False,
            }
        manifest = rt.build_release_manifest("0.4.0", "1" * 40, "stable", [
            artefact("grdr-0.4.0-x86_64-unknown-linux-musl-user.tar.zst", "user-archive"),
            artefact("grdr-server-0.4.0-x86_64-unknown-linux-musl", "server-binary"),
            artefact("grdr-0.4.0-x86_64-unknown-linux-musl-user.cdx.json", "sbom"),
            artefact("grdr-0.4.0-x86_64-unknown-linux-musl-user.bins.sha256", "checksums"),
        ])
        _assert_matches_schema(manifest, schema)
        by_kind = {a["kind"]: a for a in manifest["artefacts"]}
        self.assertEqual((by_kind["user-archive"]["binaries_target"], by_kind["user-archive"]["component"]), (True, "grdr-endpoint"))
        self.assertEqual((by_kind["server-binary"]["binaries_target"], by_kind["server-binary"]["component"]), (True, "grdr-server"))
        for kind in ("sbom", "checksums"):
            self.assertIs(by_kind[kind]["binaries_target"], False)
            self.assertNotIn("component", by_kind[kind])
        stale = artefact("x.cdx.json", "sbom") | {"binaries_target": True, "component": "grdr-server"}
        remarked = mt.mark_binaries_target(stale, ct.load_components_config())
        self.assertEqual((remarked["binaries_target"], "component" in remarked), (False, False))
        lacking = {key: value for key, value in manifest["artefacts"][0].items() if key != "binaries_target"}
        with self.assertRaises(AssertionError):
            _assert_matches_schema({**manifest, "artefacts": [lacking]}, schema)

    def test_the_target_template_of_the_distribution_gives_the_release_asset_url(self) -> None:
        dist = tomllib.loads((rt.ROOT / "deploy" / "release" / "dist.toml").read_text("utf-8"))
        brand = ct.load_brand_contract()
        sources = [s for s in dist["updates"]["sources"] if s["role"] == "targets"]
        self.assertEqual(len(sources), 1)
        template = sources[0]["target_template"]
        self.assertEqual(set(re.findall(r"\{([a-z0-9_]+)\}", template)) - {"namespace", "version", "os", "arch", "component", "sha256", "file"}, set())
        name = "grdr-0.4.0-x86_64-unknown-linux-musl-user.tar.zst"
        url = sources[0]["uri"].rstrip("/") + "/" + template.format(
            namespace=brand["identity"]["namespace"], version="0.4.0", os="linux", arch="x86_64",
            component="grdr-endpoint", sha256="0" * 64, file=name,
        )
        self.assertEqual(url, ct.release_uri_for_asset(name, "0.4.0", "416rehman/Guardrails"))

    def test_rebuilder_attestation_lists_the_assets_it_reproduced_byte_for_byte(self) -> None:
        cfg = ct.load_components_config()
        triple = "x86_64-pc-windows-msvc"
        epoch = 1700000000

        def build_binaries(base: Path, seed: bytes) -> dict[str, Path]:
            targets = {"workspace": base / "ws-target", "desktop/grdr-desktop/Cargo.toml": base / "desk-target"}
            for comp in ct.components_for_os(cfg, "windows"):
                rel = targets["workspace" if comp["workspace"] else comp["manifest_path"]] / triple / "release"
                rel.mkdir(parents=True, exist_ok=True)
                (rel / ct.component_filename(comp, "windows", cfg)).write_bytes(seed + comp["package"].encode())
            return targets

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            primary = tmp_path / "primary"
            at.pack_release_assets(
                "windows", triple, "0.4.0", False, epoch, primary, target_dir_override=build_binaries(tmp_path / "a", b"x")
            )
            rebuilt = build_binaries(tmp_path / "b", b"x")
            out = tmp_path / "attestation.json"
            attestation = at.verify_rebuilder_pairs(
                "0.4.0", [(triple, False, primary)], source_date_epoch=epoch, out_file=out,
                target_dir_overrides={triple: rebuilt},
            )
            self.assertEqual(json.loads(out.read_text("utf-8")), attestation)
            archives = {
                "grdr-0.4.0-x86_64-pc-windows-msvc-user.zip",
                "grdr-server-0.4.0-x86_64-pc-windows-msvc.exe",
            }
            self.assertTrue(archives <= set(attestation["assets"]))
            for name, digest in attestation["assets"].items():
                self.assertEqual(digest, ct.sha256_file(primary / name))

            skewed = at.verify_rebuilder_pairs(
                "0.4.0", [(triple, False, primary)], source_date_epoch=epoch + 86400,
                target_dir_overrides={triple: rebuilt},
            )
            self.assertNotIn("grdr-0.4.0-x86_64-pc-windows-msvc-user.zip", skewed["assets"])
            self.assertIn("grdr-server-0.4.0-x86_64-pc-windows-msvc.exe", skewed["assets"])

            with self.assertRaisesRegex(ValueError, "rebuilder SHA-256 mismatch"):
                at.verify_rebuilder_pairs(
                    "0.4.0", [(triple, False, primary)], source_date_epoch=epoch,
                    target_dir_overrides={triple: build_binaries(tmp_path / "c", b"y")},
                )

    def test_reproducible_windows_pack_manifest_and_completeness_checks(self) -> None:
        cfg = ct.load_components_config()
        win_comps = ct.components_for_os(cfg, "windows")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ws_target = tmp_path / "ws-target"
            desk_target = tmp_path / "desk-target"
            for comp in win_comps:
                t_root = ws_target if comp["workspace"] else desk_target
                rel = t_root / "x86_64-pc-windows-msvc" / "release"
                rel.mkdir(parents=True, exist_ok=True)
                buf = bytearray(128)
                buf[0:2] = b"MZ"
                struct.pack_into("<I", buf, 0x3C, 64)
                buf[64:68] = b"PE\x00\x00"
                struct.pack_into("<H", buf, 68, 0x8664)
                buf[72:] = comp["package"].encode("utf-8").ljust(56, b"\x00")
                (rel / ct.component_filename(comp, "windows", cfg)).write_bytes(bytes(buf))

            overrides = {"workspace": ws_target, "desktop/grdr-desktop/Cargo.toml": desk_target}
            dist1 = tmp_path / "dist1"
            dist2 = tmp_path / "dist2"
            at.pack_release_assets(
                "windows",
                "x86_64-pc-windows-msvc",
                "0.4.0",
                False,
                1700000000,
                dist1,
                verify_arch_fn=st.verify_binary_architecture,
                target_dir_override=overrides,
            )
            at.pack_release_assets(
                "windows",
                "x86_64-pc-windows-msvc",
                "0.4.0",
                False,
                1700000000,
                dist2,
                verify_arch_fn=st.verify_binary_architecture,
                target_dir_override=overrides,
            )
            zip_name = "grdr-0.4.0-x86_64-pc-windows-msvc-user.zip"
            srv_name = "grdr-server-0.4.0-x86_64-pc-windows-msvc.exe"
            self.assertEqual(ct.sha256_file(dist1 / zip_name), ct.sha256_file(dist2 / zip_name))
            self.assertEqual(ct.sha256_file(dist1 / srv_name), ct.sha256_file(dist2 / srv_name))

            for f in list(dist1.iterdir()):
                f.with_name(f"{f.name}.sigstore.json").write_text("{}", "utf-8")

            items = rt.collect_release_artefacts(dist1, "0.4.0", "416rehman/Guardrails")
            manifest = rt.build_release_manifest("0.4.0", "a" * 40, "stable", items)
            schema = json.loads((rt.ROOT / "deploy" / "release" / "release-manifest.schema.json").read_text("utf-8"))
            _assert_matches_schema(manifest, schema)

            bundle_dir = tmp_path / "bundle"
            bundle_dir.mkdir()
            (bundle_dir / "release-manifest.json").write_text(json.dumps(manifest), "utf-8")
            (bundle_dir / "upgrade-path.json").write_text("{}", "utf-8")
            (bundle_dir / "support-matrix.json").write_text("{}", "utf-8")
            for bname in ("release-manifest.json", "upgrade-path.json", "support-matrix.json"):
                (bundle_dir / f"{bname}.sigstore.json").write_text("{}", "utf-8")

            uploads = at.check_release_bundle_completeness(bundle_dir / "release-manifest.json", dist1, bundle_dir)
            self.assertIn(dist1 / zip_name, uploads)
            self.assertIn(dist1 / srv_name, uploads)

            extra = dist1 / "stray.bin"
            extra.write_bytes(b"oops")
            with self.assertRaisesRegex(ValueError, "unlisted extra files"):
                at.check_release_bundle_completeness(bundle_dir / "release-manifest.json", dist1, bundle_dir)
            extra.unlink()

            (dist1 / f"{zip_name}.sigstore.json").unlink()
            with self.assertRaises(FileNotFoundError):
                at.check_release_bundle_completeness(bundle_dir / "release-manifest.json", dist1, bundle_dir)

    def test_release_workflow_and_tools_contain_no_program_literals(self) -> None:
        cfg = ct.load_components_config()
        forbidden_names = [
            str(c["package"]) for c in cfg["components"] if c["package"] != "grdr"
        ] + [str(c["artifact_stem"]) for c in cfg["components"] if c["artifact_stem"] != "grdr"]
        release_yml = (rt.ROOT / ".github" / "workflows" / "release.yml").read_text("utf-8")
        # Scope the workflow check to jobs modified for component release builds, rebuilds, signing, and upload.
        sections: list[str] = []
        current_job = ""
        scoped_jobs = {"verify-tags", "build-binaries", "rebuilder", "manifest-and-advisories", "publish-release"}
        for line in release_yml.splitlines():
            m = re.match(r"^  ([a-z0-9-]+):\s*$", line)
            if m:
                current_job = m.group(1)
            if current_job in scoped_jobs:
                sections.append(line)
        scoped_yml = "\n".join(sections)
        release_modules = (
            "release_tools.py",
            "config_tools.py",
            "trust_tools.py",
            "manifest_tools.py",
            "template_tools.py",
        )
        module_texts = {
            mod: (rt.ROOT / "deploy" / "release" / mod).read_text("utf-8")
            for mod in release_modules
        }
        for name in forbidden_names:
            self.assertNotIn(name, scoped_yml, f"hardcoded component name {name!r} in scoped release.yml jobs")
            for mod, mod_text in module_texts.items():
                self.assertNotIn(name, mod_text, f"hardcoded component name {name!r} in {mod}")
        self.assertIsNone(re.search(r"(?:^|\s)-p\s+grdr\b", scoped_yml))
        self.assertNotIn(".tar.gz", release_yml)
        for mod, mod_text in module_texts.items():
            self.assertNotIn(".tar.gz", mod_text, f"legacy .tar.gz literal in {mod}")
            self.assertNotIn("github.com", mod_text, f"hardcoded github.com literal in {mod}")

    def test_installer_package_lists_staging_aliases_and_drift(self) -> None:
        cfg = ct.load_components_config()
        deb_pkgs = it.list_installer_packages_for(cfg, "deb")
        rpm_pkgs = it.list_installer_packages_for(cfg, "rpm")
        msi_pkgs = it.list_installer_packages_for(cfg, "msi")
        pkg_pkgs = it.list_installer_packages_for(cfg, "pkg")

        self.assertIn("grdr", deb_pkgs)
        self.assertIn("grdr-tray", deb_pkgs)
        self.assertNotIn("grdr-server", deb_pkgs)
        self.assertNotIn("grdr-desktop", deb_pkgs)
        self.assertEqual(deb_pkgs, rpm_pkgs)
        self.assertEqual(it.list_installer_packages_for(cfg, "deb-server"), ["grdr", "grdr-server"])
        self.assertEqual(it.list_installer_packages_for(cfg, "rpm-server"), ["grdr", "grdr-server"])
        self.assertIn("grdr-wsl-plugin", msi_pkgs)
        self.assertIn("grdr-desktop", pkg_pkgs)
        self.assertIn("grdr-tray", pkg_pkgs)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bins"
            bin_dir.mkdir()
            for comp in it.components_for_installer(cfg, "msi"):
                buf = bytearray(128)
                buf[0:2] = b"MZ"
                struct.pack_into("<I", buf, 0x3C, 64)
                buf[64:68] = b"PE\x00\x00"
                struct.pack_into("<H", buf, 68, 0x8664)
                buf[72:] = comp["package"].encode("utf-8").ljust(56, b"\x00")
                (bin_dir / ct.component_filename(comp, "windows", cfg)).write_bytes(bytes(buf))

            staged_dir = tmp_path / "staged"
            staged = it.stage_installer_bins(
                installer="msi",
                target_triple="x86_64-pc-windows-msvc",
                dest_dir=staged_dir,
                components_cfg=cfg,
                bin_dirs=[bin_dir],
                verify_arch_fn=st.verify_binary_architecture,
            )
            staged_names = {p.name for p in staged}
            self.assertIn("grdr.exe", staged_names)
            self.assertIn("grdr-daemon.exe", staged_names)
            self.assertIn("grdr_wsl.dll", staged_names)
            self.assertIn("grdr_amsi.dll", staged_names)

            (bin_dir / "grdr-daemon.exe").unlink()
            with self.assertRaisesRegex(FileNotFoundError, r"grdr-daemon\.exe.*grdr-daemon"):
                it.stage_installer_bins(
                    installer="msi",
                    target_triple="x86_64-pc-windows-msvc",
                    dest_dir=tmp_path / "staged-missing",
                    components_cfg=cfg,
                    bin_dirs=[bin_dir],
                )

            raw_cfg = (rt.ROOT / "deploy" / "release" / "components.toml").read_text("utf-8")
            drifted_cfg = raw_cfg.replace('installers = ["msi"]', 'installers = []', 1)
            self.assertNotEqual(drifted_cfg, raw_cfg)
            bad_cfg_path = tmp_path / "drifted-components.toml"
            bad_cfg_path.write_text(drifted_cfg, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "not registered for installer 'msi'"):
                it.check_component_manifest_drift(components_path=bad_cfg_path)

    def test_homebrew_formula_renders_from_manifest_dist_and_brand(self) -> None:
        brand = ct.load_brand_contract()
        tpl_path = rt.ROOT / "deploy" / "packaging" / "homebrew" / "grdr.rb.in"
        tpl = tpl_path.read_text("utf-8")
        domain = str(brand["identity"]["domain"])
        for forbidden in ("Guardrails", "grdr", 'sha256 "0', "0.4.2", "github.com", domain):
            self.assertNotIn(forbidden, tpl, f"template must not hardcode {forbidden!r}")

        arm_sha = "1" * 64
        x64_sha = "2" * 64
        arm_url = "https://github.com/416rehman/Guardrails/releases/download/v0.4.2/grdr-0.4.2-aarch64-apple-darwin-user.tar.zst"
        x64_url = "https://github.com/416rehman/Guardrails/releases/download/v0.4.2/grdr-0.4.2-x86_64-apple-darwin-user.tar.zst"
        base_manifest = {
            "schema_version": "grdr.release-manifest.v1",
            "bundle_version": "0.4.2",
            "artefacts": [
                {
                    "name": "grdr-0.4.2-aarch64-apple-darwin-user.tar.zst",
                    "kind": "user-archive",
                    "os": "macos",
                    "arch": "aarch64",
                    "uri": arm_url,
                    "sha256": arm_sha,
                },
                {
                    "name": "grdr-0.4.2-x86_64-apple-darwin-user.tar.zst",
                    "kind": "user-archive",
                    "os": "macos",
                    "arch": "x86_64",
                    "uri": x64_url,
                    "sha256": x64_sha,
                },
            ],
        }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest_file = tmp_path / "release-manifest.json"
            manifest_file.write_text(json.dumps(base_manifest), "utf-8")
            out_file = tmp_path / "tap" / "Formula" / "grdr.rb"

            rc = rt.main(["homebrew-formula", "--manifest", str(manifest_file), "--out", str(out_file)])
            self.assertEqual(rc, 0)
            rendered = out_file.read_text("utf-8")
            self.assertIn("class Grdr < Formula", rendered)
            self.assertNotIn('version "', rendered)
            self.assertIn(f'url "{arm_url}"', rendered)
            self.assertIn(f'sha256 "{arm_sha}"', rendered)
            self.assertIn(f'url "{x64_url}"', rendered)
            self.assertIn(f'sha256 "{x64_sha}"', rendered)
            self.assertIn(f'desc "{brand["identity"]["description"]}"', rendered)
            self.assertIn(f'homepage "{brand["links"]["homepage"]}"', rendered)
            self.assertIn('update_authority = "managed"', rendered)
            self.assertIn('name macos: "homebrew.mxcl.grdr"', rendered)
            self.assertIn('run [opt_bin/"grdr-daemon", "--profile", "user"]', rendered)
            self.assertIn("run_at_load true", rendered)
            self.assertIn("keep_alive successful_exit: false", rendered)
            self.assertIn('log_path var/"log/grdr/daemon.log"', rendered)
            self.assertIn('error_log_path var/"log/grdr/daemon.err.log"', rendered)
            self.assertIn('working_dir "#{Dir.home}/Library/Application Support/grdr"', rendered)
            self.assertIn("grdr uninstall", rendered)
            self.assertNotIn("grdr install", rendered)
            self.assertNotIn(".".join(("io", "guardrails")), rendered)

            for missing_arch in ("aarch64", "x86_64"):
                broken = {
                    "schema_version": "grdr.release-manifest.v1",
                    "bundle_version": "0.4.2",
                    "artefacts": [a for a in base_manifest["artefacts"] if a["arch"] != missing_arch],
                }
                bad_file = tmp_path / f"missing-{missing_arch}.json"
                bad_file.write_text(json.dumps(broken), "utf-8")
                with self.assertRaisesRegex(ValueError, missing_arch):
                    rt.render_homebrew_formula(bad_file)

            alt_brand = tmp_path / "brand.toml"
            alt_brand.write_text(
                "\n".join(
                    [
                        "[identity]",
                        'namespace = "acme-shield"',
                        'product_name = "Acme Shield"',
                        'description = "Enterprise endpoint guard for agentic workflows"',
                        "[links]",
                        'homepage = "https://acme-shield.example"',
                        "[legal]",
                        'licence = "Apache-2.0"',
                    ]
                )
                + "\n",
                "utf-8",
            )
            alt_dist = tmp_path / "dist.toml"
            alt_dist.write_text(
                "\n".join(
                    [
                        "[registries]",
                        'homebrew_tap = "acme/tools"',
                        "[[updates.sources]]",
                        'id = "acme-releases"',
                        'role = "targets"',
                        'uri = "https://downloads.acme-shield.example/releases"',
                        "priority = 10",
                        "immutable_cache = true",
                    ]
                )
                + "\n",
                "utf-8",
            )
            alt_manifest = {
                "schema_version": "grdr.release-manifest.v1",
                "bundle_version": "0.4.2",
                "artefacts": [
                    {
                        "name": "acme-shield-0.4.2-aarch64-apple-darwin-user.tar.zst",
                        "kind": "user-archive",
                        "os": "macos",
                        "arch": "aarch64",
                        "uri": "v0.4.2/acme-shield-0.4.2-aarch64-apple-darwin-user.tar.zst",
                        "sha256": arm_sha,
                    },
                    {
                        "name": "acme-shield-0.4.2-x86_64-apple-darwin-user.tar.zst",
                        "kind": "user-archive",
                        "os": "macos",
                        "arch": "x86_64",
                        "uri": "v0.4.2/acme-shield-0.4.2-x86_64-apple-darwin-user.tar.zst",
                        "sha256": x64_sha,
                    },
                ],
            }
            alt_manifest_file = tmp_path / "alt-manifest.json"
            alt_manifest_file.write_text(json.dumps(alt_manifest), "utf-8")
            alt_out = tmp_path / "Formula" / "acme-shield.rb"
            alt_rendered = rt.render_homebrew_formula(
                alt_manifest_file, alt_out, dist_path=alt_dist, brand_path=alt_brand
            )
            self.assertIn("class AcmeShield < Formula", alt_rendered)
            self.assertIn('desc "Enterprise endpoint guard for agentic workflows"', alt_rendered)
            self.assertIn('homepage "https://acme-shield.example"', alt_rendered)
            self.assertIn(
                'url "https://downloads.acme-shield.example/releases/v0.4.2/acme-shield-0.4.2-aarch64-apple-darwin-user.tar.zst"',
                alt_rendered,
            )
            self.assertIn('run [opt_bin/"acme-shield-daemon", "--profile", "user"]', alt_rendered)
            self.assertIn('name macos: "homebrew.mxcl.acme-shield"', alt_rendered)
            self.assertIn('working_dir "#{Dir.home}/Library/Application Support/acme-shield"', alt_rendered)
            self.assertIn('log_path var/"log/acme-shield/daemon.log"', alt_rendered)
            self.assertIn("To start the Acme Shield user daemon", alt_rendered)
            self.assertIn("acme-shield uninstall", alt_rendered)
            self.assertEqual(rt.homebrew_tap_github_repo("acme/tools"), "acme/homebrew-tools")
            self.assertEqual(rt.homebrew_tap_github_repo("416rehman/guardrails"), "416rehman/homebrew-guardrails")
            self.assertNotIn("Guardrails", alt_rendered)
            self.assertNotIn("grdr", alt_rendered)

    def test_user_install_render_fills_all_placeholders_and_produces_unit(self) -> None:
        fixture = rt.ROOT / "deploy" / "release" / "testdata" / "user-install-manifest.json"
        template_text = (rt.ROOT / "deploy" / "packaging" / "user-install" / "install.sh.in").read_text("utf-8")
        brand_text = (rt.ROOT / "contracts" / "interface" / "brand" / "brand.toml").read_text("utf-8")
        domain_match = re.search(r'^\s*domain\s*=\s*"([^"]+)"', brand_text, re.MULTILINE)
        self.assertIsNotNone(domain_match)
        for forbidden in ("Guardrails", "grdr", "github.com", domain_match.group(1), "daemon.service"):
            self.assertNotIn(forbidden, template_text, f"template leaked literal {forbidden!r}")

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "user-install"
            script_out, unit_out = rt.render_user_install(fixture, out_dir)
            self.assertEqual(script_out.name, "install.sh")
            self.assertEqual(unit_out.name, "grdr-daemon.service")
            script_text = script_out.read_text("utf-8")
            unit_text = unit_out.read_text("utf-8")

            self.assertEqual(rt.PLACEHOLDER_TOKEN_RE.findall(script_text), [])
            self.assertEqual(rt.PLACEHOLDER_TOKEN_RE.findall(unit_text), [])
            self.assertIn("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", script_text)
            self.assertIn("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", script_text)
            self.assertIn("grdr-0.4.0-x86_64-unknown-linux-musl-user.tar.zst", script_text)
            self.assertIn("grdr-0.4.0-aarch64-unknown-linux-musl-user.tar.zst", script_text)
            self.assertIn("ExecStart=/usr/bin/env %h/.local/share/grdr/bin/grdr-daemon --profile user", unit_text)
            self.assertIn("Description=Guardrails ADR User-Profile Endpoint Daemon", unit_text)
            self.assertNotIn("\r\n", script_text)
            self.assertNotIn("\r\n", unit_text)

    def test_user_install_refuses_manifest_without_linux_user_archive(self) -> None:
        fixture = rt.ROOT / "deploy" / "release" / "testdata" / "user-install-manifest.json"
        doc = json.loads(fixture.read_text("utf-8"))
        doc["artefacts"] = [
            {
                "name": "grdr-0.4.0-x86_64-pc-windows-msvc-user.zip",
                "kind": "user-archive",
                "os": "windows",
                "arch": "x86_64",
                "uri": "https://example.invalid/win.zip",
                "sha256": "c" * 64,
                "size_bytes": 512,
                "platform_signature_present": False,
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            bad_manifest = Path(tmp) / "manifest.json"
            bad_manifest.write_text(json.dumps(doc), "utf-8")
            with self.assertRaisesRegex(ValueError, "no Linux user-archive"):
                rt.render_user_install(bad_manifest, Path(tmp) / "out")

    def test_user_install_honors_custom_brand_and_dist_without_code_edits(self) -> None:
        fixture = rt.ROOT / "deploy" / "release" / "testdata" / "user-install-manifest.json"
        doc = json.loads(fixture.read_text("utf-8"))
        doc["artefacts"] = [doc["artefacts"][0]]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest_path = tmp_path / "manifest.json"
            manifest_path.write_text(json.dumps(doc), "utf-8")

            brand_copy = tmp_path / "brand.toml"
            brand_text = (rt.ROOT / "contracts" / "interface" / "brand" / "brand.toml").read_text("utf-8")
            brand_text = brand_text.replace('namespace = "grdr"', 'namespace = "shield"', 1)
            brand_text = brand_text.replace('product_name = "Guardrails ADR"', 'product_name = "Shield ADR"', 1)
            brand_text = brand_text.replace('\nname = "Guardrails ADR"', '\nname = "Shield ADR"', 1)
            brand_text = brand_text.replace(
                'linux_systemd_unit_prefix = "grdr"',
                'linux_systemd_unit_prefix = "shield-agent"',
                1,
            )
            brand_copy.write_text(brand_text, "utf-8")

            dist_copy = tmp_path / "dist.toml"
            dist_text = (rt.ROOT / "deploy" / "release" / "dist.toml").read_text("utf-8")
            dist_text = dist_text.replace(
                'uri = "https://github.com/416rehman/Guardrails/releases/download"',
                'uri = "https://downloads.shield.example/releases"',
                1,
            )
            dist_text = dist_text.replace('workflow_repository = "416rehman/Guardrails"', 'workflow_repository = "acme/Shield"', 1)
            dist_text = dist_text.replace('source_ref = "refs/heads/main"', 'source_ref = "refs/tags/shield-v0.4.0"', 1)
            dist_copy.write_text(dist_text, "utf-8")

            out_dir = tmp_path / "rendered"
            script_out, unit_out = rt.render_user_install(
                manifest_path,
                out_dir,
                brand_path=brand_copy,
                dist_path=dist_copy,
            )
            self.assertEqual(unit_out.name, "shield-agent-daemon.service")
            script_text = script_out.read_text("utf-8")
            unit_text = unit_out.read_text("utf-8")

            self.assertEqual(rt.PLACEHOLDER_TOKEN_RE.findall(script_text), [])
            self.assertEqual(rt.PLACEHOLDER_TOKEN_RE.findall(unit_text), [])
            self.assertIn("DISPLAY_NAME='Shield ADR'", script_text)
            self.assertIn("NAMESPACE='shield'", script_text)
            self.assertIn("CLI_BIN='shield'", script_text)
            self.assertIn("HOOK_BIN='shield-hook'", script_text)
            self.assertIn("DAEMON_BIN='shield-daemon'", script_text)
            self.assertIn("SYSTEMD_UNIT_NAME='shield-agent-daemon.service'", script_text)
            self.assertIn("RELEASE_ORIGIN='https://downloads.shield.example/releases'", script_text)
            self.assertIn("ARCHIVE_AARCH64=''", script_text)
            self.assertIn("https://downloads\\.shield\\.example/acme/Shield/\\.github/workflows/release\\.yml@refs/tags/shield-v0\\.4\\.0", script_text)
            self.assertNotIn("Guardrails ADR", script_text)
            self.assertNotIn("grdr-daemon.service", script_text)
            self.assertIn("Description=Shield ADR User-Profile Endpoint Daemon", unit_text)
            self.assertIn("ExecStart=/usr/bin/env %h/.local/share/shield/bin/shield-daemon --profile user", unit_text)

    def test_default_install_config_matches_shipped_and_partner_dist(self) -> None:
        shipped_rendered = rt.render_default_install_config(rt.ROOT / "deploy" / "release" / "dist.toml")
        committed = (rt.ROOT / "deploy" / "packaging" / "install.toml").read_text("utf-8").replace("\r\n", "\n")
        self.assertEqual(committed, shipped_rendered)
        shipped_doc = tomllib.loads(shipped_rendered)
        self.assertEqual(shipped_doc["schema"], "grdr.install.v1alpha1")
        self.assertEqual(shipped_doc["updates"]["channel"], "stable")
        self.assertEqual(len(shipped_doc["updates"]["sources"]), 3)
        self.assertEqual(shipped_doc["updates"]["project_root"], "project-root.json")
        self.assertNotIn("trust", shipped_doc)

        partner_dist = rt.ROOT / "tests" / "fixtures" / "partner-dist.toml"
        partner_rendered = rt.render_default_install_config(partner_dist)
        partner_doc = tomllib.loads(partner_rendered)
        self.assertEqual(partner_doc["schema"], "grdr.install.v1alpha1")
        self.assertEqual(partner_doc["updates"]["channel"], "beta")
        self.assertEqual(
            partner_doc["updates"]["sources"],
            [
                "https://updates.partner.example/tuf",
                "https://downloads.partner.example/releases/download",
                "https://mirror.partner.example/updates",
            ],
        )
        self.assertEqual(partner_doc["endpoints"]["docs_origin"], "https://docs.partner.example")
        self.assertEqual(partner_doc["endpoints"]["status_origin"], "https://status.partner.example")
        self.assertEqual(partner_doc["endpoints"]["enrol_origin"], "https://enrol.partner.example")
        self.assertEqual(partner_doc["endpoints"]["telemetry_origin"], "https://telemetry.partner.example")
        self.assertEqual(partner_doc["updates"]["project_root"], "project-root.json")
        self.assertEqual(
            partner_doc["updates"]["pgp_keyring"],
            "/etc/partner-shield/release-signing.asc",
        )
        for forbidden in ("416rehman", "guardrailshq", "jsdelivr.net", "github.com"):
            self.assertNotIn(forbidden, partner_rendered)

        base_dist = (rt.ROOT / "deploy" / "release" / "dist.toml").read_text("utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            for label, mutated, pattern in [
                (
                    "dup-key",
                    base_dist.replace(
                        'docs_origin = "https://416rehman.github.io/Guardrails"',
                        'release_origin = "https://dup.example"\ndocs_origin = "https://416rehman.github.io/Guardrails"',
                        1,
                    ),
                    "must not duplicate update origin",
                ),
                (
                    "http-source",
                    base_dist.replace(
                        'uri = "https://416rehman.github.io/Guardrails/tuf"',
                        'uri = "http://416rehman.github.io/Guardrails/tuf"',
                        1,
                    ),
                    "https://",
                ),
                (
                    "userinfo",
                    base_dist.replace(
                        'docs_origin = "https://416rehman.github.io/Guardrails"',
                        'docs_origin = "https://u:p@docs.example"',
                        1,
                    ),
                    "userinfo",
                ),
                (
                    "canonical-dup",
                    base_dist.replace(
                        'docs_origin = "https://416rehman.github.io/Guardrails"',
                        'docs_origin = "https://416REHMAN.github.io.:443/Guardrails/tuf/"',
                        1,
                    ),
                    "appears twice",
                ),
                (
                    "dup-id",
                    base_dist.replace(
                        'id = "project-github-releases"',
                        'id = "project-github-pages"',
                        1,
                    ),
                    "duplicate",
                ),
                (
                    "bool-priority",
                    base_dist.replace("priority = 10", "priority = true", 1),
                    "u32 integer",
                ),
                (
                    "negative-priority",
                    base_dist.replace("priority = 10", "priority = -1", 1),
                    "u32 integer",
                ),
                (
                    "traversal-trust",
                    base_dist.replace(
                        'initial_root_path = "deploy/release/tuf/1.root.json"',
                        'initial_root_path = "../1.root.json"',
                        1,
                    ),
                    "dot segments",
                ),
                (
                    "missing-targets",
                    base_dist.replace('role = "targets"', 'role = "mirror"'),
                    "role = 'targets'",
                ),
                (
                    "dot-segment-dup",
                    base_dist.replace(
                        'docs_origin = "https://416rehman.github.io/Guardrails"',
                        'docs_origin = "https://416rehman.github.io/Guardrails/a/../tuf"',
                        1,
                    ),
                    "appears twice",
                ),
                (
                    "bad-ipv6",
                    base_dist.replace(
                        'docs_origin = "https://416rehman.github.io/Guardrails"',
                        'docs_origin = "https://[2001:db8::zzzz]/docs"',
                        1,
                    ),
                    "invalid IP host",
                ),
                (
                    "c1-control",
                    base_dist.replace(
                        'docs_origin = "https://416rehman.github.io/Guardrails"',
                        'docs_origin = "https://docs.example/\u0085x"',
                        1,
                    ),
                    "valid https://",
                ),
                (
                    "double-slash-keyring",
                    base_dist.replace(
                        'linux_pgp_keyring_path = ""',
                        'linux_pgp_keyring_path = "//server/share/key.asc"',
                        1,
                    ),
                    "must not start with '//'",
                ),
                (
                    "percent-host",
                    base_dist.replace(
                        'docs_origin = "https://416rehman.github.io/Guardrails"',
                        'docs_origin = "https://docs%2eexample/x"',
                        1,
                    ),
                    "percent-encoded host",
                ),
                (
                    "query-string",
                    base_dist.replace(
                        'docs_origin = "https://416rehman.github.io/Guardrails"',
                        'docs_origin = "https://docs.example/x?token=1"',
                        1,
                    ),
                    "query or fragment",
                ),
                (
                    "bare-query",
                    base_dist.replace(
                        'docs_origin = "https://416rehman.github.io/Guardrails"',
                        'docs_origin = "https://docs.example/x?"',
                        1,
                    ),
                    "query or fragment",
                ),
                (
                    "fragment",
                    base_dist.replace(
                        'docs_origin = "https://416rehman.github.io/Guardrails"',
                        'docs_origin = "https://docs.example/x#top"',
                        1,
                    ),
                    "query or fragment",
                ),
                (
                    "bare-fragment",
                    base_dist.replace(
                        'docs_origin = "https://416rehman.github.io/Guardrails"',
                        'docs_origin = "https://docs.example/x#"',
                        1,
                    ),
                    "query or fragment",
                ),
                (
                    "bracketed-ipv4",
                    base_dist.replace(
                        'docs_origin = "https://416rehman.github.io/Guardrails"',
                        'docs_origin = "https://[127.0.0.1]/x"',
                        1,
                    ),
                    "invalid IP host",
                ),
                (
                    "bracketed-hostname",
                    base_dist.replace(
                        'docs_origin = "https://416rehman.github.io/Guardrails"',
                        'docs_origin = "https://[docs.example]/x"',
                        1,
                    ),
                    "invalid IP host",
                ),
                (
                    "bracketed-ipv6-trailing",
                    base_dist.replace(
                        'docs_origin = "https://416rehman.github.io/Guardrails"',
                        'docs_origin = "https://[::1]junk:443/x"',
                        1,
                    ),
                    "invalid IP host",
                ),
                (
                    "unbracketed-ipv6",
                    base_dist.replace(
                        'docs_origin = "https://416rehman.github.io/Guardrails"',
                        'docs_origin = "https://::1/x"',
                        1,
                    ),
                    "https:// URL without userinfo",
                ),
            ]:
                bad_dist = Path(tmp) / f"{label}.toml"
                bad_dist.write_text(mutated, "utf-8")
                with self.assertRaisesRegex(ValueError, pattern):
                    rt.render_default_install_config(bad_dist)

            ipv6_dist = Path(tmp) / "ipv6.toml"
            ipv6_dist.write_text(
                base_dist.replace(
                    'docs_origin = "https://416rehman.github.io/Guardrails"',
                    'docs_origin = "https://[2001:db8::1]:8443/docs"',
                    1,
                ),
                "utf-8",
            )
            ipv6_rendered = rt.render_default_install_config(ipv6_dist)
            self.assertEqual(
                tomllib.loads(ipv6_rendered)["endpoints"]["docs_origin"],
                "https://[2001:db8::1]:8443/docs",
            )

            unicode_dist = Path(tmp) / "unicode.toml"
            unicode_dist.write_text(
                base_dist.replace('channel_default = "stable"', 'channel_default = "café🔒"', 1),
                "utf-8",
            )
            unicode_rendered = rt.render_default_install_config(unicode_dist)
            self.assertNotIn("\\ud", unicode_rendered.lower())
            self.assertEqual(tomllib.loads(unicode_rendered)["updates"]["channel"], "café🔒")

    def test_user_install_bundle_completeness_requires_install_script_and_sig(self) -> None:
        fixture = rt.ROOT / "deploy" / "release" / "testdata" / "user-install-manifest.json"
        doc = json.loads(fixture.read_text("utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dist_dir = tmp_path / "dist"
            bundle_dir = tmp_path / "bundle"
            dist_dir.mkdir()
            bundle_dir.mkdir()
            for entry in doc["artefacts"]:
                payload = f"payload-{entry['arch']}".encode("utf-8")
                entry["sha256"] = hashlib.sha256(payload).hexdigest()
                entry["size_bytes"] = len(payload)
                (dist_dir / entry["name"]).write_bytes(payload)
                (dist_dir / entry["sigstore_bundle"]).write_text("{}", "utf-8")
            (bundle_dir / "release-manifest.json").write_text(json.dumps(doc), "utf-8")
            (bundle_dir / "upgrade-path.json").write_text("{}", "utf-8")
            (bundle_dir / "support-matrix.json").write_text("{}", "utf-8")
            for bname in ("release-manifest.json", "upgrade-path.json", "support-matrix.json"):
                (bundle_dir / f"{bname}.sigstore.json").write_text("{}", "utf-8")

            with self.assertRaises(FileNotFoundError):
                at.check_release_bundle_completeness(bundle_dir / "release-manifest.json", dist_dir, bundle_dir)

            script_out, _ = rt.render_user_install(bundle_dir / "release-manifest.json", bundle_dir)
            (bundle_dir / "install.sh.sigstore.json").write_text("{}", "utf-8")
            uploads = at.check_release_bundle_completeness(bundle_dir / "release-manifest.json", dist_dir, bundle_dir)
            self.assertIn(script_out, uploads)
            self.assertIn(bundle_dir / "install.sh.sigstore.json", uploads)

    def test_write_reproducible_archive_zstd_level_and_streaming(self) -> None:
        sig = inspect.signature(at.write_reproducible_archive)
        zstd_param = sig.parameters["zstd_level"]
        self.assertEqual(zstd_param.kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertEqual(zstd_param.default, 19)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_a = tmp_path / "src_a" / "alpha"
            src_b = tmp_path / "src_b" / "beta"
            src_a.parent.mkdir(parents=True)
            src_b.parent.mkdir(parents=True)
            src_a.write_bytes(b"alpha-payload-" * 64)
            src_b.write_bytes(b"beta-payload-" * 64)

            for bad_level in (0, 20, -1, True, False, "1"):
                with self.assertRaisesRegex(ValueError, "zstd_level"):
                    at.write_reproducible_archive(
                        tmp_path / "bad.tar.zst",
                        "tar.zst",
                        "grdr-test",
                        [("alpha", src_a, 0o755)],
                        1700000000,
                        zstd_level=bad_level,  # type: ignore[arg-type]
                    )

            def fail_read_bytes(self_path: Path) -> bytes:
                raise AssertionError(f"write_deterministic_tar must stream {self_path}, not read_bytes()")

            tar_one = tmp_path / "one.tar"
            tar_two = tmp_path / "two.tar"
            with unittest.mock.patch.object(Path, "read_bytes", fail_read_bytes):
                at.write_deterministic_tar(
                    tar_one, "grdr-test", [("beta", src_b, 0o755), ("alpha", src_a, 0o755)], 1700000000
                )
                os.utime(src_a, (1700000100, 1700000100))
                at.write_deterministic_tar(
                    tar_two, "grdr-test", [("alpha", src_a, 0o755), ("beta", src_b, 0o755)], 1700000000
                )
            self.assertEqual(ct.sha256_file(tar_one), ct.sha256_file(tar_two))

            captured_args: list[list[str]] = []

            def fake_run_zstd(args: list[str], failure_label: str) -> None:
                captured_args.append(list(args))
                out_idx = args.index("-o") + 1
                in_path = Path(args[out_idx - 2])
                out_path = Path(args[out_idx])
                if failure_label == "compress .tar.zst":
                    level = next(a for a in args if a.startswith("-") and a[1:].isdigit())
                    z_lvl = min(9, int(level[1:]))
                    out_path.write_bytes(zlib.compress(in_path.read_bytes(), level=z_lvl))
                elif failure_label == "decompress .tar.zst":
                    out_path.write_bytes(zlib.decompress(in_path.read_bytes()))
                else:
                    raise AssertionError(f"unexpected zstd label: {failure_label!r}")

            files = [("alpha", src_a, 0o755), ("beta", src_b, 0o755)]
            arc_default = tmp_path / "default.tar.zst"
            arc_fast_1 = tmp_path / "fast1.tar.zst"
            arc_fast_2 = tmp_path / "fast2.tar.zst"
            with unittest.mock.patch.object(at, "_run_zstd", side_effect=fake_run_zstd):
                at.write_reproducible_archive(arc_default, "tar.zst", "grdr-test", files, 1700000000)
                at.write_reproducible_archive(arc_fast_1, "tar.zst", "grdr-test", files, 1700000000, zstd_level=1)
                at.write_reproducible_archive(arc_fast_2, "tar.zst", "grdr-test", files, 1700000000, zstd_level=1)
                self.assertEqual(ct.sha256_file(arc_fast_1), ct.sha256_file(arc_fast_2))
                unpacked = tmp_path / "unpacked_mock"
                at.unpack_archive(arc_fast_1, unpacked)

            self.assertIn("-19", captured_args[0])
            self.assertIn("--threads=1", captured_args[0])
            self.assertIn("-1", captured_args[1])
            self.assertIn("--threads=1", captured_args[1])
            self.assertEqual((unpacked / "grdr-test" / "alpha").read_bytes(), src_a.read_bytes())
            self.assertEqual((unpacked / "grdr-test" / "beta").read_bytes(), src_b.read_bytes())

            if shutil.which("zstd") is not None:
                real_1 = tmp_path / "real1.tar.zst"
                real_2 = tmp_path / "real2.tar.zst"
                at.write_reproducible_archive(real_1, "tar.zst", "grdr-test", files, 1700000000, zstd_level=1)
                at.write_reproducible_archive(real_2, "tar.zst", "grdr-test", files, 1700000000, zstd_level=1)
                self.assertEqual(ct.sha256_file(real_1), ct.sha256_file(real_2))
                unpacked_real = tmp_path / "unpacked_real"
                at.unpack_archive(real_1, unpacked_real)
                self.assertEqual((unpacked_real / "grdr-test" / "alpha").read_bytes(), src_a.read_bytes())
                self.assertEqual((unpacked_real / "grdr-test" / "beta").read_bytes(), src_b.read_bytes())

    def test_release_modules_stay_under_500_code_lines_and_preserve_exports(self) -> None:
        release_dir = rt.ROOT / "deploy" / "release"
        for py_file in sorted(release_dir.glob("*.py")):
            if py_file.name.startswith("test_"):
                continue
            code_lines = [
                line
                for line in py_file.read_text("utf-8").splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            ]
            self.assertLessEqual(
                len(code_lines),
                500,
                f"{py_file.name} has {len(code_lines)} non-blank non-comment lines (limit 500)",
            )

        self.assertIs(rt.validate_components_config, it.validate_components_config)
        self.assertIs(rt.stage_installer_bins, it.stage_installer_bins)
        self.assertIs(rt.check_release_configs, cfg_tools.check_release_configs)
        self.assertIs(rt.check_lifecycle_and_support_drift, cfg_tools.check_lifecycle_and_support_drift)
        self.assertIs(rt._check_cargo_self_dependencies, cfg_tools._check_cargo_self_dependencies)
        self.assertIs(rt.validate_tuf_root_doc, tt.validate_tuf_root_doc)
        self.assertIs(rt.validate_sigstore_trusted_root, tt.validate_sigstore_trusted_root)
        self.assertIs(rt.build_release_manifest, mt.build_release_manifest)
        self.assertIs(rt.build_support_matrix, mt.build_support_matrix)
        self.assertIs(rt.collect_release_artefacts, mt.collect_release_artefacts)
        self.assertIs(rt.render_user_install, tpl_tools.render_user_install)
        self.assertIs(rt.render_homebrew_formula, tpl_tools.render_homebrew_formula)
        self.assertIs(rt.verify_binary_architecture, sec_tools.verify_binary_architecture)
        self.assertIs(st.verify_binary_architecture, sec_tools.verify_binary_architecture)
        self.assertIs(st.check_grype_report, sec_tools.check_grype_report)

    def test_release_cli_subcommands_dispatch_via_facade(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dist_dir = tmp_path / "dist"
            dist_dir.mkdir()
            arc = dist_dir / "grdr-0.4.0-x86_64-unknown-linux-musl-user.tar.zst"
            arc.write_bytes(b"linux-user-archive")
            (dist_dir / f"{arc.name}.sigstore.json").write_text("{}", "utf-8")

            artefacts_out = tmp_path / "artefacts.json"
            manifest_out = tmp_path / "bundle" / "release-manifest.json"
            upgrade_out = tmp_path / "bundle" / "upgrade-path.json"
            matrix_out = tmp_path / "bundle" / "support-matrix.json"
            grype_report = tmp_path / "grype.json"
            grype_report.write_text('{"matches": []}', "utf-8")

            calls: list[tuple[list[str], str]] = [
                (["check-config"], "release config PASS"),
                (["bundle-tag", "--version", "0.4.0"], "grdr-v0.4.0"),
                (["dist-value", "--key", "trust.initial_root_path"], "deploy/release/tuf/1.root.json"),
                (["dist-source-origin", "--role", "metadata"], "https://"),
                (["list-packages", "--os", "linux", "--archive", "server"], "grdr-server"),
                (["list-manifests", "--os", "windows", "--archive", "user"], "desktop/grdr-desktop/Cargo.toml"),
                (
                    ["list-archive-sboms", "--os", "linux", "--target", "x86_64-unknown-linux-musl", "--version", "0.4.0"],
                    "grdr-0.4.0-x86_64-unknown-linux-musl-user.cdx.json",
                ),
                (
                    ["support-matrix", "--out", str(matrix_out), "--check-workflow", ".github/workflows/release.yml"],
                    "support-matrix PASS",
                ),
                (
                    ["collect-artefacts", "--dist-dir", str(dist_dir), "--version", "0.4.0", "--repo", "416rehman/Guardrails", "--out", str(artefacts_out)],
                    "collect-artefacts PASS",
                ),
                (
                    [
                        "build-manifest",
                        "--version",
                        "0.4.0",
                        "--commit",
                        "a" * 40,
                        "--channel",
                        "stable",
                        "--artefacts-json",
                        str(artefacts_out),
                        "--out-manifest",
                        str(manifest_out),
                        "--out-upgrade-path",
                        str(upgrade_out),
                    ],
                    "release-manifest PASS",
                ),
                (["render-user-install", "--manifest", str(manifest_out), "--out", str(tmp_path / "bundle")], "render-user-install PASS"),
                (["check-release-bundle", "--manifest", str(manifest_out), "--dist-dir", str(dist_dir), "--bundle-dir", str(tmp_path / "bundle"), "--no-require-signatures", "--print-upload-files"], "install.sh"),
                (["check-fuzz-parity"], "fuzz-parity PASS"),
                (["verify-containerfile", "--path", "deploy/docker/Containerfile.server"], "verify-containerfile PASS"),
                (["check-grype-report", "--report", str(grype_report)], "check-grype-report PASS"),
            ]
            for argv, expected in calls:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = rt.main(argv)
                self.assertEqual(rc, 0, f"{argv} returned {rc}")
                self.assertIn(expected, buf.getvalue())

            upgrade_doc = json.loads(upgrade_out.read_text("utf-8"))
            self.assertEqual(upgrade_doc["version"], "0.4.0")
            self.assertEqual(upgrade_doc["tested"]["postgresql_major"], 18)

    def test_build_manifest_rejects_bad_and_colliding_component_digests(self) -> None:
        digest = "sha256:" + "1" * 64
        artefacts = [
            {
                "name": "grdr-server-1.0.0-linux-x86_64",
                "kind": "server-binary",
                "os": "linux",
                "arch": "x86_64",
                "uri": "https://example.invalid/grdr-server",
                "sha256": "2" * 64,
                "size_bytes": 1,
                "platform_signature_present": False,
            }
        ]
        for bad_name, pattern in (
            ("", "invalid component name"),
            (" grdr-server", "invalid component name"),
            ("grdr-server ", "invalid component name"),
            ("grdr-bundle", "cannot overwrite existing component"),
        ):
            with self.subTest(component=bad_name), self.assertRaisesRegex(ValueError, pattern):
                mt.build_release_manifest(
                    "1.0.0",
                    "a" * 40,
                    "stable",
                    artefacts,
                    component_digests={bad_name: digest},
                )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            artefacts_path = tmp_path / "artefacts.json"
            artefacts_path.write_text(json.dumps(artefacts), "utf-8")
            for raw, pattern in (
                (f" grdr-server={digest}", "whitespace-padded"),
                (f"grdr-server ={digest}", "whitespace-padded"),
                (f"grdr-bundle={digest}", "cannot overwrite existing component"),
            ):
                args = rt._build_parser().parse_args([
                    "build-manifest",
                    "--version", "1.0.0",
                    "--commit", "a" * 40,
                    "--artefacts-json", str(artefacts_path),
                    "--out-manifest", str(tmp_path / "m.json"),
                    "--out-upgrade-path", str(tmp_path / "u.json"),
                    "--component-digest", raw,
                ])
                with self.subTest(cli=raw), self.assertRaisesRegex(ValueError, pattern):
                    rt._cmd_build_manifest(args)


class NodeSignatureCheckTests(unittest.TestCase):
    def _without_cryptography(self):
        return unittest.mock.patch.dict(sys.modules, {
            "cryptography": None,
            "cryptography.exceptions": None,
            "cryptography.hazmat.primitives.asymmetric.ed25519": None,
        })

    def test_node_path_uses_one_process_and_one_result_per_signature(self) -> None:
        if not shutil.which("node"):
            self.skipTest("node not installed")
        real_tuf = json.loads((rt.ROOT / "deploy" / "release" / "tuf" / "1.root.json").read_text("utf-8"))
        signed = real_tuf["signed"]
        msg = tt._canonical_root_signed_message(signed)
        items = []
        for sig in real_tuf["signatures"]:
            pub = base64.b64decode(signed["keys"][sig["keyid"]]["public_key_b64"])
            items.append((pub, msg, base64.b64decode(sig["sig"])))
        bad_pub, bad_msg, bad_sig = items[0]
        items.append((bad_pub, bad_msg + b"x", bad_sig))
        real = tt.subprocess.run
        with self._without_cryptography(), unittest.mock.patch.object(tt.subprocess, "run", wraps=real) as run:
            results = tt._verify_ed25519_signatures(items)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.kwargs["timeout"], tt.NODE_VERIFY_TIMEOUT_SECONDS)
        self.assertGreaterEqual(tt.NODE_VERIFY_TIMEOUT_SECONDS, 120)
        self.assertEqual(results[-1], False)
        self.assertTrue(all(results[:-1]))

    def test_node_timeout_names_what_timed_out(self) -> None:
        if not shutil.which("node"):
            self.skipTest("node not installed")
        expired = tt.subprocess.TimeoutExpired(cmd="node", timeout=1)
        with self._without_cryptography(), unittest.mock.patch.object(tt.subprocess, "run", side_effect=expired):
            with self.assertRaisesRegex(RuntimeError, "Node.js Ed25519 verification did not finish"):
                tt._verify_ed25519_signatures([(b"\0" * 32, b"m", b"\0" * 64)])


class MsixToolsTests(unittest.TestCase):
    PUBLISHER = "CN=Test Publisher"
    PROGRAMS = ("grdr", "grdr-hook", "grdr-daemon", "grdr-tray", "grdr-engine", "grdr-updater", "grdr-run")

    def _manifest(self, arch: str = "x86_64", version: str = "1.2.3") -> ET.Element:
        return ET.fromstring(mx.render_manifest(arch, self.PUBLISHER, version))

    @staticmethod
    def _find_all(root: ET.Element, local: str) -> list[ET.Element]:
        return [el for el in root.iter() if el.tag.rsplit("}", 1)[-1] == local]

    @staticmethod
    def _attr(el: ET.Element, local: str) -> str | None:
        for key, value in el.attrib.items():
            if key.rsplit("}", 1)[-1] == local:
                return value
        return None

    def test_manifest_names_come_from_the_brand_and_dist_files(self) -> None:
        brand = ct.load_brand_contract()
        root = self._manifest()
        identity = self._find_all(root, "Identity")[0]
        self.assertEqual(identity.get("Name"), brand["os_identity"]["windows_package_name"])
        self.assertEqual(identity.get("Publisher"), self.PUBLISHER)
        self.assertEqual(identity.get("Version"), "1.2.3.0")
        self.assertEqual(identity.get("ProcessorArchitecture"), "x64")
        self.assertEqual(self._manifest("aarch64").find(".//{*}Identity").get("ProcessorArchitecture"), "arm64")
        self.assertEqual(self._find_all(root, "DisplayName")[0].text, brand["display"]["name"])
        self.assertEqual(self._find_all(root, "PublisherDisplayName")[0].text, brand["identity"]["publisher"])
        self.assertEqual([p.get("Name") for p in self._find_all(root, "Protocol")], [brand["identity"]["namespace"]])

    def test_manifest_declares_aliases_startup_tasks_and_unvirtualised_writes(self) -> None:
        root = self._manifest()
        apps = {app.get("Id"): app for app in self._find_all(root, "Application")}
        self.assertEqual(set(apps), {"Tray", "Daemon", "Cli", "Hook"})
        self.assertEqual(
            {i: self._attr(self._find_all(a, "VisualElements")[0], "AppListEntry") for i, a in apps.items()},
            {"Tray": "default", "Daemon": "none", "Cli": "none", "Hook": "none"},
        )
        aliases = {a.get("Alias"): self._attr(parent, "Subsystem") for parent in self._find_all(root, "AppExecutionAlias") for a in parent}
        self.assertEqual(aliases, {"grdr.exe": "console", "grdr-hook.exe": "console"})
        for app_id in ("Cli", "Hook"):
            self.assertEqual(self._attr(apps[app_id], "SupportsMultipleInstances"), "true")
        tasks = {t.get("TaskId"): t.get("Enabled") for t in self._find_all(root, "StartupTask")}
        self.assertEqual(tasks, {"TrayStartup": "true", "DaemonStartup": "true"})
        self.assertEqual(len(self._find_all(apps["Tray"], "Protocol")), 1)
        self.assertEqual([self._find_all(a, "Protocol") for i, a in apps.items() if i != "Tray"], [[], [], []])
        self.assertEqual(self._find_all(root, "FileSystemWriteVirtualization")[0].text, "disabled")
        self.assertEqual(self._find_all(root, "RegistryWriteVirtualization")[0].text, "disabled")
        capabilities = {c.get("Name") for c in self._find_all(root, "Capability")}
        self.assertEqual(capabilities, {"runFullTrust", "unvirtualizedResources"})

    def test_a_rebranded_build_leaves_no_original_name_in_the_manifest(self) -> None:
        brand = copy.deepcopy(ct.load_brand_contract())
        brand["os_identity"]["windows_package_name"] = "Acme.Guard"
        brand["identity"].update({"namespace": "acme", "publisher": "Acme Corp", "description": "Acme agent guard"})
        brand["display"]["name"] = "Acme Guard"
        brand["assets"]["icon_desktop_png"] = "contracts/interface/brand/acme-mark.png"
        with unittest.mock.patch.object(mx, "load_brand_contract", return_value=brand), unittest.mock.patch.object(
            ct, "load_brand_contract", return_value=brand
        ):
            text = mx.render_manifest("x86_64", self.PUBLISHER, "1.2.3")
            installer = mx.render_app_installer(self.PUBLISHER, "1.2.3")
        uncommented = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
        for original in ("Loonaro", "Guardrails", "Open-source"):
            self.assertNotIn(original, uncommented)
        self.assertNotIn("Loonaro", installer)
        self.assertNotIn("grdr-v", installer)
        self.assertIn("Assets\\acme-mark.png", text)
        self.assertIn('Name="Acme.Guard"', text)
        self.assertIn('<uap:Protocol Name="acme">', text)
        self.assertIn("acme-v1.2.3/acme-1.2.3-windows.msixbundle", installer)

    def test_version_is_three_release_numbers_plus_zero(self) -> None:
        self.assertEqual(mx.msix_version("0.1.0"), "0.1.0.0")
        for bad in ("1.2", "1.2.3-rc.1", "1.2.3.4", "01.2.3", "1.2.70000"):
            with self.assertRaises(ValueError, msg=bad):
                mx.msix_version(bad)

    def test_publisher_comes_from_dist_subject_or_the_test_certificate(self) -> None:
        dist = {"trust": {"windows_authenticode_subjects": []}}
        with self.assertRaisesRegex(ValueError, "names no Authenticode subject"):
            mx.resolve_publisher(dist, None)
        self.assertEqual(mx.resolve_publisher(dist, " CN=Run Cert "), "CN=Run Cert")
        with self.assertRaises(ValueError):
            mx.resolve_publisher(dist, "  ")
        with self.assertRaisesRegex(ValueError, "control characters"):
            mx.resolve_publisher(dist, "CN=Bad\nName")
        dist["trust"]["windows_authenticode_subjects"] = ["CN=Signer\r"]
        with self.assertRaisesRegex(ValueError, "control characters"):
            mx.resolve_publisher(dist, None)
        dist["trust"]["windows_authenticode_subjects"] = ["CN=Signer"]
        self.assertEqual(mx.resolve_publisher(dist, None), "CN=Signer")
        dist["trust"]["windows_authenticode_subjects"] = ["CN=A", "CN=B"]
        with self.assertRaisesRegex(ValueError, "several"):
            mx.resolve_publisher(dist, None)

    def test_app_installer_uris_come_from_the_targets_update_source(self) -> None:
        dist = copy.deepcopy(ct.load_dist_contract())
        dist["updates"]["sources"] = [
            {"id": "slow", "role": "targets", "uri": "https://slow.example.test/dl", "priority": 90},
            {"id": "fast", "role": "targets", "uri": "https://fast.example.test/rel/download", "priority": 5},
            {"id": "meta", "role": "metadata", "uri": "https://meta.example.test/tuf", "priority": 1},
        ]
        with unittest.mock.patch.object(mx, "load_dist_contract", return_value=dist):
            installer = ET.fromstring(mx.render_app_installer(self.PUBLISHER, "1.2.3"))
        bundle = installer.find("{*}MainBundle")
        self.assertEqual(installer.get("Uri"), "https://fast.example.test/rel/latest/download/grdr.appinstaller")
        self.assertEqual(bundle.get("Uri"), "https://fast.example.test/rel/download/grdr-v1.2.3/grdr-1.2.3-windows.msixbundle")
        self.assertEqual(installer.get("Version"), bundle.get("Version"))
        self.assertEqual(bundle.get("Publisher"), self.PUBLISHER)
        self.assertEqual(len(installer.findall(".//{*}AutomaticBackgroundTask")), 1)
        self.assertEqual(installer.find(".//{*}OnLaunch").get("HoursBetweenUpdateChecks"), "24")

    def test_app_installer_without_a_targets_source_is_refused(self) -> None:
        dist = copy.deepcopy(ct.load_dist_contract())
        dist["updates"]["sources"] = [s for s in dist["updates"]["sources"] if s["role"] != "targets"]
        with unittest.mock.patch.object(mx, "load_dist_contract", return_value=dist):
            with self.assertRaisesRegex(ValueError, "targets"):
                mx.render_app_installer(self.PUBLISHER, "1.2.3")

    def test_install_descriptor_declares_msix_and_managed_authority(self) -> None:
        parsed = tomllib.loads(mx.render_install_descriptor(mx.load_msix_contents()))
        self.assertEqual(parsed, {"install_method": "msix", "updates": {"authority": "managed"}})

    def test_contents_that_break_a_rule_are_refused(self) -> None:
        cfg = ct.load_components_config()
        brand = ct.load_brand_contract()
        dist = ct.load_dist_contract()

        def refuse(mutate, pattern: str) -> None:
            contents = copy.deepcopy(mx.load_msix_contents())
            mutate(contents)
            with self.assertRaisesRegex(ValueError, pattern):
                mx.validate_msix_contents(contents, cfg, brand, dist)

        refuse(lambda c: c["programs"].append(dict(c["programs"][0])), "twice")
        refuse(lambda c: c["programs"].append({"stem": "grdr-server"}), "not Windows user-archive")
        refuse(lambda c: c["applications"][1].update(program="grdr-infer"), "outside the contents list")
        refuse(lambda c: c["applications"][1].update(id="Tray"), "invalid or repeated")
        refuse(lambda c: c["applications"][2].update(multiple_instances=False), "multiple instances")
        refuse(lambda c: c["applications"][1].update(app_list_entry="default"), "exactly one application")
        refuse(lambda c: c["applications"][1].update(startup_task="TrayStartup"), "startup task id")
        refuse(lambda c: c["descriptor"].update(update_authority="imaginary"), "update authority")
        refuse(lambda c: c["descriptor"].update(install_method="deb"), "install_method")
        refuse(lambda c: c["descriptor"].update(update_authority="self"), "managed update authority")
        refuse(lambda c: c["descriptor"].update(file="../install-descriptor.toml"), "single file name")
        refuse(lambda c: c["package"].update(assets_dir="../Assets"), "segments")
        refuse(lambda c: c["app_installer"].update(stable_segment="latest/evil"), "safe segment")
        refuse(lambda c: c["artefacts"].update(bundle="../{namespace}-{version}-windows.msixbundle"), "single file name")
        refuse(lambda c: c["architectures"].pop("aarch64"), "without an MSIX mapping")
        refuse(lambda c: c["artefacts"].update(bundle="{namespace}.msixbundle"), "artefacts.bundle")
        refuse(lambda c: c["latency_check"].update(program="grdr-daemon"), "console alias")
        bad_origin_dist = copy.deepcopy(dist)
        for src in bad_origin_dist["updates"]["sources"]:
            if src["role"] == "targets":
                src["uri"] = "http://insecure.example.test/rel/download"
        with unittest.mock.patch.object(mx, "load_dist_contract", return_value=bad_origin_dist):
            with self.assertRaisesRegex(ValueError, "https://"):
                mx.render_app_installer(self.PUBLISHER, "1.2.3")
        bad_query_dist = copy.deepcopy(dist)
        for src in bad_query_dist["updates"]["sources"]:
            if src["role"] == "targets":
                src["uri"] = "https://example.test/rel/download?token=abc"
        with unittest.mock.patch.object(mx, "load_dist_contract", return_value=bad_query_dist):
            with self.assertRaisesRegex(ValueError, "query or fragment"):
                mx.render_app_installer(self.PUBLISHER, "1.2.3")
        bad_suffix_dist = copy.deepcopy(dist)
        for src in bad_suffix_dist["updates"]["sources"]:
            if src["role"] == "targets":
                src["uri"] = "https://example.test/rel/dl"
        with self.assertRaisesRegex(ValueError, "/download"):
            mx.validate_msix_contents(mx.load_msix_contents(), cfg, brand, bad_suffix_dist)
        with unittest.mock.patch.object(mx, "load_dist_contract", return_value=bad_suffix_dist):
            with self.assertRaisesRegex(ValueError, "/download"):
                mx.render_app_installer(self.PUBLISHER, "1.2.3")
        bad_brand = copy.deepcopy(brand)
        bad_brand["os_identity"]["windows_package_name"] = "x"
        with self.assertRaisesRegex(ValueError, "package identity name"):
            mx.validate_msix_contents(mx.load_msix_contents(), cfg, bad_brand, dist)

    def _program_dir(self, tmp_path: Path, skip: str | None = None) -> Path:
        programs = tmp_path / "programs"
        programs.mkdir()
        for stem in self.PROGRAMS:
            if stem != skip:
                (programs / f"{stem}.exe").write_bytes(b"MZ")
        return programs

    def test_staged_layout_holds_every_listed_program_and_fails_without_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            written = mx.stage_msix_layout("x86_64", self._program_dir(tmp_path), tmp_path / "layout", self.PUBLISHER, "1.2.3")
            names = {p.relative_to(tmp_path / "layout").as_posix() for p in written}
            self.assertEqual(
                names,
                {f"{s}.exe" for s in self.PROGRAMS} | {"AppxManifest.xml", "install-descriptor.toml", "Assets/guardrails-mark.png"},
            )
            self.assertEqual(ET.parse(tmp_path / "layout" / "AppxManifest.xml").getroot().tag.rsplit("}", 1)[-1], "Package")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with self.assertRaisesRegex(FileNotFoundError, "grdr-hook.exe"):
                mx.stage_msix_layout("x86_64", self._program_dir(tmp_path, skip="grdr-hook"), tmp_path / "layout", self.PUBLISHER, "1.2.3")
            self.assertFalse((tmp_path / "layout").exists())
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            programs = self._program_dir(tmp_path, skip="grdr-hook")
            outside = tmp_path / "outside.exe"
            outside.write_bytes(b"MZ")
            try:
                (programs / "grdr-hook.exe").symlink_to(outside)
            except OSError:
                pass
            else:
                with self.assertRaisesRegex(ValueError, "symlink"):
                    mx.stage_msix_layout("x86_64", programs, tmp_path / "layout", self.PUBLISHER, "1.2.3")
                self.assertFalse((tmp_path / "layout").exists())

    def test_release_artefact_names_classify_and_the_bundle_carries_the_unsigned_label(self) -> None:
        contents = mx.load_msix_contents()
        names = {
            kind: mx.artefact_name(contents, kind, namespace="grdr", version="0.1.0", arch="x86_64")
            for kind in ("package", "bundle", "app_installer", "test_certificate")
        }
        expect = {
            "bundle": ("windows-msixbundle", "windows", "multi"),
            "app_installer": ("app-installer", "windows", "multi"),
            "test_certificate": ("windows-test-certificate", "windows", "multi"),
        }
        for kind, triple in expect.items():
            self.assertEqual(ct.classify_artefact_name(names[kind], "0.1.0"), triple, kind)
        self.assertEqual(ct.classify_artefact_name(f"{names['bundle']}.sha256", "0.1.0")[0], "checksums")
        self.assertIsNone(ct.classify_artefact_name(names["package"], "0.1.0"))
        with tempfile.TemporaryDirectory() as tmp:
            dist_dir = Path(tmp)
            for name in (names["bundle"], names["app_installer"], names["test_certificate"]):
                (dist_dir / name).write_bytes(name.encode("utf-8"))
            items = {i["kind"]: i for i in mt.collect_release_artefacts(dist_dir, "0.1.0", "416rehman/Guardrails")}
        self.assertEqual(items["windows-msixbundle"]["install_label"], "not-installable-without-developer-mode")
        self.assertNotIn("install_label", items["app-installer"])
        self.assertNotIn("install_label", items["windows-test-certificate"])
        schema = json.loads((Path(__file__).resolve().parent / "release-manifest.schema.json").read_text("utf-8"))
        _assert_matches_schema(list(items.values()), schema["properties"]["artefacts"])

    def test_install_notes_name_every_labelled_artefact_and_the_certificate(self) -> None:
        manifest = {
            "artefacts": [
                {"name": "pkg.msixbundle", "kind": "windows-msixbundle", "install_label": "not-installable-without-developer-mode"},
                {"name": "pkg-test-certificate.cer", "kind": "windows-test-certificate"},
                {"name": "x.tar.zst", "kind": "user-archive"},
            ]
        }
        notes = mx.render_install_notes(manifest)
        self.assertTrue(notes.startswith("## Install notes\n"))
        self.assertIn("`pkg.msixbundle` is labelled `not-installable-without-developer-mode`", notes)
        self.assertIn("Test certificate: `pkg-test-certificate.cer`", notes)
        self.assertNotIn("x.tar.zst", notes)
        self.assertEqual(mx.render_install_notes({"artefacts": manifest["artefacts"][2:]}), "")
        with tempfile.TemporaryDirectory() as tmp:
            manifest_path = Path(tmp) / "manifest.json"
            manifest_path.write_text(json.dumps(manifest), "utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(rt.main(["render-install-notes", "--manifest", str(manifest_path), "--out", str(Path(tmp) / "n.md")]), 0)
            self.assertEqual((Path(tmp) / "n.md").read_text("utf-8"), notes)

    def test_cli_check_passes_and_refuses_incomplete_arguments(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(rt.main(["render-msix-manifest", "--check"]), 0)
        self.assertIn("render-msix-manifest PASS (2 architectures)", buf.getvalue())
        with self.assertRaisesRegex(ValueError, "--programs-dir"):
            rt.main(["render-msix-manifest", "--arch", "x86_64", "--publisher", self.PUBLISHER])
        with self.assertRaisesRegex(ValueError, "pass --check"):
            rt.main(["render-msix-manifest", "--publisher", self.PUBLISHER])

    def test_bundle_build_packs_each_architecture_then_signs_the_bundle(self) -> None:
        calls: list[list[str]] = []
        thumbprint = "A" * 40

        def fake_run(argv: list[str], extra_env: dict[str, str] | None = None) -> str:
            calls.append(argv)
            if "GRDR_CERT_PATH" in (extra_env or {}):
                Path(extra_env["GRDR_CERT_PATH"]).write_bytes(b"cer")
                return f"noise\n{thumbprint}\n"
            if "pack" in argv:
                Path(argv[argv.index("/p") + 1]).write_bytes(b"msix")
            if "bundle" in argv:
                self.assertEqual(sorted(p.name for p in Path(argv[argv.index("/d") + 1]).iterdir()), [
                    "grdr-0.1.0-windows-aarch64.msix", "grdr-0.1.0-windows-x86_64.msix"])
                Path(argv[argv.index("/p") + 1]).write_bytes(b"bundle")
            return ""

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archives = tmp_path / "archives"
            archives.mkdir()
            cfg = ct.load_components_config()
            for triple, fips in (("x86_64-pc-windows-msvc", True), ("aarch64-pc-windows-msvc", False)):
                src = tmp_path / f"src-{triple}"
                src.mkdir()
                files = []
                for stem in self.PROGRAMS:
                    (src / f"{stem}.exe").write_bytes(b"MZ")
                    files.append((f"{stem}.exe", src / f"{stem}.exe", 0o755))
                stem_name = ct.archive_asset_stem("user", "0.1.0", triple, fips, components_cfg=cfg)
                at.write_reproducible_archive(archives / f"{stem_name}.zip", "zip", stem_name, files, 1700000000)
            with unittest.mock.patch.object(mb, "_run", fake_run), unittest.mock.patch.object(
                mb, "find_sdk_tool", side_effect=lambda name: Path(name)
            ):
                written = mb.build_msix_bundle(
                    "0.1.0",
                    [("x86_64-pc-windows-msvc", True), ("aarch64-pc-windows-msvc", False)],
                    archives,
                    tmp_path / "out",
                )
            self.assertEqual(
                sorted(p.name for p in written),
                [
                    "grdr-0.1.0-windows-test-certificate.cer",
                    "grdr-0.1.0-windows.msixbundle",
                    "grdr-0.1.0-windows.msixbundle.sha256",
                    "grdr.appinstaller",
                ],
            )
            digest = hashlib.sha256(b"bundle").hexdigest()
            self.assertEqual((tmp_path / "out" / "grdr-0.1.0-windows.msixbundle.sha256").read_text("utf-8"), f"{digest}  grdr-0.1.0-windows.msixbundle\n")
            installer = ET.parse(tmp_path / "out" / "grdr.appinstaller").getroot()
            self.assertEqual(installer.find("{*}MainBundle").get("Publisher"), "CN=Loonaro MSIX test certificate")
        tools = [Path(c[0]).name if c[0] != "powershell" else "powershell" for c in calls]
        self.assertEqual(tools, ["powershell", "makeappx.exe", "makeappx.exe", "makeappx.exe", "signtool.exe", "powershell"])
        self.assertEqual(calls[-2][-3:-1], ["/sha1", thumbprint])

    def test_sdk_lookup_requires_program_files_and_sorts_versions_numerically(self) -> None:
        with self.assertRaisesRegex(FileNotFoundError, "ProgramFiles"):
            mb.find_sdk_tool("makeappx.exe", {})
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for ver in ("10.0.9.0", "10.0.10.0", "not-a-version"):
                tool = root / "Windows Kits" / "10" / "bin" / ver / "x64" / "makeappx.exe"
                tool.parent.mkdir(parents=True)
                tool.write_bytes(b"MZ")
            picked = mb.find_sdk_tool("makeappx.exe", {"ProgramFiles(x86)": str(root)})
            self.assertEqual(picked.parent.parent.name, "10.0.10.0")

    def test_test_certificate_validation_escapes_rdn_and_cleans_up_on_failure(self) -> None:
        self.assertEqual(mb._escape_rdn_value("Acme, Inc. <Dev>"), r"Acme\, Inc. \<Dev\>")
        with self.assertRaises(ValueError):
            mb._validate_valid_days(0)
        with self.assertRaises(ValueError):
            mb._validate_valid_days(True)
        with self.assertRaises(ValueError):
            mb._escape_rdn_value("Bad\nName")
        calls: list[list[str]] = []

        def fake_run(argv: list[str], extra_env: dict[str, str] | None = None) -> str:
            calls.append(argv)
            if "GRDR_CERT_PATH" in (extra_env or {}):
                Path(extra_env["GRDR_CERT_PATH"]).write_bytes(b"cer")
                return "C" * 40
            if "pack" in argv:
                raise RuntimeError("pack failed")
            if "Remove-Item" in argv[-1]:
                raise RuntimeError("cert store locked")
            return ""

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archives = tmp_path / "archives"
            archives.mkdir()
            cfg = ct.load_components_config()
            src = tmp_path / "src"
            src.mkdir()
            files = []
            for stem in self.PROGRAMS:
                (src / f"{stem}.exe").write_bytes(b"MZ")
                files.append((f"{stem}.exe", src / f"{stem}.exe", 0o755))
            stem_name = ct.archive_asset_stem("user", "0.1.0", "x86_64-pc-windows-msvc", True, components_cfg=cfg)
            at.write_reproducible_archive(archives / f"{stem_name}.zip", "zip", stem_name, files, 1700000000)
            with unittest.mock.patch.object(mb, "_run", fake_run), unittest.mock.patch.object(
                mb, "find_sdk_tool", side_effect=lambda name: Path(name)
            ), contextlib.redirect_stderr(io.StringIO()) as err:
                with self.assertRaisesRegex(RuntimeError, "pack failed"):
                    mb.build_msix_bundle("0.1.0", [("x86_64-pc-windows-msvc", True)], archives, tmp_path / "out")
            self.assertIn("failed to remove test certificate", err.getvalue())
        self.assertEqual([Path(c[0]).name if c[0] != "powershell" else "powershell" for c in calls], ["powershell", "makeappx.exe", "powershell"])

    def test_bundle_build_refuses_when_dist_already_pins_a_production_subject(self) -> None:
        dist = copy.deepcopy(ct.load_dist_contract())
        dist["trust"]["windows_authenticode_subjects"] = ["CN=Production"]
        with unittest.mock.patch.object(mx, "load_dist_contract", return_value=dist):
            with self.assertRaisesRegex(ValueError, "#925"):
                mb.build_msix_bundle("0.1.0", [], Path("unused"), Path("unused-out"))

    def test_missing_archive_for_a_target_fails_before_any_tool_runs(self) -> None:
        ran: list[list[str]] = []
        with tempfile.TemporaryDirectory() as tmp:
            with unittest.mock.patch.object(
                mb, "_run", side_effect=lambda argv, extra_env=None: ran.append(argv) or ("B" * 40)
            ):
                with self.assertRaisesRegex(FileNotFoundError, "user archive missing"):
                    mb.build_msix_bundle("0.1.0", [("x86_64-pc-windows-msvc", True)], Path(tmp), Path(tmp) / "out")
        self.assertEqual(ran, [])


if __name__ == "__main__":
    unittest.main()
