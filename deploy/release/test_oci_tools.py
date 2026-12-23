# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Tests for the plan, records, manifest entries and Compose files of the container images and charts of a release."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import archive_tools as at
import helm_tools as ht
import manifest_tools as mt
import oci_compose as oc
import oci_tools as ot
import release_tools as rt
from test_release_tools import _assert_matches_schema

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "deploy/release/release-manifest.schema.json").read_text("utf-8"))
VERSION = "0.4.0"
NAMESPACE = "ghcr.io/me/grdr-test"
PLATFORMS = ["linux/amd64", "linux/arm64"]


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def index_bytes(platforms: list[str], marker: str = "") -> bytes:
    manifests = [
        {"digest": sha(p.encode()), "platform": {"os": p.split("/")[0], "architecture": p.split("/")[1]}}
        for p in platforms
    ]
    return json.dumps({"schemaVersion": 2, "manifests": manifests, "marker": marker}).encode()


def digests_doc(version: str = VERSION, registry: str = "ghcr.io/me") -> dict:
    images = [
        {
            "kind": "image",
            "name": image.name,
            "repository": f"{registry}/{image.name}",
            "digest": sha(image.name.encode()),
            "size_bytes": 500,
        }
        for image in ot.load_images(ot.load_components_config(ROOT), ROOT)
    ]
    charts = [
        {
            "kind": "chart",
            "name": image["name"],
            "repository": f"oci://{registry}/charts/{image['name']}",
            "version": version,
            "digest": sha(b"chart-" + image["name"].encode()),
            "size_bytes": 700,
        }
        for image in images
    ]
    return {"schema": ot.DIGESTS_SCHEMA, "version": version, "images": images, "charts": charts}


class PlanTests(unittest.TestCase):
    def test_the_plan_reads_registry_images_and_runners_from_the_release_files(self) -> None:
        plan = ot.build_plan(VERSION)
        dist = ot.load_dist_contract(ROOT)["registries"]
        self.assertEqual(plan["registry"], dist["container"])
        self.assertEqual(plan["helm_registry"], dist["helm_oci"])
        self.assertEqual(plan["tags"], f"{VERSION} 0.4")
        legs = plan["build_matrix"]["include"]
        self.assertEqual(len(legs), 4)
        self.assertEqual({leg["runner"] for leg in legs if leg["arch"] == "arm64"}, {"ubuntu-24.04-arm"})
        self.assertEqual({leg["repository"] for leg in legs}, {f"{dist['container']}/{leg['image']}" for leg in legs})
        self.assertEqual(
            {leg["image"] for leg in legs if leg["kernel_object"]}, {"grdr-node-sensor"}
        )
        self.assertEqual([c["name"] for c in plan["charts"]], ["grdr-server", "grdr-node-sensor"])

    def test_a_namespace_moves_the_images_and_the_charts_together(self) -> None:
        plan = ot.build_plan(VERSION, NAMESPACE)
        self.assertEqual(plan["registry"], NAMESPACE)
        self.assertEqual(plan["registry_host"], "ghcr.io")
        self.assertEqual(plan["helm_registry"], f"oci://{NAMESPACE}/charts")
        self.assertTrue(all(leg["repository"].startswith(f"{NAMESPACE}/") for leg in plan["build_matrix"]["include"]))

    def test_a_malformed_namespace_is_refused(self) -> None:
        for bad in ("GHCR.io/Me", "ghcr.io", "ghcr.io/me/ x", "https://ghcr.io/me", "ghcr.io/me/../x", "ghcr.io/me;rm"):
            with self.subTest(namespace=bad), self.assertRaises(ValueError):
                ot.build_plan(VERSION, bad)

    def test_a_prerelease_has_no_major_minor_tag(self) -> None:
        self.assertEqual(ot.release_tags("1.2.3"), ["1.2.3", "1.2"])
        self.assertEqual(ot.release_tags("1.3.0-rc.1"), ["1.3.0-rc.1"])
        with self.assertRaises(ValueError):
            ot.release_tags("latest")

    def test_the_plan_cli_prints_one_json_line(self) -> None:
        out = _run_cli(["oci-plan", "--version", VERSION, "--namespace", NAMESPACE])
        self.assertEqual(out.count("\n"), 1)
        self.assertEqual(json.loads(out)["registry"], NAMESPACE)


class DeclarationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for rel in (
            "deploy/release/components.toml",
            "deploy/docker/Containerfile.server",
            "deploy/docker/Containerfile.node-sensor",
            "deploy/compose/embedded.yml",
            "deploy/compose/ha.yml",
        ):
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / rel, self.root / rel)

    def edit_components(self, old: str, new: str) -> dict:
        path = self.root / "deploy/release/components.toml"
        text = path.read_text("utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), "utf-8")
        return ot.load_components_config(self.root)

    def test_the_repository_declarations_match_the_containerfiles_and_charts(self) -> None:
        images = ot.check_images(ot.load_components_config(ROOT), ROOT)
        self.assertEqual([image.name for image in images], ["grdr-server", "grdr-node-sensor"])

    def test_an_image_whose_package_list_drifts_from_its_containerfile_is_refused(self) -> None:
        cfg = self.edit_components('packages = ["grdr-server", "grdr"]', 'packages = ["grdr-server"]')
        with self.assertRaisesRegex(ValueError, "builds"):
            ot.check_images(cfg, self.root)

    def test_a_platform_without_a_runner_is_refused(self) -> None:
        cfg = self.edit_components('platforms = ["linux/amd64", "linux/arm64"]', 'platforms = ["linux/s390x"]')
        with self.assertRaisesRegex(ValueError, "no runner"):
            ot.check_images(cfg, self.root)

    def test_a_chart_without_an_image_is_refused(self) -> None:
        cfg = self.edit_components('component = "grdr-server"\n\n[[charts]]', 'component = "ghost"\n\n[[charts]]')
        with self.assertRaisesRegex(ValueError, "no \\[\\[images\\]\\] entry"):
            ot.check_images(cfg, self.root)

    def test_a_kernel_object_flag_that_disagrees_with_the_containerfile_is_refused(self) -> None:
        cfg = self.edit_components("kernel_object = true", "kernel_object = false")
        with self.assertRaisesRegex(ValueError, "kernel_object"):
            ot.check_images(cfg, self.root)

    def test_a_chart_not_named_after_its_folder_is_refused(self) -> None:
        for chart in ("grdr-server", "grdr-node-sensor"):
            target = self.root / "deploy/helm" / chart
            target.mkdir(parents=True)
            shutil.copy(ROOT / "deploy/helm" / chart / "Chart.yaml", target / "Chart.yaml")
        cfg = ot.load_components_config(self.root)
        self.assertEqual(len(ot.check_images(cfg, self.root)), 2)
        chart_yaml = self.root / "deploy/helm/grdr-server/Chart.yaml"
        chart_yaml.write_text(chart_yaml.read_text("utf-8").replace("name: grdr-server", "name: other", 1), "utf-8")
        with self.assertRaisesRegex(ValueError, "named after its folder"):
            ot.check_images(cfg, self.root)

    def test_a_missing_containerfile_or_compose_file_is_refused(self) -> None:
        (self.root / "deploy/docker/Containerfile.server").unlink()
        with self.assertRaisesRegex(ValueError, "does not exist"):
            ot.load_images(ot.load_components_config(self.root), self.root)
        (self.root / "deploy/compose/ha.yml").unlink()
        with self.assertRaisesRegex(ValueError, "do not exist"):
            ot.compose_files(ot.load_components_config(self.root), self.root)


class RecordTests(unittest.TestCase):
    def test_an_index_record_takes_its_digest_and_size_from_the_served_index(self) -> None:
        index = index_bytes(PLATFORMS)
        record = ot.index_record("grdr-server", "ghcr.io/me/grdr-server", PLATFORMS, index)
        self.assertEqual((record["digest"], record["size_bytes"]), (sha(index), len(index)))

    def test_an_index_with_the_wrong_platforms_or_no_platforms_is_refused(self) -> None:
        for index in (index_bytes(["linux/amd64"]), index_bytes(PLATFORMS + ["linux/riscv64"]), b'{"layers": []}', b"not json"):
            with self.subTest(index=index[:20]), self.assertRaises(ValueError):
                ot.index_record("grdr-server", "ghcr.io/me/grdr-server", PLATFORMS, index)

    def test_a_chart_record_needs_the_pushed_digest_to_match_the_served_manifest(self) -> None:
        manifest = b'{"schemaVersion":2}'
        output = f"Pushed: ghcr.io/me/charts/grdr-server:0.4.0\nDigest: {sha(manifest)}\n"
        record = ot.chart_record("grdr-server", "oci://ghcr.io/me/charts/grdr-server", VERSION, output, manifest)
        self.assertEqual(record["digest"], sha(manifest))
        for bad_output, bad_manifest in (
            (output, b"tampered"),
            ("Pushed: x\n", manifest),
            (output + output, manifest),
            (f"Digest: sha256:{'0' * 64}\n", manifest),
        ):
            with self.subTest(output=bad_output[:30]), self.assertRaises(ValueError):
                ot.chart_record("grdr-server", "oci://x/charts/grdr-server", VERSION, bad_output, bad_manifest)

    def test_a_leg_without_a_digest_is_refused(self) -> None:
        self.assertEqual(ot.leg_digest("i", "linux/amd64", {"containerimage.digest": sha(b"a")})["digest"], sha(b"a"))
        for metadata in ({}, {"containerimage.digest": "latest"}, {"containerimage.digest": "sha256:" + "0" * 64}):
            with self.subTest(metadata=metadata), self.assertRaises(ValueError):
                ot.leg_digest("i", "linux/amd64", metadata)


class CollectTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        doc = digests_doc()
        for kind, key in (("image", "images"), ("chart", "charts")):
            for entry in doc[key]:
                (self.dir / f"{entry['name']}.{kind}.json").write_text(json.dumps(entry), "utf-8")

    def test_every_declared_image_and_chart_is_collected(self) -> None:
        doc = ot.collect_digests(self.dir, VERSION)
        self.assertEqual([e["name"] for e in doc["images"]], ["grdr-node-sensor", "grdr-server"])
        self.assertEqual(len(doc["charts"]), 2)
        self.assertEqual(ot.image_digests(self.dir)["grdr-server"], sha(b"grdr-server"))

    def test_a_missing_image_or_chart_record_stops_the_release(self) -> None:
        (self.dir / "grdr-node-sensor.chart.json").unlink()
        with self.assertRaisesRegex(ValueError, "no chart record"):
            ot.collect_digests(self.dir, VERSION)
        (self.dir / "grdr-server.image.json").unlink()
        with self.assertRaisesRegex(ValueError, "no image record"):
            ot.image_digests(self.dir)

    def test_a_record_of_the_wrong_kind_or_with_a_bad_digest_is_refused(self) -> None:
        path = self.dir / "grdr-server.image.json"
        record = json.loads(path.read_text("utf-8"))
        for change in ({"kind": "chart"}, {"digest": "sha256:abc"}, {"size_bytes": 0}):
            path.write_text(json.dumps({**record, **change}), "utf-8")
            with self.subTest(change=change), self.assertRaises(ValueError):
                ot.collect_digests(self.dir, VERSION)

    def test_the_stamp_command_reads_the_image_records_and_takes_a_registry(self) -> None:
        digests = ot.image_digests(self.dir)
        self.assertEqual(set(digests), {"grdr-server", "grdr-node-sensor"})
        parsed = rt._build_parser().parse_args(
            ["stamp-chart-digests", "--records-dir", str(self.dir), "--image-registry", NAMESPACE]
        )
        self.assertEqual(parsed.image_registry, NAMESPACE)


class ManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.dist = self.dir / "dist"
        self.dist.mkdir()
        (self.dist / f"grdr-{VERSION}-x86_64-unknown-linux-musl.cdx.json").write_text("{}", "utf-8")
        self.doc = digests_doc()
        self.digests_path = self.dir / "oci-digests.json"
        self.digests_path.write_text(json.dumps(self.doc), "utf-8")

    def collect(self) -> list[dict]:
        return mt.collect_release_artefacts(
            self.dist, VERSION, "416rehman/Guardrails", oci_digests=ot.load_digests(self.digests_path)
        )

    def test_images_and_charts_become_registry_artefacts_with_their_digests(self) -> None:
        by_name = {a["name"]: a for a in self.collect()}
        server = by_name["grdr-server"]
        self.assertEqual(server["kind"], "container-image")
        self.assertEqual(server["oci_digest"], sha(b"grdr-server"))
        self.assertEqual(server["uri"], f"ghcr.io/me/grdr-server@{sha(b'grdr-server')}")
        self.assertEqual((server["os"], server["arch"], server["binaries_target"]), ("linux", "multi", False))
        chart = by_name["charts/grdr-node-sensor"]
        self.assertEqual(chart["kind"], "helm-chart")
        self.assertEqual(chart["uri"], f"ghcr.io/me/charts/grdr-node-sensor@{chart['oci_digest']}")
        self.assertNotIn("sigstore_bundle", server)

    def test_a_collection_without_digests_lists_no_registry_artefacts(self) -> None:
        items = mt.collect_release_artefacts(self.dist, VERSION, "416rehman/Guardrails")
        self.assertEqual({a["kind"] for a in items}, {"sbom"})

    def test_the_manifest_records_every_digest_and_validates_against_the_schema(self) -> None:
        artefacts = self.collect()
        manifest = mt.build_release_manifest(
            VERSION, "1" * 40, "stable", artefacts, component_digests=ot.component_digests(self.doc)
        )
        _assert_matches_schema(manifest, SCHEMA)
        for name in ("grdr-server", "grdr-node-sensor"):
            self.assertEqual(manifest["components"][name]["oci_digest"], sha(name.encode()))
        listed = {a["oci_digest"] for a in manifest["artefacts"] if "oci_digest" in a}
        self.assertEqual(len(listed), 4)

    def test_a_registry_artefact_does_not_make_the_release_unsigned(self) -> None:
        sbom = self.collect()[0]
        sbom["sigstore_bundle"] = f"{sbom['name']}.sigstore.json"
        manifest = mt.build_release_manifest(VERSION, "1" * 40, "stable", [sbom, *self.collect()[1:]])
        self.assertTrue(manifest["components"]["grdr-bundle"]["signed"])

    def test_the_build_manifest_command_takes_the_digests_file(self) -> None:
        artefacts_path = self.dir / "artefacts.json"
        artefacts_path.write_text(json.dumps(self.collect()), "utf-8")
        argv = [
            "build-manifest", "--version", VERSION, "--commit", "1" * 40, "--artefacts-json", str(artefacts_path),
            "--out-manifest", str(self.dir / "m.json"), "--out-upgrade-path", str(self.dir / "u.json"),
            "--oci-digests", str(self.digests_path),
        ]
        _run_cli(argv)
        manifest = json.loads((self.dir / "m.json").read_text("utf-8"))
        self.assertEqual(manifest["components"]["grdr-server"]["oci_digest"], sha(b"grdr-server"))
        _run_cli([*argv, "--component-digest", f"grdr-server={sha(b'x')}"], expect=ValueError)

    def test_the_bundle_check_trusts_registry_artefacts_only_when_they_name_their_digest(self) -> None:
        artefacts = self.collect()
        manifest = mt.build_release_manifest(VERSION, "1" * 40, "stable", artefacts)
        bundle = self.dir / "bundle"
        bundle.mkdir()
        sbom = self.dist / artefacts[0]["name"]
        (self.dist / f"{sbom.name}.sigstore.json").write_text("{}", "utf-8")
        manifest["artefacts"][0]["sha256"] = hashlib.sha256(sbom.read_bytes()).hexdigest()
        manifest["artefacts"][0]["sigstore_bundle"] = f"{sbom.name}.sigstore.json"
        for name in ("release-manifest.json", "upgrade-path.json", "support-matrix.json"):
            (bundle / name).write_text("{}", "utf-8")
            (bundle / f"{name}.sigstore.json").write_text("{}", "utf-8")
        manifest_path = bundle / "release-manifest.json"
        manifest_path.write_text(json.dumps(manifest), "utf-8")
        at.check_release_bundle_completeness(manifest_path, self.dist, bundle)
        manifest["artefacts"][1]["uri"] = "ghcr.io/me/grdr-server@sha256:" + "f" * 64
        manifest_path.write_text(json.dumps(manifest), "utf-8")
        with self.assertRaisesRegex(ValueError, "does not name its own digest"):
            at.check_release_bundle_completeness(manifest_path, self.dist, bundle)


class ComposeTests(unittest.TestCase):
    def test_every_build_block_becomes_the_digest_of_its_image(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            written = oc.render_release_compose(digests_doc(), Path(tmp), VERSION)
            names = sorted(p.name for p in written)
            self.assertEqual(names, [f"grdr-{VERSION}-embedded.compose.yml", f"grdr-{VERSION}-ha.compose.yml"])
            ref = f"ghcr.io/me/grdr-server@{sha(b'grdr-server')}"
            for path in written:
                text = path.read_text("utf-8")
                self.assertNotRegex(text, r"(?m)^\s+build:")
                self.assertNotRegex(text, r"grdr-server:(?:embedded|ha)-local")
                self.assertNotIn("Containerfile", text)
                self.assertIn(f"image: ${{GRDR_SERVER_IMAGE:-{ref}}}", text)
            ha = (Path(tmp) / f"grdr-{VERSION}-ha.compose.yml").read_text("utf-8")
            self.assertEqual(ha.count(ref), 2)
            self.assertIn("docker.io/library/postgres:18-alpine@sha256:", ha)

    def test_the_rendered_files_classify_as_compose_artefacts(self) -> None:
        cfg = ot.load_components_config(ROOT)
        classified = rt.classify_artefact_name(f"grdr-{VERSION}-embedded.compose.yml", VERSION, components_cfg=cfg)
        self.assertEqual(classified, ("compose-file", "any", "noarch"))

    def test_a_build_block_with_no_published_image_is_refused(self) -> None:
        text = "services:\n  a:\n    build:\n      dockerfile: deploy/docker/Other\n    image: x\n"
        with self.assertRaisesRegex(ValueError, "no published image"):
            oc.render_compose(text, {"deploy/docker/Containerfile.server": "r@sha256:1"}, VERSION)

    def test_a_build_block_with_no_image_line_is_refused(self) -> None:
        text = "services:\n  a:\n    build:\n      dockerfile: f\n  b:\n    image: y\n"
        with self.assertRaisesRegex(ValueError, "no image line"):
            oc.render_compose(text, {"f": "r@sha256:1"}, VERSION)

    def test_an_image_line_without_an_override_variable_is_set_literally(self) -> None:
        text = "services:\n  a:\n    build:\n      dockerfile: f\n    image: local:tag\n"
        self.assertIn("    image: r@sha256:1\n", oc.render_compose(text, {"f": "r@sha256:1"}, VERSION))


class HelmInstallTests(unittest.TestCase):
    def test_the_pin_names_a_digest_for_each_supported_architecture(self) -> None:
        pin = ht.helm_pin(ROOT)
        self.assertRegex(pin["version"], r"^v3\.")
        self.assertEqual(set(pin["sha256"]), {"linux-amd64", "linux-arm64"})
        for digest in pin["sha256"].values():
            self.assertRegex(digest, r"^[0-9a-f]{64}$")

    def test_an_archive_that_does_not_match_its_pinned_digest_is_refused(self) -> None:
        pin = ht.helm_pin(ROOT)
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b"not helm"
        with tempfile.TemporaryDirectory() as tmp, mock.patch("urllib.request.urlopen", return_value=response):
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                ht.install_helm_verified(pin["version"], Path(tmp), ROOT, arch="x86_64")
            self.assertFalse((Path(tmp) / "helm").exists())

    def test_an_unpinned_version_or_architecture_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "not the pinned version"):
            ht.install_helm_verified("v0.0.1", Path("unused"), ROOT, arch="x86_64")
        with self.assertRaisesRegex(ValueError, "no pinned SHA-256"):
            ht.install_helm_verified(ht.helm_pin(ROOT)["version"], Path("unused"), ROOT, arch="riscv64")


class WorkflowTests(unittest.TestCase):
    """The jobs that publish read every registry, image and path from the release files."""

    JOBS = ("oci-build", "server-images", "helm-oci")
    WRITERS = re.compile(
        r"docker login|helm registry login|helm push|cosign sign |cosign attest|imagetools create|push-to-registry|push=\$PUBLISH"
    )

    def setUp(self) -> None:
        text = (ROOT / ".github/workflows/release.yml").read_text("utf-8")
        self.jobs = {job: self.job_text(text, job) for job in self.JOBS}

    @staticmethod
    def job_text(text: str, job: str) -> str:
        match = re.search(rf"^  {job}:\n(.*?)(?=^  [a-z0-9-]+:\n)", text, re.MULTILINE | re.DOTALL)
        assert match, job
        return match.group(1)

    def test_no_registry_owner_or_image_name_is_written_in_the_publishing_jobs(self) -> None:
        dist = ot.load_dist_contract(ROOT)
        literals = [
            dist["registries"]["container"],
            dist["registries"]["helm_oci"],
            dist["signing"]["workflow_repository"],
        ]
        for image in ot.load_images(ot.load_components_config(ROOT), ROOT):
            literals += [image.name, image.containerfile, *image.packages]
        for job, text in self.jobs.items():
            for literal in literals:
                self.assertNotIn(literal, text, f"{literal!r} written in {job}")

    def test_every_registry_write_is_gated_on_the_publish_decision(self) -> None:
        for job, text in self.jobs.items():
            for step in re.split(r"\n      - ", text):
                if self.WRITERS.search(step):
                    gate = re.search(r"^\s+if: (.*)$", step, re.MULTILINE)
                    if gate is None and "push=$PUBLISH" in step:
                        continue
                    self.assertIsNotNone(gate, f"{job}: ungated registry write: {step[:80]!r}")
                    self.assertIn("publish_oci == 'true'", gate.group(1), f"{job}: {step[:80]!r}")

    def test_helm_is_installed_from_the_pin_and_never_skipped(self) -> None:
        self.assertIn("install-helm", self.jobs["helm-oci"])
        self.assertIn("tool: helm", self.jobs["helm-oci"])
        text = (ROOT / ".github/workflows/release.yml").read_text("utf-8")
        self.assertNotIn("command -v helm", text)

    def test_the_build_matrix_comes_from_the_plan(self) -> None:
        self.assertIn("fromJSON(needs.verify-tags.outputs.oci_plan).build_matrix", self.jobs["oci-build"])
        self.assertIn("fromJSON(needs.verify-tags.outputs.oci_plan).image_matrix", self.jobs["server-images"])


def _run_cli(argv: list[str], expect: type[Exception] | None = None) -> str:
    import contextlib
    import io

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        if expect is not None:
            with unittest.TestCase().assertRaises(expect):
                rt.main(argv)
        else:
            rc = rt.main(argv)
            assert rc == 0, rc
    return out.getvalue()


if __name__ == "__main__":
    unittest.main()
