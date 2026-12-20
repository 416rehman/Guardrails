# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Tests for stamping release image digests into Helm chart values."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import chart_tools as ch
import release_tools as rt

ROOT = Path(__file__).resolve().parents[2]
SERVER_DIGEST = "sha256:" + "a" * 64
SENSOR_DIGEST = "sha256:" + "b" * 64


def manifest(**components: dict) -> dict:
    return {"components": components}


class StampValuesTextTests(unittest.TestCase):
    def test_replaces_only_the_image_digest_and_keeps_the_rest(self) -> None:
        text = 'global:\n  digest: "keep"\nimage:\n  repository: "x"\n  digest: ""\n  pullPolicy: "IfNotPresent"\nother:\n  digest: ""\n'
        stamped = ch.stamp_values_text(text, SERVER_DIGEST)
        self.assertEqual(
            stamped,
            f'global:\n  digest: "keep"\nimage:\n  repository: "x"\n  digest: "{SERVER_DIGEST}"\n  pullPolicy: "IfNotPresent"\nother:\n  digest: ""\n',
        )

    def test_restamping_replaces_the_previous_digest(self) -> None:
        once = ch.stamp_values_text('image:\n  digest: ""\n', SERVER_DIGEST)
        twice = ch.stamp_values_text(once, SENSOR_DIGEST)
        self.assertEqual(twice, f'image:\n  digest: "{SENSOR_DIGEST}"\n')

    def test_a_values_file_without_an_image_digest_is_refused(self) -> None:
        for text in ("image:\n  repository: x\n", "other:\n  digest: \"\"\n", "image:\nnext:\n  digest: \"\"\n"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                ch.stamp_values_text(text, SERVER_DIGEST)


class ComponentDigestTests(unittest.TestCase):
    def test_reads_the_component_oci_digest(self) -> None:
        doc = manifest(**{"grdr-server": {"oci_digest": SERVER_DIGEST}})
        self.assertEqual(ch.component_digest(doc, "grdr-server"), SERVER_DIGEST)

    def test_missing_malformed_or_zero_digests_are_refused(self) -> None:
        for doc in (
            manifest(),
            manifest(**{"grdr-server": {}}),
            manifest(**{"grdr-server": {"oci_digest": "sha256:abc"}}),
            manifest(**{"grdr-server": {"oci_digest": ch.ZERO_DIGEST}}),
            manifest(**{"grdr-server": {"oci_digest": SERVER_DIGEST.upper()}}),
        ):
            with self.subTest(doc=doc), self.assertRaises(ValueError):
                ch.component_digest(doc, "grdr-server")


class StampChartDigestsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "deploy/release").mkdir(parents=True)
        shutil.copy(ROOT / "deploy/release/components.toml", self.root / "deploy/release/components.toml")
        for chart in ("grdr-server", "grdr-node-sensor"):
            target = self.root / "deploy/helm" / chart
            target.mkdir(parents=True)
            shutil.copy(ROOT / "deploy/helm" / chart / "values.yaml", target / "values.yaml")

    def write_manifest(self, doc: dict) -> Path:
        path = self.root / "release-manifest.json"
        path.write_text(json.dumps(doc), "utf-8")
        return path

    def test_both_charts_are_stamped_from_the_manifest(self) -> None:
        path = self.write_manifest(
            manifest(
                **{
                    "grdr-server": {"oci_digest": SERVER_DIGEST},
                    "grdr-node-sensor": {"oci_digest": SENSOR_DIGEST},
                }
            )
        )
        stamped = ch.stamp_chart_digests(path, self.root)
        self.assertEqual(len(stamped), 2)
        server = (self.root / "deploy/helm/grdr-server/values.yaml").read_text("utf-8")
        sensor = (self.root / "deploy/helm/grdr-node-sensor/values.yaml").read_text("utf-8")
        self.assertIn(f'digest: "{SERVER_DIGEST}"', server)
        self.assertIn(f'digest: "{SENSOR_DIGEST}"', sensor)

    def test_a_manifest_missing_one_chart_digest_changes_neither_chart(self) -> None:
        before = {
            chart: (self.root / "deploy/helm" / chart / "values.yaml").read_text("utf-8")
            for chart in ("grdr-server", "grdr-node-sensor")
        }
        path = self.write_manifest(manifest(**{"grdr-server": {"oci_digest": SERVER_DIGEST}}))
        with self.assertRaises(ValueError):
            ch.stamp_chart_digests(path, self.root)
        for chart, text in before.items():
            self.assertEqual((self.root / "deploy/helm" / chart / "values.yaml").read_text("utf-8"), text)

    def test_the_release_cli_has_the_stamp_command(self) -> None:
        parsed = rt._build_parser().parse_args(["stamp-chart-digests", "--manifest", "m.json"])
        self.assertEqual(parsed.cmd, "stamp-chart-digests")

    def test_the_repository_declares_both_charts_with_stampable_values(self) -> None:
        targets = ch.chart_targets(rt.load_components_config(ROOT))
        self.assertEqual({t.component for t in targets}, {"grdr-server", "grdr-node-sensor"})
        for target in targets:
            text = (ROOT / target.path / "values.yaml").read_text("utf-8")
            self.assertIn(f'digest: "{SERVER_DIGEST}"', ch.stamp_values_text(text, SERVER_DIGEST))


if __name__ == "__main__":
    unittest.main()
