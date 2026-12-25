# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Tests for stamping release image digests into Helm chart values."""

from __future__ import annotations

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

    def test_crlf_line_endings_and_comments_are_preserved(self) -> None:
        text = 'image:\r\n  digest: "" # pinned\r\n'
        stamped = ch.stamp_values_text(text, SERVER_DIGEST)
        self.assertEqual(stamped, f'image:\r\n  digest: "{SERVER_DIGEST}" # pinned\r\n')

    def test_invalid_digest_passed_directly_is_refused(self) -> None:
        for bad in (SERVER_DIGEST + "\n", ch.ZERO_DIGEST, "latest", 123):
            with self.subTest(digest=bad), self.assertRaises(ValueError):
                ch.stamp_values_text('image:\n  digest: ""\n', bad)  # type: ignore[arg-type]


class StampRegistryTextTests(unittest.TestCase):
    def test_replaces_only_the_global_image_registry(self) -> None:
        text = 'other:\n  imageRegistry: "keep"\nglobal:\n  imageRegistry: "ghcr.io/a" # home\n  other: 1\n'
        self.assertEqual(
            ch.stamp_registry_text(text, "ghcr.io/me/grdr-test"),
            'other:\n  imageRegistry: "keep"\nglobal:\n  imageRegistry: "ghcr.io/me/grdr-test" # home\n  other: 1\n',
        )

    def test_a_values_file_without_a_global_image_registry_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "global.imageRegistry"):
            ch.stamp_registry_text('image:\n  digest: ""\n', "ghcr.io/a")

    def test_a_registry_that_could_break_out_of_the_value_is_refused(self) -> None:
        for bad in ('ghcr.io/a"\nx: y', "GHCR.io/a", "ghcr.io/a b", "", "https://ghcr.io/a"):
            with self.subTest(registry=bad), self.assertRaises(ValueError):
                ch.stamp_registry_text('global:\n  imageRegistry: "x"\n', bad)


class ComponentDigestTests(unittest.TestCase):
    def test_reads_the_component_digest(self) -> None:
        self.assertEqual(ch.component_digest({"grdr-server": SERVER_DIGEST}, "grdr-server"), SERVER_DIGEST)

    def test_missing_malformed_or_zero_digests_are_refused(self) -> None:
        for digests in (
            {},
            {"grdr-server": "sha256:abc"},
            {"grdr-server": SERVER_DIGEST + "\n"},
            {"grdr-server": ch.ZERO_DIGEST},
            {"grdr-server": SERVER_DIGEST.upper()},
            {"grdr-server": None},
        ):
            with self.subTest(digests=digests), self.assertRaises(ValueError):
                ch.component_digest(digests, "grdr-server")  # type: ignore[arg-type]

    def test_chart_targets_rejects_bad_types_and_duplicate_paths(self) -> None:
        for cfg in (
            [],
            {"charts": "bad"},
            {"charts": ["bad"]},
            {"charts": [{"path": "deploy/helm/a", "component": 123}]},
            {"charts": [{"path": "deploy/helm/a", "component": "a"}, {"path": "deploy/helm/a", "component": "b"}]},
        ):
            with self.subTest(cfg=cfg), self.assertRaises(ValueError):
                ch.chart_targets(cfg)  # type: ignore[arg-type]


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

    def test_both_charts_are_stamped_with_their_image_digest(self) -> None:
        stamped = ch.stamp_chart_digests({"grdr-server": SERVER_DIGEST, "grdr-node-sensor": SENSOR_DIGEST}, root=self.root)
        self.assertEqual(len(stamped), 2)
        server = (self.root / "deploy/helm/grdr-server/values.yaml").read_text("utf-8")
        sensor = (self.root / "deploy/helm/grdr-node-sensor/values.yaml").read_text("utf-8")
        self.assertIn(f'digest: "{SERVER_DIGEST}"', server)
        self.assertIn(f'digest: "{SENSOR_DIGEST}"', sensor)
        self.assertIn('imageRegistry: "ghcr.io/416rehman"', server)

    def test_an_image_registry_is_stamped_into_both_charts(self) -> None:
        ch.stamp_chart_digests(
            {"grdr-server": SERVER_DIGEST, "grdr-node-sensor": SENSOR_DIGEST}, "ghcr.io/me/grdr-test", self.root
        )
        for chart in ("grdr-server", "grdr-node-sensor"):
            text = (self.root / "deploy/helm" / chart / "values.yaml").read_text("utf-8")
            self.assertIn('imageRegistry: "ghcr.io/me/grdr-test"', text)

    def test_a_missing_chart_digest_changes_neither_chart(self) -> None:
        before = {
            chart: (self.root / "deploy/helm" / chart / "values.yaml").read_text("utf-8")
            for chart in ("grdr-server", "grdr-node-sensor")
        }
        with self.assertRaises(ValueError):
            ch.stamp_chart_digests({"grdr-server": SERVER_DIGEST}, root=self.root)
        for chart, text in before.items():
            self.assertEqual((self.root / "deploy/helm" / chart / "values.yaml").read_text("utf-8"), text)

    def test_chart_path_outside_deploy_helm_is_refused(self) -> None:
        (self.root / "deploy/release/components.toml").write_text(
            'schema = "grdr.release-components.v1alpha1"\n[[charts]]\npath = "deploy/airgap"\ncomponent = "grdr-server"\n',
            "utf-8",
        )
        (self.root / "deploy/airgap").mkdir(parents=True)
        (self.root / "deploy/airgap/values.yaml").write_text('image:\n  digest: ""\n', "utf-8")
        with self.assertRaisesRegex(ValueError, "deploy/helm/"):
            ch.stamp_chart_digests({"grdr-server": SERVER_DIGEST}, root=self.root)

    def test_duplicate_aliased_chart_path_is_refused(self) -> None:
        (self.root / "deploy/release/components.toml").write_text(
            'schema = "grdr.release-components.v1alpha1"\n'
            '[[charts]]\npath = "deploy/helm/grdr-server"\ncomponent = "grdr-server"\n'
            '[[charts]]\npath = "deploy/helm/./grdr-server"\ncomponent = "grdr-server"\n',
            "utf-8",
        )
        with self.assertRaisesRegex(ValueError, "duplicate values path"):
            ch.stamp_chart_digests({"grdr-server": SERVER_DIGEST}, root=self.root)

    def test_the_release_cli_has_the_stamp_command(self) -> None:
        parsed = rt._build_parser().parse_args(["stamp-chart-digests", "--records-dir", "records"])
        self.assertEqual(parsed.cmd, "stamp-chart-digests")
        manifest_args = rt._build_parser().parse_args([
            "build-manifest",
            "--version", "1.0.0",
            "--commit", "a" * 40,
            "--artefacts-json", "a.json",
            "--out-manifest", "m.json",
            "--out-upgrade-path", "u.json",
            "--component-digest", f"grdr-server={SERVER_DIGEST}",
        ])
        self.assertEqual(manifest_args.component_digest, [f"grdr-server={SERVER_DIGEST}"])

    def test_the_repository_declares_both_charts_with_stampable_values(self) -> None:
        targets = ch.chart_targets(rt.load_components_config(ROOT))
        self.assertEqual({t.component for t in targets}, {"grdr-server", "grdr-node-sensor"})
        for target in targets:
            text = (ROOT / target.path / "values.yaml").read_text("utf-8")
            self.assertIn(f'digest: "{SERVER_DIGEST}"', ch.stamp_values_text(text, SERVER_DIGEST))


if __name__ == "__main__":
    unittest.main()
