# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
"""The server chart installs from its defaults plus one Secret, and the old secret values are gone."""

import atexit
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "deploy/release"))
import chart_tools  # noqa: E402
import manifest_tools  # noqa: E402

SERVER = "deploy/helm/grdr-server"
SENSOR = "deploy/helm/grdr-node-sensor"
DIGEST = "sha256:" + "1" * 64
CONSOLE_ORIGIN = "https://grdr.example.invalid"
HELM = shutil.which("helm")
HOSTNAME_AND_TLS = [
    "--set", f"publicUrl={CONSOLE_ORIGIN}",
    "--set", "secrets.tlsExistingSecret=console-tls",
    "--set", "operator.tlsExistingSecret=operator-tls",
]
MINIMAL_INSTALL = ["--set", "existingSecret=grdr", *HOSTNAME_AND_TLS]
OPERATOR_INGRESS = [
    "--set", "operator.ingress.enabled=true",
    "--set", "operator.ingress.host=ops.grdr.example.invalid",
    "--set", "operator.ingress.tls.secretName=operator-tls",
    "--set", "operator.ingress.proxyTlsExistingSecret=operator-backend",
]


_RENDERED_ROOT: pathlib.Path | None = None


def rendered_root() -> pathlib.Path:
    """Returns rendered deploy/packaging and deploy/helm templates for this test process."""
    global _RENDERED_ROOT
    override = os.environ.get("GRDR_RENDERED_DIR")
    if override:
        return pathlib.Path(override).resolve()
    if _RENDERED_ROOT is not None:
        return _RENDERED_ROOT
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="grdr-rendered-"))
    atexit.register(shutil.rmtree, tmp, True)
    subprocess.run(
        [
            "cargo", "run", "--locked", "--quiet",
            "-p", "grdr-interface-gen", "--",
            "--render-packaging", str(tmp),
        ],
        cwd=ROOT,
        check=True,
    )
    _RENDERED_ROOT = tmp
    return tmp


def helm(*args: str, cwd: pathlib.Path = ROOT) -> subprocess.CompletedProcess:
    return subprocess.run([HELM, *args], cwd=cwd, capture_output=True, text=True, check=False)


def template(*args: str, chart: pathlib.Path | str = SERVER, cwd: pathlib.Path = ROOT) -> subprocess.CompletedProcess:
    target = chart if isinstance(chart, pathlib.Path) else rendered_root() / chart
    return helm("template", "t", str(target), *args, cwd=cwd)


def container_secret_refs(rendered: str, container_name: str) -> dict[str, tuple[str, str]]:
    marker = f"        - name: {container_name}\n"
    start = rendered.find(marker)
    if start < 0:
        raise AssertionError(f"container {container_name!r} not found in rendered manifest")
    body = rendered[start + len(marker) :]
    next_container = re.search(r"(?m)^        - name: |\n---", body)
    if next_container is not None:
        body = body[: next_container.start()]
    refs = re.findall(r"- name: (GRDR_\w+)\n\s+valueFrom:\n\s+secretKeyRef:\n\s+name: (\S+)\n\s+key: (\S+)", body)
    return {env: (name, key) for env, name, key in refs}


@unittest.skipIf(HELM is None, "helm CLI not available")
class ServerChartInstallTests(unittest.TestCase):
    def test_both_charts_lint_with_their_default_values(self) -> None:
        for chart in (SERVER, SENSOR):
            with self.subTest(chart=chart):
                result = helm("lint", str(rendered_root() / chart))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_an_unstamped_chart_asks_for_the_release_digest(self) -> None:
        for chart, extra in ((SERVER, MINIMAL_INSTALL), (SENSOR, [])):
            with self.subTest(chart=chart):
                result = template(*extra, chart=chart)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("image.digest is not set", result.stderr)

    def test_a_stamped_chart_renders_without_any_digest_value(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest = root / "release-manifest.json"
            sensor_digest = "sha256:" + "2" * 64
            manifest_doc = manifest_tools.build_release_manifest(
                "1.0.0",
                "a" * 40,
                "stable",
                [
                    {
                        "name": "grdr-server-1.0.0-linux-x86_64",
                        "kind": "server-binary",
                        "os": "linux",
                        "arch": "x86_64",
                        "uri": "https://example.invalid/grdr-server",
                        "sha256": "3" * 64,
                        "size_bytes": 1,
                        "platform_signature_present": False,
                    }
                ],
                component_digests={"grdr-server": DIGEST, "grdr-node-sensor": sensor_digest},
            )
            manifest.write_text(json.dumps(manifest_doc), "utf-8")
            (root / "deploy/release").mkdir(parents=True)
            shutil.copy(ROOT / "deploy/release/components.toml", root / "deploy/release/components.toml")
            for chart in (SERVER, SENSOR):
                shutil.copytree(rendered_root() / chart, root / chart)
            chart_tools.stamp_chart_digests(manifest, root)
            for chart, digest in ((SERVER, DIGEST), (SENSOR, sensor_digest)):
                with self.subTest(chart=chart):
                    self.assertEqual(helm("lint", str(root / chart)).returncode, 0)
                    extra = ["--set", "profile=embedded", *MINIMAL_INSTALL] if chart == SERVER else []
                    result = template(*extra, chart=root / chart)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(f"@{digest}", result.stdout)

    def test_malformed_image_digest_is_refused_without_schema_validation(self) -> None:
        for chart, extra in ((SERVER, MINIMAL_INSTALL), (SENSOR, [])):
            with self.subTest(chart=chart):
                result = template("--skip-schema-validation", "--set", "image.digest=latest", *extra, chart=chart)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("sha256:<64 hex>", result.stderr)

    def test_one_secret_carries_every_credential_the_server_reads(self) -> None:
        result = template("--set", f"image.digest={DIGEST}", *MINIMAL_INSTALL)
        self.assertEqual(result.returncode, 0, result.stderr)
        refs = container_secret_refs(result.stdout, "grdr-server")
        self.assertEqual(refs["GRDR_API_TOKEN"], ("grdr", "api-token"))
        self.assertEqual(refs["GRDR_ENROLL_TOKEN"], ("grdr", "enroll-token"))
        self.assertEqual(refs["GRDR_OPERATOR_TOKEN"], ("grdr", "operator-token"))

    def test_the_operator_token_is_only_asked_for_while_the_operator_plane_is_on(self) -> None:
        result = template("--set", f"image.digest={DIGEST}", *MINIMAL_INSTALL, "--set", "operator.enabled=false")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("GRDR_OPERATOR_TOKEN", result.stdout)
        self.assertIn("GRDR_ENROLL_TOKEN", result.stdout)

    def test_a_missing_secret_name_stops_the_render_with_the_keys_it_needs(self) -> None:
        result = template("--set", f"image.digest={DIGEST}", *HOSTNAME_AND_TLS)
        self.assertNotEqual(result.returncode, 0)
        for expected in ("existingSecret", "api-token", "enroll-token", "operator-token"):
            self.assertIn(expected, result.stderr)

    def test_the_removed_secret_values_are_refused(self) -> None:
        for removed in ("secrets.bootstrapExistingSecret=x", "operator.existingSecret=x"):
            with self.subTest(removed=removed):
                result = template("--set", f"image.digest={DIGEST}", *MINIMAL_INSTALL, "--set", removed)
                self.assertNotEqual(result.returncode, 0)

    def test_the_default_profile_needs_no_database(self) -> None:
        result = template("--set", f"image.digest={DIGEST}", *MINIMAL_INSTALL)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("kind: StatefulSet", result.stdout)
        self.assertNotIn("GRDR_POSTGRES_DSN", result.stdout)

    def test_the_operator_ingress_names_its_sources_or_does_not_render(self) -> None:
        base = ["--set", f"image.digest={DIGEST}", *MINIMAL_INSTALL, *OPERATOR_INGRESS]
        refused = template(*base)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("operator.ingress.allowCidrs or operator.ingress.allowNamespaces", refused.stderr)
        by_cidr = template(*base, "--set", "operator.ingress.allowCidrs[0]=203.0.113.0/24")
        self.assertEqual(by_cidr.returncode, 0, by_cidr.stderr)
        self.assertIn("whitelist-source-range: 203.0.113.0/24", by_cidr.stdout)
        ns_no_mtls = template(*base, "--set", "operator.ingress.allowNamespaces[0]=ingress-nginx")
        self.assertNotEqual(ns_no_mtls.returncode, 0)
        self.assertIn("operator.clientCA.existingSecret", ns_no_mtls.stderr)
        ns_no_netpol = template(
            *base,
            "--set", "operator.ingress.allowNamespaces[0]=ingress-nginx",
            "--set", "operator.clientCA.existingSecret=op-ca",
            "--set", "networkPolicy.enabled=false",
        )
        self.assertNotEqual(ns_no_netpol.returncode, 0)
        self.assertIn("networkPolicy.enabled=true", ns_no_netpol.stderr)
        by_namespace = template(
            *base,
            "--set", "operator.ingress.allowNamespaces[0]=ingress-nginx",
            "--set", "operator.clientCA.existingSecret=op-ca",
        )
        self.assertEqual(by_namespace.returncode, 0, by_namespace.stderr)
        self.assertNotIn("whitelist-source-range", by_namespace.stdout)
        for ann_key in (
            r"nginx\.ingress\.kubernetes\.io/whitelist-source-range",
            r"NGINX\.INGRESS\.KUBERNETES\.IO/Whitelist-Source-Range",
            r"haproxy\.org/allow-list",
        ):
            with self.subTest(annotation=ann_key):
                spoofed = template(
                    *base,
                    "--set", "operator.ingress.allowCidrs[0]=203.0.113.0/24",
                    "--set", f"operator.ingress.annotations.{ann_key}=0.0.0.0/0",
                )
                self.assertNotEqual(spoofed.returncode, 0)
                self.assertIn("must not override source allow-list annotation", spoofed.stderr)

    def test_no_network_range_is_allowed_by_default(self) -> None:
        values = (ROOT / SERVER / "values.yaml").read_text("utf-8")
        self.assertRegex(values, r"(?m)^    allowCidrs: \[\]$")
        self.assertRegex(values, r"(?m)^  allowEgressCidrs: \[\]$")
        for private_range in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"):
            self.assertNotIn(private_range, values)

    def test_a_shared_server_needs_somewhere_to_connect_to(self) -> None:
        base = [
            "--set", f"image.digest={DIGEST}", *MINIMAL_INSTALL,
            "--set", "profile=ha", "--set", "storage.database.existingSecret=db",
        ]
        refused = template(*base)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("networkPolicy.allowEgressNamespaces or networkPolicy.allowEgressCidrs", refused.stderr)
        allowed = template(*base, "--set", "networkPolicy.allowEgressNamespaces[0]=postgres")
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        opted_out = template(*base, "--set", "networkPolicy.enabled=false")
        self.assertEqual(opted_out.returncode, 0, opted_out.stderr)

    def test_the_object_store_directory_stays_outside_the_data_directory(self) -> None:
        base = [
            "--set", f"image.digest={DIGEST}", *MINIMAL_INSTALL,
            "--set", "profile=ha", "--set", "storage.database.existingSecret=db",
            "--set", "networkPolicy.allowEgressNamespaces[0]=postgres",
        ]
        rendered = template(*base)
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        self.assertIn('dir = "/var/lib/grdr-objects"', rendered.stdout)
        overlapping = template(*base, "--set", "storage.objectStore.dir=/var/lib/grdr/objects")
        self.assertNotEqual(overlapping.returncode, 0)
        self.assertIn("isolated outside /var/lib/grdr", overlapping.stderr)


if __name__ == "__main__":
    unittest.main()
