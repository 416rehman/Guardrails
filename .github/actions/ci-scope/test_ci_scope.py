# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
"""Unit tests for ci_scope.py."""

import contextlib
import io
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import ci_scope


def run_cli(*args: str) -> tuple[int, dict[str, str], str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = ci_scope.main(list(args))
    parsed = {}
    for line in out.getvalue().splitlines():
        key, value = line.split("=", 1)
        parsed[key] = value
    return code, parsed, err.getvalue()


class CiScopeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.closures = ci_scope.load_job_closures(ROOT)

    def classify(self, paths: list[str]) -> dict[str, bool]:
        return ci_scope.classify_paths(paths, ROOT, closures=self.closures)

    def active(self, paths: list[str]) -> set[str]:
        toggles = self.classify(paths)
        return {key for key in ci_scope.VERIFY_OUTPUTS if toggles[key]}

    def test_pure_docs_and_dev_meta_skip_all_heavy_jobs(self):
        for path in (
            "README.md",
            "docs/design/00-decisions.md",
            "resources/docs/content/docs/index.mdx",
            "dev-docs/notes.md",
            "crates/grdr-core/README.md",
            "web/README.md",
            "desktop/grdr-desktop/README.md",
            ".claude/skills/foo/SKILL.md",
            ".agents/hooks.json",
            "scripts/dev/build-pool.mjs",
            ".github/CODEOWNERS",
            ".github/ISSUE_TEMPLATE/bug.yml",
            "LICENSE",
            "contracts/interface/docs-rules.json",
        ):
            with self.subTest(path=path):
                result = self.classify([path])
                self.assertEqual(self.active([path]), set())
                self.assertFalse(result["fuzz"])

    def test_web_only_runs_only_qa_e2e(self):
        for path in (
            "web/apps/console/src/App.tsx",
            "web/pnpm-lock.yaml",
            "web/e2e/smoke.spec.ts",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.active([path]), {"qa_e2e"})
                self.assertFalse(self.classify([path])["fuzz"])

    def test_web_manifest_and_enum_tables_include_extra_checks(self):
        self.assertEqual(self.active(["web/package.json"]), {"qa_e2e", "tools"})
        self.assertEqual(self.active(["web/pnpm-workspace.yaml"]), {"qa_e2e", "tools"})
        self.assertEqual(self.active(["web/packages/api/src/enum_tables.ts"]), {"qa_e2e", "rust"})

    def test_non_verify_github_actions_and_workflows_skip_heavy_rust_jobs(self):
        self.assertEqual(self.active([".github/workflows/docs-site.yml"]), {"tools"})
        self.assertFalse(self.classify([".github/workflows/docs-site.yml"])["fuzz"])
        self.assertEqual(self.active([".github/actions/install-tool/install_tool.py"]), {"tools", "proto"})
        self.assertEqual(self.active([".github/actions/pins/read_pins.py"]), {"tools", "proto"})
        self.assertEqual(self.active([".github/workflows/fuzz.yml"]), {"tools"})
        self.assertTrue(self.classify([".github/workflows/fuzz.yml"])["fuzz"])

    def test_global_and_unknown_paths_fail_safe(self):
        for path in (
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            "security/deny.toml",
            "security/supply-chain/config.toml",
            ".github/actions/ci-scope/ci_scope.py",
            ".github/actions/tree-paths/action.yml",
            "unexpected-root-file.xyz",
            "new-top-dir/file.bin",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.active([path]), set(ci_scope.VERIFY_OUTPUTS))
                self.assertTrue(self.classify([path])["fuzz"])
        self.assertEqual(self.active([".github/workflows/verify.yml"]), set(ci_scope.VERIFY_OUTPUTS))
        self.assertEqual(self.active(["contracts/architecture.toml"]), set(ci_scope.VERIFY_OUTPUTS))

    def test_scoped_crates_and_transitive_dependencies(self):
        self.assertEqual(self.active(["programs/grdr-hook/src/main.rs"]), {"rust"})
        self.assertFalse(self.classify(["programs/grdr-hook/src/main.rs"])["fuzz"])

        self.assertEqual(self.active(["programs/grdr-keys-pkcs11/src/lib.rs"]), {"rust", "pkcs11"})
        self.assertFalse(self.classify(["programs/grdr-keys-pkcs11/src/lib.rs"])["fuzz"])

        self.assertEqual(self.active(["crates/grdr-rel-postgres/src/outbox.rs"]), {"rust", "postgres", "qa_e2e"})
        self.assertFalse(self.classify(["crates/grdr-rel-postgres/src/outbox.rs"])["fuzz"])

        self.assertEqual(self.active(["crates/grdr-lake/src/lib.rs"]), {"rust", "postgres", "qa_e2e"})
        self.assertEqual(self.active(["desktop/grdr-desktop/src/main.rs"]), {"desktop"})
        self.assertEqual(self.active(["platform/windows/grdr-driver/src/lib.rs"]), {"windows_driver"})
        self.assertEqual(
            self.active(["crates/grdr-windows-wire/src/lib.rs"]),
            {"rust", "postgres", "windows_driver"},
        )
        self.assertTrue(self.classify(["crates/grdr-windows-wire/src/lib.rs"])["fuzz"])
        self.assertEqual(
            self.active(["programs/grdr-hook/Cargo.toml"]),
            {"rust", "deny", "vet_unsafe", "tools"},
        )

    def test_proto_fuzz_and_cross_dir_includes(self):
        proto_hits = self.active(["contracts/proto/grdr/v1/event.proto"])
        self.assertTrue({"rust", "proto", "pkcs11", "postgres", "desktop", "vet_unsafe", "qa_e2e"}.issubset(proto_hits))
        self.assertTrue(self.classify(["contracts/proto/grdr/v1/event.proto"])["fuzz"])

        self.assertEqual(self.active(["scripts/dev/proto-gate.mjs"]), {"proto"})
        self.assertEqual(self.active(["deploy/compose/ha.yml"]), {"postgres"})
        self.assertEqual(self.active(["deploy/qa/run-airgap-s31.sh"]), {"rust"})
        self.assertEqual(self.active(["deploy/qa/airgap-s31-netns.sh"]), {"rust"})
        self.assertEqual(self.active(["scripts/postgres-live.mjs"]), {"postgres"})
        self.assertEqual(self.active(["deploy/airgap/README.md"]), {"rust", "postgres"})
        self.assertEqual(self.active(["sdk/conformance/rest-gitops-vectors.json"]), {"rust", "postgres", "qa_e2e"})
        self.assertIn("rust", self.active(["bpf/grdr-sensor-linux-bpf/src/hooks_inventory.rs"]))
        self.assertTrue(self.classify(["bpf/grdr-sensor-linux-bpf/src/hooks_inventory.rs"])["fuzz"])
        self.assertEqual(self.active(["fuzz/fuzz_targets/fuzz_wire_frame.rs"]), set())
        self.assertTrue(self.classify(["fuzz/fuzz_targets/fuzz_wire_frame.rs"])["fuzz"])
        self.assertEqual(self.active(["fuzz/Cargo.toml"]), {"deny", "tools"})
        self.assertTrue(self.classify(["fuzz/Cargo.toml"])["fuzz"])
        self.assertEqual(self.active([".clusterfuzzlite/build.sh"]), set())
        self.assertTrue(self.classify([".clusterfuzzlite/build.sh"])["fuzz"])

    def test_cli_non_pr_events_always_return_true(self):
        for event in ("push", "schedule", "workflow_dispatch"):
            with self.subTest(event=event):
                code, verify_out, _ = run_cli("--mode", "verify", "--event", event)
                self.assertEqual(code, 0)
                self.assertEqual(verify_out, {key: "true" for key in ci_scope.VERIFY_OUTPUTS})
                code, fuzz_out, _ = run_cli("--mode", "fuzz", "--event", event)
                self.assertEqual(code, 0)
                self.assertEqual(fuzz_out, {"run_fuzz": "true"})

    def test_cli_invalid_diff_exits_two_fail_closed(self):
        code, verify_out, err = run_cli("--mode", "verify", "--diff", "not-a-sha", "also-bad")
        self.assertEqual(code, 2)
        self.assertEqual(verify_out, {})
        self.assertIn("ci_scope:", err)

    def test_cli_diff_mode_on_temp_repo_and_empty_diff_fail_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True)
            (repo / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/*"]\n', encoding="utf-8")
            (repo / "crates" / "grdr-demo").mkdir(parents=True)
            (repo / "crates" / "grdr-demo" / "Cargo.toml").write_text(
                '[package]\nname = "grdr-demo"\nversion = "0.1.0"\n', encoding="utf-8"
            )
            (repo / "README.md").write_text("hi\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
            base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

            code, empty_out, _ = run_cli("--mode", "verify", "--root", str(repo), "--diff", base, base)
            self.assertEqual(code, 0)
            self.assertEqual(empty_out, {key: "true" for key in ci_scope.VERIFY_OUTPUTS})

            (repo / "README.md").write_text("updated\n", encoding="utf-8")
            subprocess.run(["git", "commit", "-am", "docs"], cwd=repo, check=True, capture_output=True)
            docs_head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
            code, docs_out, _ = run_cli("--mode", "verify", "--root", str(repo), "--diff", base, docs_head)
            self.assertEqual(code, 0)
            self.assertEqual(docs_out, {key: "false" for key in ci_scope.VERIFY_OUTPUTS})
            code, fuzz_out, _ = run_cli("--mode", "fuzz", "--root", str(repo), "--diff", base, docs_head)
            self.assertEqual(code, 0)
            self.assertEqual(fuzz_out, {"run_fuzz": "false"})

    def test_unknown_crate_under_crates_fails_safe_for_job_closures(self):
        hits = self.active(["crates/grdr-removed/src/lib.rs"])
        for expected in ("rust", "pkcs11", "postgres", "desktop", "windows_driver", "vet_unsafe", "qa_e2e"):
            self.assertIn(expected, hits)
        self.assertTrue(self.classify(["crates/grdr-removed/src/lib.rs"])["fuzz"])


if __name__ == "__main__":
    unittest.main()
