# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Unit tests for the MSIX hook latency check."""

from __future__ import annotations

import argparse
import contextlib
import io
from pathlib import Path
import subprocess
import sys
import unittest
import unittest.mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import msix_hook_latency as latency


class PercentileTests(unittest.TestCase):
    def test_nearest_rank(self) -> None:
        samples = [float(n) for n in range(1, 101)]
        self.assertEqual(latency.percentile(samples, 0.50), 50.0)
        self.assertEqual(latency.percentile(samples, 0.99), 99.0)
        self.assertEqual(latency.percentile([7.0], 0.99), 7.0)
        with self.assertRaises(ValueError):
            latency.percentile([], 0.5)


class BudgetTests(unittest.TestCase):
    def test_budgets_are_the_windows_hook_limits(self) -> None:
        budgets = latency.load_budgets()
        self.assertEqual((budgets["p50"], budgets["p99"]), (25.0, 100.0))
        self.assertGreater(budgets["watchdog"], budgets["p99"])

    def test_samples_inside_the_budget_pass(self) -> None:
        budgets = {"p50": 25.0, "p99": 100.0, "watchdog": 2000.0}
        self.assertEqual(latency.check_budgets([10.0] * 98 + [90.0, 99.0], budgets), [])

    def test_a_slow_median_and_a_slow_tail_are_reported_apart(self) -> None:
        budgets = {"p50": 25.0, "p99": 100.0, "watchdog": 2000.0}
        slow_median = latency.check_budgets([30.0] * 100, budgets)
        self.assertEqual(len(slow_median), 1)
        self.assertIn("p50 30.0 ms exceeds the 25 ms budget", slow_median[0])
        self.assertEqual(len(latency.check_budgets([150.0] * 100, budgets)), 2)
        slow_tail = latency.check_budgets([10.0] * 97 + [150.0] * 3, budgets)
        self.assertEqual(len(slow_tail), 1)
        self.assertIn("p99", slow_tail[0])


class AliasTests(unittest.TestCase):
    def test_alias_sits_in_the_per_user_windows_apps_folder(self) -> None:
        path = latency.alias_path("grdr-hook", ".exe", {"LOCALAPPDATA": "C:/Users/ada/AppData/Local"})
        self.assertEqual(path.parts[-3:], ("Microsoft", "WindowsApps", "grdr-hook.exe"))
        with self.assertRaises(ValueError):
            latency.alias_path("grdr-hook", ".exe", {})


class RunTests(unittest.TestCase):
    def _args(self) -> argparse.Namespace:
        return argparse.Namespace(no_install=True, bundle=None, certificate=None)

    def test_a_missing_alias_is_an_error_not_a_pass(self) -> None:
        with unittest.mock.patch.object(latency, "alias_path", return_value=Path("missing-alias.exe")):
            with self.assertRaisesRegex(FileNotFoundError, "did not create the alias"):
                latency.run(self._args())

    def test_run_passes_and_fails_on_the_measured_timings(self) -> None:
        with tempfile_alias() as alias:
            for timings, expected, stream in (([5.0] * 200, 0, "stdout"), ([50.0] * 200, 1, "stderr")):
                out, err = io.StringIO(), io.StringIO()
                with unittest.mock.patch.object(latency, "alias_path", return_value=alias), unittest.mock.patch.object(
                    latency, "time_invocations", return_value=timings
                ), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    self.assertEqual(latency.run(self._args()), expected)
                text = out.getvalue() if stream == "stdout" else err.getvalue()
                self.assertIn("msix-hook-latency", text)

    def test_the_hook_runs_through_the_alias_with_the_contents_arguments(self) -> None:
        calls: list[list[str]] = []

        def fake_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0)

        ticks = iter(range(0, 10_000))
        with unittest.mock.patch.object(latency.subprocess, "run", fake_run):
            timings = latency.time_invocations(
                ["alias.exe", "--agent", "x"], warmup=2, samples=3, timeout_s=1.0, clock=lambda: float(next(ticks)) / 1000.0
            )
        self.assertEqual(len(calls), 5)
        self.assertEqual(len(timings), 3)
        self.assertTrue(all(call == ["alias.exe", "--agent", "x"] for call in calls))

    def test_nonzero_hook_exit_fails_the_check(self) -> None:
        with unittest.mock.patch.object(
            latency.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["alias.exe"], 2),
        ):
            with self.assertRaisesRegex(RuntimeError, "exited with status 2"):
                latency.time_invocations(["alias.exe"], warmup=0, samples=1, timeout_s=1.0)

    def test_install_requires_the_bundle_and_certificate(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            latency.main([])

    def test_imported_certificate_is_removed_even_when_alias_is_missing(self) -> None:
        removed: list[str] = []
        thumb = "D" * 40
        args = argparse.Namespace(no_install=False, bundle=Path("b.msixbundle"), certificate=Path("c.cer"))
        with unittest.mock.patch.object(latency, "install_bundle", return_value=thumb), unittest.mock.patch.object(
            latency, "remove_trusted_certificate", side_effect=removed.append
        ), unittest.mock.patch.object(latency, "alias_path", return_value=Path("missing-alias.exe")):
            with self.assertRaisesRegex(FileNotFoundError, "did not create the alias"):
                latency.run(args)
        self.assertEqual(removed, [thumb])


@contextlib.contextmanager
def tempfile_alias():
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        alias = Path(tmp) / "grdr-hook.exe"
        alias.write_bytes(b"MZ")
        yield alias


if __name__ == "__main__":
    unittest.main()
