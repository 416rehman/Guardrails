# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
"""Checks that the shipped SLO rules and Alertmanager routing follow slo-objectives.toml."""

import copy
import pathlib
import re
import sys
import unittest
from decimal import Decimal

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import build_rules  # noqa: E402

REGISTRY_SOURCE = build_rules.ROOT / "programs/grdr-server/src/metrics/registry.rs"
SERIES_SUFFIXES = ("_bucket", "_count", "_sum")
WEEKLY_WINDOW = {
    "name": "weekly-maintenance",
    "weekdays": ["sunday"],
    "times": [{"start": "02:00", "end": "04:00"}],
    "location": "UTC",
}


def alerts(rules):
    return [rule for group in rules["groups"] for rule in group["rules"] if "alert" in rule]


def recorded(rules):
    return {rule["record"]: rule["expr"] for group in rules["groups"] for rule in group["rules"] if "record" in rule}


def emitted_series():
    text = REGISTRY_SOURCE.read_text(encoding="utf-8")
    return set(re.findall(r'"(grdr_server_[a-z_]+)"', text))


def base_series(name):
    for suffix in SERIES_SUFFIXES:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


class SloRulesTest(unittest.TestCase):
    def setUp(self):
        self.declared = build_rules.load(build_rules.OBJECTIVES)
        self.limits = build_rules.load(build_rules.LIMITS)
        self.rules = build_rules.build_rules(self.declared, self.limits)

    def test_committed_files_are_the_generated_output(self):
        for path, text in build_rules.outputs().items():
            self.assertEqual(path.read_text(encoding="utf-8"), text, f"{path.name} is stale: run build_rules.py")

    def test_window_is_twenty_eight_days(self):
        self.assertEqual(self.declared["window_days"], 28)
        for objective in self.declared["objective"]:
            self.assertIn(build_rules.record_name(objective, "28d"), recorded(self.rules))

    def test_every_burn_alert_needs_the_long_and_the_short_window(self):
        for objective in self.declared["objective"]:
            for policy in self.declared["burn_policy"]:
                if policy["severity"] == "page" and not objective["pages"]:
                    continue
                threshold = build_rules.burn_threshold(objective, policy)
                expected = (
                    f"({build_rules.record_name(objective, policy['long'])} > {threshold}) and "
                    f"({build_rules.record_name(objective, policy['short'])} > {threshold})"
                )
                matches = [
                    rule
                    for rule in alerts(self.rules)
                    if rule["alert"] == f"grdr_slo_{objective['name']}_burn" and rule["labels"]["burn"] == policy["name"]
                ]
                self.assertEqual([rule["expr"] for rule in matches], [expected])
                self.assertEqual(matches[0]["labels"]["severity"], policy["severity"])

    def test_burn_thresholds_follow_the_budget(self):
        ingest = next(o for o in self.declared["objective"] if o["name"] == "ingest")
        fast = next(p for p in self.declared["burn_policy"] if p["name"] == "fast")
        self.assertEqual(Decimal(build_rules.burn_threshold(ingest, fast)), Decimal("0.0144"))

    def test_objectives_that_do_not_page_open_tickets_only(self):
        for objective in self.declared["objective"]:
            severities = {
                rule["labels"]["severity"]
                for rule in alerts(self.rules)
                if rule.get("labels", {}).get("objective") == objective["name"]
            }
            self.assertEqual("page" in severities, objective["pages"], objective["name"])

    def test_alerts_use_only_series_the_server_emits(self):
        known = emitted_series()
        text = " ".join(rule["expr"] for group in self.rules["groups"] for rule in group["rules"])
        used = {base_series(name) for name in re.findall(r"\bgrdr_server_[a-z_]+", text)}
        self.assertTrue(used)
        self.assertLessEqual(used, known)

    def test_sensor_staleness_matches_the_watchdog_alarm_window(self):
        stale = next(rule for rule in alerts(self.rules) if rule["alert"] == "grdr_sensor_stale")
        alarm_after = self.limits["server"]["watchdog"]["alarm_after_s"]
        self.assertTrue(stale["expr"].endswith(f"> {alarm_after}"))
        self.assertLessEqual(alarm_after, 600)

    def test_latency_bound_must_be_a_server_bucket(self):
        declared = copy.deepcopy(self.declared)
        next(o for o in declared["objective"] if "latency_le" in o)["latency_le"] = "0.15"
        with self.assertRaises(SystemExit):
            build_rules.validate(declared, self.limits)

    def test_shipped_bounds_cover_the_latency_objective(self):
        build_rules.validate(self.declared, self.limits)


class OutageWindowTest(unittest.TestCase):
    def setUp(self):
        self.declared = build_rules.load(build_rules.OBJECTIVES)

    def test_no_windows_means_no_muting(self):
        config = build_rules.build_alertmanager(self.declared)
        self.assertNotIn("mute_time_intervals", config["route"])
        self.assertNotIn("time_intervals", config)

    def test_configured_window_mutes_every_route(self):
        declared = {**self.declared, "outage_window": [WEEKLY_WINDOW]}
        config = build_rules.build_alertmanager(declared)
        defined = {interval["name"] for interval in config["time_intervals"]}
        self.assertEqual(set(config["route"]["mute_time_intervals"]), defined)
        self.assertEqual(config["time_intervals"][0]["time_intervals"][0]["times"], WEEKLY_WINDOW["times"])
        for child in config["route"]["routes"]:
            self.assertNotIn("mute_time_intervals", child)
            self.assertNotIn("active_time_intervals", child)

    def test_routes_reach_declared_receivers(self):
        config = build_rules.build_alertmanager(self.declared)
        receivers = {receiver["name"] for receiver in config["receivers"]}
        routed = {config["route"]["receiver"]} | {child["receiver"] for child in config["route"]["routes"]}
        self.assertLessEqual(routed, receivers)

    def test_receiver_urls_come_from_files_not_the_config(self):
        for receiver in build_rules.build_alertmanager(self.declared)["receivers"]:
            for hook in receiver["webhook_configs"]:
                self.assertNotIn("url", hook)
                self.assertTrue(hook["url_file"].startswith("/etc/alertmanager/secrets/"))


if __name__ == "__main__":
    unittest.main()
