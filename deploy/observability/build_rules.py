# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
"""Builds slo-rules.yaml and alertmanager.yaml from slo-objectives.toml and limits.toml."""

import json
import pathlib
import sys
import tomllib
from decimal import Decimal

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OBJECTIVES = HERE / "slo-objectives.toml"
LIMITS = ROOT / "contracts/limits.toml"
RULES_OUT = HERE / "slo-rules.yaml"
ALERTMANAGER_OUT = HERE / "alertmanager.yaml"

REQUESTS = "grdr_server_requests_total"
DURATIONS = "grdr_server_request_duration_seconds"
PLANE = "console"
RUNBOOK = "docs/runbooks/RB-10-slo-burn-rate-incident.md"
OUTAGE_INTERVAL = "grdr-outage-window"


def load(path):
    with open(path, "rb") as handle:
        return tomllib.load(handle)


def latency_bounds(limits):
    metrics = limits["server"]["metrics"]
    first = Decimal(metrics["latency_bucket_first_ms"]) / 1000
    factor = metrics["latency_bucket_factor"]
    return [first * Decimal(factor) ** step for step in range(metrics["latency_bucket_count"])]


def le_text(bound):
    return format(bound.normalize(), "f")


def selector(metric, objective, extra=""):
    labels = [f'plane="{PLANE}"']
    if "class" in objective:
        labels.append(f'class="{objective["class"]}"')
    if extra:
        labels.append(extra)
    return f"{metric}{{{','.join(labels)}}}"


def rate(metric, objective, window, extra=""):
    return f"sum(rate({selector(metric, objective, extra)}[{window}]))"


def error_ratio_expr(objective, window):
    errors = rate(REQUESTS, objective, window, 'outcome="server_error"')
    total = rate(REQUESTS, objective, window)
    if "latency_le" not in objective:
        return f"{errors} / {total}"
    count = rate(f"{DURATIONS}_count", objective, window)
    within = rate(f"{DURATIONS}_bucket", objective, window, f'le="{objective["latency_le"]}"')
    return f"clamp_max(({errors} + ({count} - {within})) / {total}, 1)"


def record_name(objective, window):
    return f"grdr:slo_{objective['name']}:error_ratio_{window}"


def burn_threshold(objective, policy):
    budget = Decimal(1) - Decimal(str(objective["target"]))
    return format((budget * Decimal(str(policy["factor"]))).normalize(), "f")


def windows(declared):
    seen = {f"{declared['window_days']}d"}
    for policy in declared["burn_policy"]:
        seen.update((policy["long"], policy["short"]))
    return sorted(seen, key=duration_seconds)


def duration_seconds(text):
    units = {"m": 60, "h": 3600, "d": 86400}
    return int(text[:-1]) * units[text[-1]]


def recording_group(declared):
    rules = []
    for objective in declared["objective"]:
        for window in windows(declared):
            rules.append({"record": record_name(objective, window), "expr": error_ratio_expr(objective, window)})
        budget = Decimal(1) - Decimal(str(objective["target"]))
        full = record_name(objective, f"{declared['window_days']}d")
        rules.append(
            {
                "record": f"grdr:slo_{objective['name']}:budget_remaining",
                "expr": f"1 - {full} / {format(budget.normalize(), 'f')}",
            }
        )
    return {"name": "grdr-slo-recording", "interval": "1m", "rules": rules}


def burn_alerts(declared):
    rules = []
    for objective in declared["objective"]:
        for policy in declared["burn_policy"]:
            if policy["severity"] == "page" and not objective["pages"]:
                continue
            threshold = burn_threshold(objective, policy)
            long_rule = record_name(objective, policy["long"])
            short_rule = record_name(objective, policy["short"])
            rules.append(
                {
                    "alert": f"grdr_slo_{objective['name']}_burn",
                    "expr": f"({long_rule} > {threshold}) and ({short_rule} > {threshold})",
                    "for": policy["for"],
                    "labels": {"severity": policy["severity"], "objective": objective["name"], "burn": policy["name"]},
                    "annotations": {
                        "summary": f"{objective['description']}: error budget burning at {policy['factor']}x over {policy['long']}",
                        "runbook": RUNBOOK,
                    },
                }
            )
    return rules


def sensor_alerts(limits):
    alarm_after = limits["server"]["watchdog"]["alarm_after_s"]
    stale = f"time() - grdr_server_watchdog_last_pass_timestamp_seconds > {alarm_after}"
    annotations = {"runbook": RUNBOOK}
    return [
        {
            "alert": "grdr_sensor_alarm",
            "expr": "max by (path) (grdr_server_watchdog_alarm) == 1",
            "labels": {"severity": "page"},
            "annotations": {**annotations, "summary": "The synthetic sensor reports the {{ $labels.path }} path stopped working"},
        },
        {
            "alert": "grdr_sensor_stale",
            "expr": stale,
            "labels": {"severity": "page"},
            "annotations": {
                **annotations,
                "summary": f"The {{{{ $labels.path }}}} path has not passed its synthetic probe for {alarm_after} seconds",
            },
        },
        {
            "alert": "grdr_sensor_absent",
            "expr": "absent(grdr_server_watchdog_alarm)",
            "for": f"{alarm_after // 60}m",
            "labels": {"severity": "page"},
            "annotations": {**annotations, "summary": "No synthetic sensor series is being scraped"},
        },
    ]


def build_rules(declared, limits):
    return {
        "groups": [
            recording_group(declared),
            {"name": "grdr-slo-burn", "rules": burn_alerts(declared)},
            {"name": "grdr-synthetic-sensor", "rules": sensor_alerts(limits)},
        ]
    }


def outage_intervals(declared):
    intervals = []
    for window in declared.get("outage_window", []):
        entry = {key: window[key] for key in ("weekdays", "times", "location") if key in window}
        intervals.append({"name": f"{OUTAGE_INTERVAL}-{window['name']}", "time_intervals": [entry]})
    return intervals


def build_alertmanager(declared):
    intervals = outage_intervals(declared)
    mutes = [interval["name"] for interval in intervals]
    route = {
        "receiver": "grdr-ticket",
        "group_by": ["alertname", "objective"],
        "group_wait": "30s",
        "group_interval": "5m",
        "repeat_interval": "4h",
        "routes": [{"matchers": ['severity="page"'], "receiver": "grdr-page", "repeat_interval": "1h"}],
    }
    if mutes:
        route["mute_time_intervals"] = mutes
    config = {
        "route": route,
        "receivers": [
            {"name": "grdr-page", "webhook_configs": [{"url_file": "/etc/alertmanager/secrets/page-webhook-url"}]},
            {"name": "grdr-ticket", "webhook_configs": [{"url_file": "/etc/alertmanager/secrets/ticket-webhook-url"}]},
        ],
        "inhibit_rules": [
            {
                "source_matchers": ['severity="page"'],
                "target_matchers": ['severity="ticket"'],
                "equal": ["objective"],
            }
        ],
    }
    if intervals:
        config["time_intervals"] = intervals
    return config


def scalar(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return json.dumps(value)


def emit(value, depth=0):
    pad = "  " * depth
    lines = []
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, (dict, list)):
                lines.append(f"{pad}{key}:")
                lines.extend(emit(item, depth + 1))
            else:
                lines.append(f"{pad}{key}: {scalar(item)}")
    else:
        for item in value:
            if isinstance(item, dict):
                inner = emit(item, depth + 1)
                lines.append(f"{pad}- {inner[0].lstrip()}")
                lines.extend(inner[1:])
            else:
                lines.append(f"{pad}- {scalar(item)}")
    return lines


def render(title, document):
    header = [
        f"# {title}",
        "# Generated by build_rules.py from slo-objectives.toml; edit that file, not this one.",
    ]
    return "\n".join(header + emit(document)) + "\n"


def validate(declared, limits):
    bounds = {le_text(bound) for bound in latency_bounds(limits)}
    names = set()
    for objective in declared["objective"]:
        if objective["name"] in names:
            raise SystemExit(f"duplicate objective {objective['name']}")
        names.add(objective["name"])
        if not 0 < Decimal(str(objective["target"])) < 1:
            raise SystemExit(f"{objective['name']}: target must lie between 0 and 1")
        if "latency_le" in objective and objective["latency_le"] not in bounds:
            raise SystemExit(f"{objective['name']}: latency_le is not a server.metrics bucket bound")
    for policy in declared["burn_policy"]:
        if duration_seconds(policy["short"]) >= duration_seconds(policy["long"]):
            raise SystemExit(f"{policy['name']}: short window must be shorter than the long window")


def outputs():
    declared = load(OBJECTIVES)
    limits = load(LIMITS)
    validate(declared, limits)
    return {
        RULES_OUT: render(
            "Guardrails ADR SLO recording rules, multi-window burn-rate alerts and synthetic sensor alerts",
            build_rules(declared, limits),
        ),
        ALERTMANAGER_OUT: render(
            "Guardrails ADR Alertmanager routing with outage-window muting", build_alertmanager(declared)
        ),
    }


def main():
    for path, text in outputs().items():
        path.write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
