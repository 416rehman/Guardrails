# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""The doctor payload check, one definition for the host runners and the Linux container script."""

import json
import sys


def check_doctor_payload(raw_json, expected_profile="protected"):
    doc = json.loads(raw_json)
    data = doc.get("data", doc)
    verdict = str(data.get("verdict", ""))
    if verdict not in ("ready", "degraded"):
        raise AssertionError(f"unexpected doctor verdict {verdict!r}: {raw_json}")
    sections = {str(sec.get("id")): sec for sec in data.get("sections", [])}
    for req_sec in ("service", "profile"):
        state = sections.get(req_sec, {}).get("state")
        if state != "pass":
            raise AssertionError(f"doctor section {req_sec!r} expected 'pass', got {state!r}: {sections.get(req_sec)}")
    if sections.get("profile", {}).get("details", {}).get("detected_profile") != expected_profile:
        raise AssertionError(f"doctor detected_profile != {expected_profile!r}: {sections.get('profile')}")
    daemon_sec = sections.get("daemon", {})
    if daemon_sec.get("state") not in ("pass", "advisory"):
        raise AssertionError(f"doctor daemon section failed: {daemon_sec}")
    details = daemon_sec.get("details", {})
    if details.get("kind") != "reachable" or details.get("engine") != "running":
        raise AssertionError(f"doctor daemon details unexpected: {details}")
    return data


if __name__ == "__main__":
    check_doctor_payload(sys.argv[1])
