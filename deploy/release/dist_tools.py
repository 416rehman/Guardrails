# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Shared helpers for reading single-source origins from `deploy/release/dist.toml`."""

from __future__ import annotations

from typing import Any

FORBIDDEN_ENDPOINT_UPDATE_KEYS = (
    "release_origin",
    "tuf_metadata_origin",
    "mirror_cdn_origin",
)


def dist_targets_origin(dist: dict[str, Any]) -> str:
    endpoints = dist.get("endpoints", {})
    if isinstance(endpoints, dict):
        dup = sorted(k for k in FORBIDDEN_ENDPOINT_UPDATE_KEYS if k in endpoints)
        if dup:
            raise ValueError(
                f"dist.toml [endpoints] must not duplicate update origin key(s): {', '.join(dup)}"
            )
    sources = dist.get("updates", {}).get("sources", [])
    if not isinstance(sources, list):
        raise ValueError("dist.toml updates.sources must be a list of tables")
    targets = [
        s
        for s in sources
        if isinstance(s, dict) and s.get("role") == "targets" and str(s.get("uri", "")).strip()
    ]
    if not targets:
        raise ValueError("dist.toml missing [[updates.sources]] entry with role = 'targets'")
    targets.sort(key=lambda s: int(s.get("priority", 100)))
    return str(targets[0]["uri"]).strip().rstrip("/")
