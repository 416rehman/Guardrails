# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Shared helpers and validation for reading single-source origins from `deploy/release/dist.toml`."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

FORBIDDEN_ENDPOINT_UPDATE_KEYS = (
    "release_origin",
    "tuf_metadata_origin",
    "mirror_cdn_origin",
)
DEFAULT_SOURCE_PRIORITY = 100
ENDPOINT_FIELDS = ("docs_origin", "status_origin", "enrol_origin", "telemetry_origin")


def _parse_priority(raw: Any) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0 or raw > 0xFFFFFFFF:
        raise ValueError(f"dist.toml updates.sources.priority must be a u32 integer, got {raw!r}")
    return raw


def _validate_https_url(field: str, value: str) -> str:
    if not value or "\\" in value or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"dist.toml {field} must be a valid https:// URL: {value!r}")
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"dist.toml {field} must be an https:// URL without userinfo: {value!r}")
    try:
        port = parsed.port
    except ValueError as err:
        raise ValueError(f"dist.toml {field} has invalid port: {value!r}") from err
    if port == 0:
        raise ValueError(f"dist.toml {field} must not use port 0: {value!r}")
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname.rstrip(".").lower()
    eff_port = port if port is not None else 443
    key = f"https://{host}:{eff_port}{parsed.path.rstrip('/')}"
    if parsed.query:
        key += f"?{parsed.query}"
    return key


def _check_safe_path(field: str, path: str, *, allow_absolute: bool) -> None:
    if not path or "\\" in path or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ValueError(f"dist.toml invalid {field}: {path!r}")
    if path.startswith("/") and not allow_absolute:
        raise ValueError(f"dist.toml {field} must be relative: {path!r}")
    if ":" in path.split("/", 1)[0]:
        raise ValueError(f"dist.toml invalid {field} prefix: {path!r}")
    if any(seg in ("..", ".") for seg in path.split("/")):
        raise ValueError(f"dist.toml {field} must not contain dot segments: {path!r}")


def _check_no_endpoint_duplicates(dist: dict[str, Any]) -> None:
    endpoints = dist.get("endpoints", {})
    if isinstance(endpoints, dict):
        dup = sorted(k for k in FORBIDDEN_ENDPOINT_UPDATE_KEYS if k in endpoints)
        if dup:
            raise ValueError(
                f"dist.toml [endpoints] must not duplicate update origin key(s): {', '.join(dup)}"
            )


def dist_targets_origin(dist: dict[str, Any]) -> str:
    _check_no_endpoint_duplicates(dist)
    sources = dist.get("updates", {}).get("sources", [])
    if not isinstance(sources, list):
        raise ValueError("dist.toml updates.sources must be a list of tables")
    targets = [
        (
            _parse_priority(s.get("priority", DEFAULT_SOURCE_PRIORITY)),
            str(s.get("uri", "")).strip(),
        )
        for s in sources
        if isinstance(s, dict) and s.get("role") == "targets" and str(s.get("uri", "")).strip()
    ]
    if not targets:
        raise ValueError("dist.toml missing [[updates.sources]] entry with role = 'targets'")
    targets.sort(key=lambda item: item[0])
    uri = targets[0][1]
    _validate_https_url("updates.sources.uri", uri)
    return uri.rstrip("/")


def validate_dist_origins(dist: dict[str, Any]) -> tuple[list[str], list[tuple[str, str]], str]:
    if dist.get("schema") != "grdr.dist.v1alpha1":
        raise ValueError(f"unsupported dist.toml schema: {dist.get('schema')!r}")
    if dist.get("phone_home") is not False:
        raise ValueError("dist.toml violates P16 invariant: phone_home must remain false")
    _check_no_endpoint_duplicates(dist)
    dist_targets_origin(dist)

    sources = dist.get("updates", {}).get("sources", [])
    seen_ids: set[str] = set()
    seen_origins: set[str] = set()
    ordered: list[tuple[int, int, str]] = []
    for idx, src in enumerate(sources):
        if not isinstance(src, dict):
            raise ValueError("dist.toml updates.sources entries must be tables")
        src_id = str(src.get("id", "")).strip()
        if not src_id or src_id in seen_ids:
            raise ValueError(f"dist.toml updates.sources id missing or duplicate: {src_id!r}")
        seen_ids.add(src_id)
        priority = _parse_priority(src.get("priority", DEFAULT_SOURCE_PRIORITY))
        uri = str(src.get("uri", "")).strip()
        origin_key = _validate_https_url("updates.sources.uri", uri)
        if origin_key in seen_origins:
            raise ValueError(f"dist.toml origin appears twice: {uri}")
        seen_origins.add(origin_key)
        ordered.append((priority, idx, uri))
    ordered.sort(key=lambda item: (item[0], item[1]))

    endpoints = dist.get("endpoints", {})
    endpoint_values: list[tuple[str, str]] = []
    for field in ENDPOINT_FIELDS:
        val = str(endpoints.get(field, "")).strip()
        if val:
            origin_key = _validate_https_url(f"endpoints.{field}", val)
            if origin_key in seen_origins:
                raise ValueError(f"dist.toml origin appears twice: {val}")
            seen_origins.add(origin_key)
        endpoint_values.append((field, val))

    trust = dist.get("trust", {})
    for field in ("initial_root_path", "trusted_root_path"):
        _check_safe_path(f"trust.{field}", str(trust.get(field, "")).strip(), allow_absolute=False)
    keyring = str(trust.get("linux_pgp_keyring_path", "")).strip()
    if keyring:
        _check_safe_path("trust.linux_pgp_keyring_path", keyring, allow_absolute=True)
    return [item[2] for item in ordered], endpoint_values, keyring
