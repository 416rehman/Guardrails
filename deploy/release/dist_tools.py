# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Shared helpers and validation for reading single-source origins from `deploy/release/dist.toml`."""

from __future__ import annotations

import ipaddress
import posixpath
import re
from typing import Any
from urllib.parse import urlsplit

FORBIDDEN_ENDPOINT_UPDATE_KEYS = (
    "release_origin",
    "tuf_metadata_origin",
    "mirror_cdn_origin",
)
DEFAULT_SOURCE_PRIORITY = 100
ENDPOINT_FIELDS = ("docs_origin", "status_origin", "enrol_origin", "telemetry_origin")
HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def _parse_priority(raw: Any) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0 or raw > 0xFFFFFFFF:
        raise ValueError(f"dist.toml updates.sources.priority must be a u32 integer, got {raw!r}")
    return raw


def _is_forbidden_char(ch: str) -> bool:
    code = ord(ch)
    return ch.isspace() or code < 0x20 or (0x7F <= code <= 0x9F)


def _validate_https_url(field: str, value: str) -> str:
    if not value.startswith("https://") or "\\" in value or any(_is_forbidden_char(ch) for ch in value):
        raise ValueError(f"dist.toml {field} must be a valid https:// URL: {value!r}")
    authority = value[len("https://") :].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if not authority:
        raise ValueError(f"dist.toml {field} missing host authority: {value!r}")
    try:
        parsed = urlsplit(value)
        raw_host = parsed.hostname
    except ValueError as err:
        if "[" in authority or "]" in authority:
            raise ValueError(f"dist.toml {field} has invalid IP host: {value!r}") from err
        raise ValueError(f"dist.toml {field} must be a valid https:// URL: {value!r}") from err
    if parsed.scheme != "https" or not raw_host or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"dist.toml {field} must be an https:// URL without userinfo: {value!r}")
    if parsed.query or parsed.fragment or "?" in value or "#" in value:
        raise ValueError(f"dist.toml {field} must not contain query or fragment: {value!r}")
    try:
        port = parsed.port
    except ValueError as err:
        raise ValueError(f"dist.toml {field} has invalid port: {value!r}") from err
    if port == 0:
        raise ValueError(f"dist.toml {field} must not use port 0: {value!r}")
    if "%" in raw_host:
        raise ValueError(f"dist.toml {field} must not contain percent-encoded host: {value!r}")
    if ":" in raw_host or "[" in raw_host:
        if not authority.startswith("[") or authority.count("[") != 1 or authority.count("]") != 1:
            raise ValueError(f"dist.toml {field} has invalid IP host: {value!r}")
        after_bracket = authority.split("]", 1)[1]
        if after_bracket and not re.fullmatch(r":[0-9]+", after_bracket):
            raise ValueError(f"dist.toml {field} has invalid IP host: {value!r}")
        try:
            addr = ipaddress.ip_address(raw_host)
        except ValueError as err:
            raise ValueError(f"dist.toml {field} has invalid IP host: {value!r}") from err
        if addr.version != 6:
            raise ValueError(f"dist.toml {field} has invalid IP host: {value!r}")
        host = f"[{addr.compressed}]"
    else:
        if "[" in authority or "]" in authority:
            raise ValueError(f"dist.toml {field} has invalid IP host: {value!r}")
        norm = raw_host.rstrip(".").lower()
        labels = norm.split(".")
        if not norm or len(norm) > 253 or any(not HOSTNAME_LABEL_RE.match(lbl) for lbl in labels):
            raise ValueError(f"dist.toml {field} has invalid hostname: {value!r}")
        host = norm
    eff_port = port if port is not None else 443
    norm_path = posixpath.normpath(parsed.path) if parsed.path else ""
    if norm_path in (".", "/"):
        norm_path = ""
    elif not norm_path.startswith("/"):
        norm_path = f"/{norm_path}"
    return f"https://{host}:{eff_port}{norm_path.rstrip('/')}"


def _check_safe_path(field: str, path: str, *, allow_absolute: bool) -> None:
    if not path or "\\" in path or any(ord(ch) < 0x20 or (0x7F <= ord(ch) <= 0x9F) for ch in path):
        raise ValueError(f"dist.toml invalid {field}: {path!r}")
    if path.startswith("//"):
        raise ValueError(f"dist.toml {field} must not start with '//': {path!r}")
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


def dist_source_origin(dist: dict[str, Any], role: str) -> str:
    _check_no_endpoint_duplicates(dist)
    sources = dist.get("updates", {}).get("sources", [])
    if not isinstance(sources, list):
        raise ValueError("dist.toml updates.sources must be a list of tables")
    matched = [
        (
            _parse_priority(s.get("priority", DEFAULT_SOURCE_PRIORITY)),
            str(s.get("uri", "")).strip(),
        )
        for s in sources
        if isinstance(s, dict) and s.get("role") == role and str(s.get("uri", "")).strip()
    ]
    if not matched:
        raise ValueError(f"dist.toml missing [[updates.sources]] entry with role = '{role}'")
    matched.sort(key=lambda item: item[0])
    uri = matched[0][1]
    _validate_https_url("updates.sources.uri", uri)
    return uri.rstrip("/")


def dist_targets_origin(dist: dict[str, Any]) -> str:
    return dist_source_origin(dist, "targets")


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
