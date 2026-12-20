# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""User-install script, systemd user unit, and Homebrew formula template rendering."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
import tomllib
from typing import Any
from urllib.parse import urlsplit

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from component_tools import (
    REPO_SLUG_RE,
    ROOT,
    bundle_tag_for_version,
    confine_repo_path as _confine_repo_path,
    dist_targets_origin,
    load_components_config,
    sha256_file,
    support_triple_map,
)
from config_tools import SEMVER_RE, parse_semver
from trust_tools import _extract_dist_oidc

PLACEHOLDER_TOKEN_RE = re.compile(r"@([A-Z0-9_]+)@")
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
DEFAULT_BRAND_REL = "contracts/interface/brand/brand.toml"
DEFAULT_DIST_REL = "deploy/release/dist.toml"
DEFAULT_HOMEBREW_TEMPLATE = ROOT / "deploy" / "packaging" / "homebrew" / "grdr.rb.in"
DEFAULT_DIST_TOML = ROOT / DEFAULT_DIST_REL
DEFAULT_BRAND_TOML = ROOT / DEFAULT_BRAND_REL


def _sh_single_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def _sh_write_file_body(value: str, marker: str) -> str:
    normalized = value.replace("\r\n", "\n")
    if normalized.endswith("\n") and f"\n{marker}\n" not in f"\n{normalized}":
        return f"  cat <<'{marker}' > \"$1\"\n{normalized}{marker}"
    return f"  printf '%s' {_sh_single_quote(normalized)} > \"$1\""


def _escape_identity_regex(uri: str) -> str:
    return re.sub(r"([.^$*+?()\[\]{}|\\])", r"\\\1", uri)


def _render_token_template(template_text: str, mapping: dict[str, str], label: str) -> str:
    missing_keys = [k for k in mapping if f"@{k}@" not in template_text]
    if missing_keys:
        raise ValueError(f"{label} template missing expected placeholder(s): {', '.join(missing_keys)}")

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in mapping:
            raise ValueError(f"{label} template contains unsupported placeholder @{key}@")
        return mapping[key]

    return PLACEHOLDER_TOKEN_RE.sub(_replace, template_text).replace("\r\n", "\n")


def render_user_install(
    manifest_path: Path,
    out_dir: Path,
    *,
    root: Path = ROOT,
    brand_path: Path | None = None,
    dist_path: Path | None = None,
    script_template_path: Path | None = None,
    unit_template_path: Path | None = None,
) -> tuple[Path, Path]:
    manifest = json.loads(manifest_path.read_text("utf-8"))
    bundle_version = str(manifest.get("bundle_version", "")).strip()
    if not SEMVER_RE.match(bundle_version):
        raise ValueError(f"release manifest has invalid bundle_version: {bundle_version!r}")

    components_cfg = load_components_config(root)
    templates_cfg = components_cfg.get("templates", {})
    default_script_rel = str(templates_cfg.get("user_install_script", "")).strip()
    default_unit_rel = str(templates_cfg.get("user_systemd_unit", "")).strip()
    if not default_script_rel or not default_unit_rel:
        raise ValueError("components.toml missing [templates] entries for user install")

    resolved_brand_path = brand_path or (root / DEFAULT_BRAND_REL)
    resolved_dist_path = dist_path or (root / DEFAULT_DIST_REL)
    resolved_script_tpl = script_template_path or _confine_repo_path(root, default_script_rel)
    resolved_unit_tpl = unit_template_path or _confine_repo_path(root, default_unit_rel)

    brand = tomllib.loads(resolved_brand_path.read_text("utf-8"))
    dist = tomllib.loads(resolved_dist_path.read_text("utf-8"))

    namespace = str(brand.get("identity", {}).get("namespace", "")).strip()
    display_name = str(
        brand.get("display", {}).get("name")
        or brand.get("identity", {}).get("product_name")
        or ""
    ).strip()
    unit_prefix = str(brand.get("os_identity", {}).get("linux_systemd_unit_prefix", "")).strip()
    if not namespace or not display_name or not unit_prefix:
        raise ValueError("brand contract must define namespace, display name, and linux_systemd_unit_prefix")

    release_origin = dist_targets_origin(dist)
    oidc = _extract_dist_oidc(dist, root=None if dist_path is not None else root)
    parsed_origin = urlsplit(release_origin)
    origin_base = (
        f"{parsed_origin.scheme}://{parsed_origin.netloc}"
        if parsed_origin.scheme and parsed_origin.netloc
        else release_origin
    )
    identity_uri = f"{origin_base}/{oidc['repository']}/{oidc['workflow_path'].lstrip('/')}@{oidc['source_ref']}"
    identity_regexp = f"^{_escape_identity_regex(identity_uri)}$"

    trusted_root_rel = str(dist.get("trust", {}).get("trusted_root_path", "")).strip()
    if not trusted_root_rel:
        raise ValueError("distribution config missing [trust].trusted_root_path")
    if dist_path is not None and (dist_path.parent / trusted_root_rel).is_file():
        trusted_root_path = _confine_repo_path(dist_path.parent, trusted_root_rel)
    else:
        trusted_root_path = _confine_repo_path(root, trusted_root_rel)
    trusted_root_bytes = trusted_root_path.read_bytes()
    json.loads(trusted_root_bytes.decode("utf-8"))
    trusted_root_sha256 = sha256_file(trusted_root_path)

    linux_triples = {
        arch: triple
        for triple, (target_os, arch) in support_triple_map(root).items()
        if target_os == "linux"
    }
    linux_user_archives: dict[str, dict[str, Any]] = {}
    for entry in manifest.get("artefacts", []):
        if (
            isinstance(entry, dict)
            and entry.get("kind") == "user-archive"
            and entry.get("os") == "linux"
        ):
            arch = str(entry.get("arch", "")).strip()
            if arch in linux_triples:
                linux_user_archives[arch] = entry
    if not linux_user_archives:
        raise ValueError("release manifest contains no Linux user-archive artefact")

    def _archive_fields(arch: str) -> tuple[str, str, str, str]:
        triple = linux_triples.get(arch, "")
        entry = linux_user_archives.get(arch)
        if entry is None:
            return triple, "", "", ""
        name = str(entry.get("name", "")).strip()
        digest = str(entry.get("sha256", "")).strip()
        bundle_name = str(entry.get("sigstore_bundle") or f"{name}.sigstore.json").strip()
        if not name or not HEX64_RE.match(digest) or not bundle_name:
            raise ValueError(f"invalid Linux {arch} user-archive manifest entry: {entry!r}")
        return triple, name, digest, bundle_name

    triple_x86_64, archive_x86_64, sha_x86_64, sig_x86_64 = _archive_fields("x86_64")
    triple_aarch64, archive_aarch64, sha_aarch64, sig_aarch64 = _archive_fields("aarch64")

    cli_bin = namespace
    hook_bin = f"{namespace}-hook"
    daemon_bin = f"{namespace}-daemon"
    unit_name = f"{unit_prefix}-daemon.service"
    user_daemon_exec_target = f"%h/.local/share/{namespace}/bin/{daemon_bin}"

    unit_text = _render_token_template(
        resolved_unit_tpl.read_text("utf-8"),
        {
            "PRODUCT_NAME": display_name,
            "DAEMON_BIN": user_daemon_exec_target,
        },
        "systemd user unit",
    )

    script_filename = "install.sh"
    script_text = _render_token_template(
        resolved_script_tpl.read_text("utf-8"),
        {
            "DISPLAY_NAME": display_name,
            "NAMESPACE": namespace,
            "CLI_BIN": cli_bin,
            "HOOK_BIN": hook_bin,
            "DAEMON_BIN": daemon_bin,
            "SYSTEMD_UNIT_NAME": unit_name,
            "BUNDLE_VERSION": bundle_version,
            "TAG_PREFIX": f"{namespace}-v",
            "SCRIPT_FILENAME": script_filename,
            "RELEASE_ORIGIN": release_origin,
            "TRIPLE_X86_64": triple_x86_64,
            "ARCHIVE_X86_64": archive_x86_64,
            "SHA256_X86_64": sha_x86_64,
            "SIG_BUNDLE_X86_64": sig_x86_64,
            "TRIPLE_AARCH64": triple_aarch64,
            "ARCHIVE_AARCH64": archive_aarch64,
            "SHA256_AARCH64": sha_aarch64,
            "SIG_BUNDLE_AARCH64": sig_aarch64,
            "COSIGN_OIDC_ISSUER": oidc["issuer"],
            "COSIGN_IDENTITY_REGEXP": identity_regexp,
            "EXPECTED_REPOSITORY": oidc["repository"],
            "EXPECTED_WORKFLOW": oidc["workflow_path"],
            "EXPECTED_REF": oidc["source_ref"],
            "TRUSTED_ROOT_SHA256": trusted_root_sha256,
            "WRITE_TRUSTED_ROOT_BODY": _sh_write_file_body(
                trusted_root_bytes.decode("utf-8"),
                "__USER_INSTALL_TRUSTED_ROOT_EOF__",
            ),
            "WRITE_USER_UNIT_BODY": _sh_write_file_body(
                unit_text,
                "__USER_INSTALL_SYSTEMD_UNIT_EOF__",
            ),
        },
        "user-install script",
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    script_out = out_dir / script_filename
    unit_out = out_dir / unit_name
    script_out.write_bytes(script_text.encode("utf-8"))
    unit_out.write_bytes(unit_text.encode("utf-8"))
    try:
        os.chmod(script_out, 0o755)
        os.chmod(unit_out, 0o644)
    except OSError:
        pass
    return script_out, unit_out


def _escape_ruby_string(value: str, field_name: str) -> str:
    if any(ch in value for ch in ("\n", "\r", "\0")):
        raise ValueError(f"{field_name} contains forbidden control characters")
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("#{", "\\#{")


def _ruby_formula_class(formula_name: str) -> str:
    parts = [part for part in re.split(r"[^A-Za-z0-9]+", formula_name) if part]
    if not parts:
        raise ValueError(f"cannot derive Ruby Formula class name from {formula_name!r}")
    class_name = "".join(part[0].upper() + part[1:] for part in parts)
    if not class_name[0].isalpha():
        raise ValueError(f"Ruby Formula class name must start with a letter: {class_name!r}")
    return class_name


def homebrew_tap_github_repo(homebrew_tap: str) -> str:
    tap = homebrew_tap.strip()
    if not REPO_SLUG_RE.match(tap):
        raise ValueError(f"invalid registries.homebrew_tap slug: {homebrew_tap!r}")
    owner, repo = tap.split("/", 1)
    tap_repo = repo if repo.startswith("homebrew-") else f"homebrew-{repo}"
    return f"{owner}/{tap_repo}"


def _resolve_homebrew_archive_entry(
    artefacts: list[dict[str, Any]],
    arch_kind: str,
    bundle_version: str,
    release_origin: str,
) -> tuple[str, str]:
    matches = [
        item
        for item in artefacts
        if isinstance(item, dict)
        and item.get("kind") == "user-archive"
        and item.get("os") == "macos"
        and item.get("arch") == arch_kind
    ]
    if not matches:
        raise ValueError(f"release manifest missing macos {arch_kind} user-archive artefact")
    if len(matches) > 1:
        raise ValueError(f"release manifest contains multiple macos {arch_kind} user-archive artefacts")
    entry = matches[0]
    sha256 = str(entry.get("sha256", "")).strip().lower()
    if not HEX64_RE.match(sha256):
        raise ValueError(f"invalid macos {arch_kind} user-archive sha256: {sha256!r}")
    raw_uri = str(entry.get("uri", "")).strip()
    if not raw_uri:
        name = str(entry.get("name", "")).strip()
        if not name:
            raise ValueError(f"macos {arch_kind} user-archive entry missing uri and name")
        url = f"{release_origin.rstrip('/')}/{bundle_tag_for_version(bundle_version)}/{name.lstrip('/')}"
    elif "://" in raw_uri:
        url = raw_uri
    else:
        url = f"{release_origin.rstrip('/')}/{raw_uri.lstrip('/')}"
    if not url.startswith("https://"):
        raise ValueError(f"macos {arch_kind} user-archive URL must use https://: {url!r}")
    return url, sha256


def render_homebrew_formula(
    manifest_path: Path,
    out_path: Path | None = None,
    *,
    dist_path: Path = DEFAULT_DIST_TOML,
    brand_path: Path = DEFAULT_BRAND_TOML,
    template_path: Path = DEFAULT_HOMEBREW_TEMPLATE,
) -> str:
    manifest = json.loads(manifest_path.read_text("utf-8"))
    bundle_version = str(manifest.get("bundle_version", "")).strip()
    parse_semver(bundle_version)

    dist = tomllib.loads(dist_path.read_text("utf-8"))
    brand = tomllib.loads(brand_path.read_text("utf-8"))

    tap_slug = str(dist.get("registries", {}).get("homebrew_tap", "")).strip()
    homebrew_tap_github_repo(tap_slug)
    release_origin = dist_targets_origin(dist)
    if not release_origin.startswith("https://"):
        raise ValueError(f"dist.toml targets update source must use https://: {release_origin!r}")

    identity = brand.get("identity", {})
    links = brand.get("links", {})
    legal = brand.get("legal", {})
    namespace = str(identity.get("namespace", "")).strip()
    product_name = str(identity.get("product_name", "")).strip()
    description = str(identity.get("description", "")).strip()
    homepage = str(links.get("homepage", "")).strip()
    licence = str(legal.get("licence", "")).strip()
    for field_name, val in (
        ("identity.namespace", namespace),
        ("identity.product_name", product_name),
        ("identity.description", description),
        ("links.homepage", homepage),
        ("legal.licence", licence),
    ):
        if not val:
            raise ValueError(f"brand.toml missing required field {field_name}")
    if not homepage.startswith("https://"):
        raise ValueError(f"brand.toml links.homepage must use https://: {homepage!r}")
    if not re.match(r"^[a-z0-9][a-z0-9-]*\Z", namespace):
        raise ValueError(f"brand.toml identity.namespace invalid for Homebrew formula: {namespace!r}")

    artefacts = manifest.get("artefacts")
    if not isinstance(artefacts, list):
        raise ValueError("release manifest missing artefacts array")

    arm64_url, arm64_sha256 = _resolve_homebrew_archive_entry(
        artefacts, "aarch64", bundle_version, release_origin
    )
    x86_64_url, x86_64_sha256 = _resolve_homebrew_archive_entry(
        artefacts, "x86_64", bundle_version, release_origin
    )

    template = template_path.read_text("utf-8")
    replacements = {
        "@FORMULA_CLASS@": _ruby_formula_class(namespace),
        "@FORMULA_NAME@": namespace,
        "@NAMESPACE@": namespace,
        "@CLI_BIN@": namespace,
        "@DAEMON_BIN@": f"{namespace}-daemon",
        "@PRODUCT_NAME@": product_name,
        "@DESCRIPTION@": _escape_ruby_string(description, "identity.description"),
        "@HOMEPAGE@": _escape_ruby_string(homepage, "links.homepage"),
        "@LICENSE@": _escape_ruby_string(licence, "legal.licence"),
        "@ARM64_URL@": _escape_ruby_string(arm64_url, "aarch64.uri"),
        "@ARM64_SHA256@": arm64_sha256,
        "@X86_64_URL@": _escape_ruby_string(x86_64_url, "x86_64.uri"),
        "@X86_64_SHA256@": x86_64_sha256,
    }
    rendered = template
    for token, value in replacements.items():
        rendered = rendered.replace(token, value)
    unresolved = re.findall(r"@[A-Z0-9_]+@", rendered)
    if unresolved:
        raise ValueError(f"unsubstituted template placeholders in Homebrew formula: {unresolved}")

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, "utf-8", newline="\n")
    return rendered


def render_default_install_config(
    dist_path: Path = DEFAULT_DIST_TOML,
    out_path: Path | None = None,
) -> str:
    dist = tomllib.loads(dist_path.read_text("utf-8"))
    if dist.get("schema") != "grdr.dist.v1alpha1":
        raise ValueError(f"unsupported dist.toml schema: {dist.get('schema')!r}")
    if dist.get("phone_home") is not False:
        raise ValueError("dist.toml violates P16 invariant: phone_home must remain false")
    channel = str(dist.get("channel_default", "")).strip()
    if not channel:
        raise ValueError("dist.toml channel_default must be non-empty")

    dist_targets_origin(dist)
    endpoints = dist.get("endpoints", {})
    raw_sources = dist.get("updates", {}).get("sources", [])
    ordered = sorted(raw_sources, key=lambda s: int(s.get("priority", 100)))
    seen_origins: set[str] = set()
    source_uris: list[str] = []
    for src in ordered:
        uri = str(src.get("uri", "")).strip()
        if not uri:
            raise ValueError("dist.toml updates.sources entry missing uri")
        key = uri.rstrip("/").lower()
        if key in seen_origins:
            raise ValueError(f"dist.toml origin appears twice: {uri}")
        seen_origins.add(key)
        source_uris.append(uri)

    endpoint_fields = ("docs_origin", "status_origin", "enrol_origin", "telemetry_origin")
    endpoint_values: list[tuple[str, str]] = []
    for field in endpoint_fields:
        val = str(endpoints.get(field, "")).strip()
        if val:
            key = val.rstrip("/").lower()
            if key in seen_origins:
                raise ValueError(f"dist.toml origin appears twice: {val}")
            seen_origins.add(key)
        endpoint_values.append((field, val))

    trust = dist.get("trust", {})
    trust_fields = ("initial_root_path", "trusted_root_path", "linux_pgp_keyring_path")
    lines = [
        "# Generated from dist.toml by deploy/release/release_tools.py render-default-install-config.",
        "# Do not edit by hand; change dist.toml and regenerate.",
        "",
        "[endpoints]",
        *(f"{field} = {json.dumps(val)}" for field, val in endpoint_values),
        "",
        "[updates]",
        f"channel = {json.dumps(channel)}",
        "sources = [",
        *(f"  {json.dumps(uri)}," for uri in source_uris),
        "]",
        "",
        "[trust]",
        *(f"{field} = {json.dumps(str(trust.get(field, '')).strip())}" for field in trust_fields),
        "",
    ]
    rendered = "\n".join(lines)
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, "utf-8", newline="\n")
    return rendered
