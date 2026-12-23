# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Per-user MSIX package layout, install descriptor and App Installer file rendering."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import sys
import tomllib
from typing import Any
from urllib.parse import urlsplit
from xml.sax.saxutils import escape
import xml.etree.ElementTree as ET

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from component_tools import (
    ROOT,
    bundle_tag_for_version,
    components_for_os,
    confine_repo_path,
    load_brand_contract,
    load_components_config,
    load_dist_contract,
    support_triple_map,
)
from template_tools import _render_token_template

MSIX_CONTENTS_REL = "deploy/packaging/msix/contents.toml"
MSIX_CONTENTS_SCHEMA = "grdr.msix-contents.v1alpha1"
CHECK_PUBLISHER = "CN=render-check"
IDENTITY_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{1,48}[A-Za-z0-9]$")
APPLICATION_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,63}\Z")
RELEASE_VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\Z")
ALLOWED_INSTALL_METHODS = frozenset({"msix", "msi", "archive", "source"})
INVALID_REL_CHARS = set('*?<>|":')
MSIX_VERSION_PART_MAX = 65535
ARTEFACT_PLACEHOLDERS = {
    "package": {"namespace", "version", "arch"},
    "bundle": {"namespace", "version"},
    "app_installer": {"namespace"},
    "test_certificate": {"namespace", "version"},
}


def _xml(value: str) -> str:
    return escape(value, {'"': "&quot;"})


def load_msix_contents(root: Path = ROOT) -> dict[str, Any]:
    contents = tomllib.loads(confine_repo_path(root, MSIX_CONTENTS_REL).read_text("utf-8"))
    if contents.get("schema") != MSIX_CONTENTS_SCHEMA:
        raise ValueError(f"unexpected MSIX contents schema: {contents.get('schema')!r}")
    return contents


def msix_version(bundle_version: str) -> str:
    match = RELEASE_VERSION_RE.match(bundle_version)
    if match is None:
        raise ValueError(f"MSIX versions are three release numbers plus a zero, got {bundle_version!r}")
    parts = [int(part) for part in match.groups()]
    if any(part > MSIX_VERSION_PART_MAX for part in parts):
        raise ValueError(f"MSIX version parts must not exceed {MSIX_VERSION_PART_MAX}: {bundle_version!r}")
    return ".".join([*(str(part) for part in parts), "0"])


def _safe_rel_path(raw: str, label: str, *, single_segment: bool = False) -> str:
    if not raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError(f"{label} must be a non-empty relative path without control characters")
    if raw.startswith(("/", "\\")) or any(ch in INVALID_REL_CHARS for ch in raw):
        raise ValueError(f"{label} must be a safe relative path: {raw!r}")
    parts = re.split(r"[\\/]", raw)
    if single_segment and len(parts) != 1:
        raise ValueError(f"{label} must be a single file name: {raw!r}")
    if any(not part or part in (".", "..") for part in parts):
        raise ValueError(f"{label} must not contain empty, `.` or `..` segments: {raw!r}")
    return "/".join(parts)


def _validate_https_origin(origin: str) -> str:
    if not origin or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in origin):
        raise ValueError(f"update source origin must be a clean https URL: {origin!r}")
    parsed = urlsplit(origin)
    if parsed.scheme != "https" or not parsed.netloc or parsed.query or parsed.fragment:
        raise ValueError(f"update source origin must be https:// without query or fragment: {origin!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"update source origin must not embed credentials: {origin!r}")
    stripped_path = parsed.path.rstrip("/")
    if not stripped_path:
        raise ValueError(f"update source origin must include a release path segment: {origin!r}")
    return origin.rstrip("/")


def _validate_targets_origin(origin: str) -> tuple[str, str, str]:
    clean = _validate_https_origin(origin)
    head, _, tail = clean.rpartition("/")
    if tail != "download" or not head:
        raise ValueError(
            f"targets update source origin must end in /download to derive the App Installer URI: {clean!r}"
        )
    return clean, head, tail


def _validate_publisher_value(value: str, label: str) -> str:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{label} must not contain control characters")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{label} must not be empty")
    return cleaned


def artefact_name(contents: dict[str, Any], kind: str, **values: str) -> str:
    rendered = str(contents["artefacts"][kind]).format(**values)
    return _safe_rel_path(rendered, f"artefacts.{kind}", single_segment=True)


def _program_filename(components_cfg: dict[str, Any], stem: str) -> str:
    return f"{stem}{components_cfg['targets']['windows']['exe_ext']}"


def validate_msix_contents(
    contents: dict[str, Any],
    components_cfg: dict[str, Any],
    brand: dict[str, Any],
    dist: dict[str, Any],
    root: Path = ROOT,
) -> None:
    windows_stems = {
        str(comp["artifact_stem"]) for comp in components_for_os(components_cfg, "windows", archive="user")
    }
    stems = [str(item["stem"]) for item in contents["programs"]]
    if len(set(stems)) != len(stems):
        raise ValueError("MSIX contents list a program twice")
    missing = sorted(set(stems) - windows_stems)
    if missing:
        raise ValueError(f"MSIX programs are not Windows user-archive components: {missing}")

    name = str(brand["os_identity"]["windows_package_name"])
    if not IDENTITY_NAME_RE.match(name):
        raise ValueError(f"os_identity.windows_package_name {name!r} is not a valid package identity name")

    ids: set[str] = set()
    tasks: set[str] = set()
    primary = [app for app in contents["applications"] if app["app_list_entry"] == "default"]
    if len(primary) != 1 or not primary[0].get("protocol"):
        raise ValueError("exactly one application owns the Start menu entry, and it registers the protocol")
    for app in contents["applications"]:
        app_id = str(app["id"])
        if not APPLICATION_ID_RE.match(app_id) or app_id in ids:
            raise ValueError(f"application id {app_id!r} is invalid or repeated")
        ids.add(app_id)
        if str(app["program"]) not in stems:
            raise ValueError(f"application {app_id} names program {app['program']!r} outside the contents list")
        if app.get("console_alias") and not app.get("multiple_instances"):
            raise ValueError(f"console alias application {app_id} must support multiple instances")
        task = app.get("startup_task")
        if task is None:
            continue
        if str(task) in tasks or not APPLICATION_ID_RE.match(str(task)):
            raise ValueError(f"startup task id {task!r} is invalid or repeated")
        tasks.add(str(task))

    aliased = {str(app["program"]) for app in contents["applications"] if app.get("console_alias")}
    if str(contents["latency_check"]["program"]) not in aliased:
        raise ValueError("latency_check.program must be a program started through a console alias")

    install_method = str(contents["descriptor"]["install_method"])
    if install_method not in ALLOWED_INSTALL_METHODS:
        raise ValueError(f"descriptor install_method {install_method!r} is not supported")
    authority = str(contents["descriptor"]["update_authority"])
    if authority not in dist["updates"]["authorities"]:
        raise ValueError(f"descriptor authority {authority!r} is not a dist.toml update authority")
    if install_method == "msix" and authority != "managed":
        raise ValueError("msix descriptor must pair with managed update authority")
    _safe_rel_path(str(contents["package"]["assets_dir"]), "package.assets_dir")
    _safe_rel_path(str(contents["descriptor"]["file"]), "descriptor.file", single_segment=True)
    stable_segment = str(contents["app_installer"]["stable_segment"])
    if not SAFE_SEGMENT_RE.match(stable_segment) or stable_segment in (".", ".."):
        raise ValueError(f"app_installer.stable_segment must be a single safe segment: {stable_segment!r}")
    arches = {arch for triple, (os_name, arch) in support_triple_map(root).items() if os_name == "windows"}
    unmapped = sorted(arches - set(contents["architectures"]))
    if unmapped:
        raise ValueError(f"supported Windows architectures without an MSIX mapping: {unmapped}")
    for kind, required in ARTEFACT_PLACEHOLDERS.items():
        template = str(contents["artefacts"][kind])
        _safe_rel_path(template, f"artefacts.{kind}", single_segment=True)
        found = set(re.findall(r"\{(\w+)\}", template))
        if found != required:
            raise ValueError(f"artefacts.{kind} must use exactly {sorted(required)}, uses {sorted(found)}")
    targets = [item for item in dist.get("updates", {}).get("sources", []) if item.get("role") == "targets"]
    if targets:
        primary = min(targets, key=lambda item: int(item["priority"]))
        _validate_targets_origin(str(primary["uri"]))


def resolve_publisher(dist: dict[str, Any], override: str | None) -> str:
    if override is not None:
        return _validate_publisher_value(override, "--publisher")
    subjects: list[str] = []
    for item in dist["trust"]["windows_authenticode_subjects"]:
        raw = str(item)
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
            raise ValueError("dist.toml [trust] windows_authenticode_subjects must not contain control characters")
        if raw.strip():
            subjects.append(raw.strip())
    if len(subjects) == 1:
        return subjects[0]
    reason = "names several Authenticode subjects" if subjects else "names no Authenticode subject"
    raise ValueError(f"dist.toml [trust] {reason}: pass the test certificate subject with --publisher")


def load_msix_context(root: Path = ROOT) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    components_cfg = load_components_config(root)
    brand = load_brand_contract(root, components_cfg)
    dist = load_dist_contract(root, components_cfg)
    contents = load_msix_contents(root)
    validate_msix_contents(contents, components_cfg, brand, dist, root)
    return contents, components_cfg, brand, dist


def _template(contents: dict[str, Any], key: str, root: Path) -> str:
    base = confine_repo_path(root, MSIX_CONTENTS_REL).parent
    path = (base / str(contents["templates"][key])).resolve()
    if not path.is_relative_to(base):
        raise ValueError(f"MSIX template {key} escapes {base}")
    return path.read_text("utf-8")


def _application_name(app: dict[str, Any], display_name: str) -> str:
    if app["app_list_entry"] == "default":
        return display_name
    return f"{display_name} {app['label']}"


def _render_application(
    app: dict[str, Any],
    contents: dict[str, Any],
    components_cfg: dict[str, Any],
    brand: dict[str, Any],
    logo: str,
    root: Path,
) -> str:
    executable = _program_filename(components_cfg, str(app["program"]))
    display_name = str(brand["display"]["name"])
    name = _application_name(app, display_name)
    extensions: list[str] = []
    if app.get("console_alias"):
        extensions.append(
            _render_token_template(
                _template(contents, "console_alias", root),
                {"EXECUTABLE": _xml(executable), "ALIAS": _xml(executable)},
                "MSIX alias extension",
            ).rstrip("\n")
        )
    if app.get("startup_task"):
        extensions.append(
            _render_token_template(
                _template(contents, "startup_task", root),
                {"EXECUTABLE": _xml(executable), "TASK_ID": _xml(str(app["startup_task"])), "TASK_NAME": _xml(name)},
                "MSIX startup task extension",
            ).rstrip("\n")
        )
    if app.get("protocol"):
        extensions.append(
            _render_token_template(
                _template(contents, "protocol", root),
                {
                    "EXECUTABLE": _xml(executable),
                    "SCHEME": _xml(str(brand["identity"]["namespace"])),
                    "PROTOCOL_NAME": _xml(display_name),
                },
                "MSIX protocol extension",
            ).rstrip("\n")
        )
    return _render_token_template(
        _template(contents, "application", root),
        {
            "APPLICATION_ID": _xml(str(app["id"])),
            "EXECUTABLE": _xml(executable),
            "APPLICATION_NAME": _xml(name),
            "DESCRIPTION": _xml(str(brand["identity"]["description"])),
            "LOGO": _xml(logo),
            "APP_LIST_ENTRY": _xml(str(app["app_list_entry"])),
            "MULTIPLE_INSTANCES": "true" if app.get("multiple_instances") else "false",
            "EXTENSIONS": "\n".join(extensions),
        },
        "MSIX application",
    ).rstrip("\n")


def _logo_package_path(contents: dict[str, Any], brand: dict[str, Any]) -> str:
    return f"{contents['package']['assets_dir']}\\{Path(str(brand['assets']['icon_desktop_png'])).name}"


def render_manifest(arch: str, publisher: str, bundle_version: str, root: Path = ROOT) -> str:
    contents, components_cfg, brand, _dist = load_msix_context(root)
    if arch not in contents["architectures"]:
        raise ValueError(f"no MSIX architecture mapping for {arch!r}")
    package = contents["package"]
    logo = _logo_package_path(contents, brand)
    applications = "\n".join(
        _render_application(app, contents, components_cfg, brand, logo, root) for app in contents["applications"]
    )
    text = _render_token_template(
        _template(contents, "manifest", root),
        {
            "IDENTITY_NAME": _xml(str(brand["os_identity"]["windows_package_name"])),
            "PUBLISHER": _xml(publisher),
            "VERSION": msix_version(bundle_version),
            "ARCHITECTURE": _xml(str(contents["architectures"][arch])),
            "DISPLAY_NAME": _xml(str(brand["display"]["name"])),
            "PUBLISHER_DISPLAY_NAME": _xml(str(brand["identity"]["publisher"])),
            "LOGO": _xml(logo),
            "DESCRIPTION": _xml(str(brand["identity"]["description"])),
            "MIN_WINDOWS_VERSION": _xml(str(package["min_windows_version"])),
            "MAX_TESTED_WINDOWS_VERSION": _xml(str(package["max_tested_windows_version"])),
            "LANGUAGE": _xml(str(package["language"])),
            "APPLICATIONS": applications,
        },
        "AppxManifest",
    )
    ET.fromstring(text)
    return text


def render_install_descriptor(contents: dict[str, Any]) -> str:
    descriptor = contents["descriptor"]
    return (
        f'install_method = "{descriptor["install_method"]}"\n\n'
        "[updates]\n"
        f'authority = "{descriptor["update_authority"]}"\n'
    )


def stage_msix_layout(
    arch: str,
    programs_dir: Path,
    out_dir: Path,
    publisher: str,
    bundle_version: str,
    root: Path = ROOT,
) -> list[Path]:
    contents, components_cfg, brand, _dist = load_msix_context(root)
    manifest = render_manifest(arch, publisher, bundle_version, root)
    programs_resolved = programs_dir.resolve()
    wanted = [_program_filename(components_cfg, str(item["stem"])) for item in contents["programs"]]
    sources: list[tuple[str, Path]] = []
    absent: list[str] = []
    for name in wanted:
        src = programs_dir / name
        if src.is_symlink():
            raise ValueError(f"MSIX program source must not be a symlink: {src}")
        if not src.exists():
            absent.append(name)
            continue
        if not src.is_file():
            raise ValueError(f"MSIX program source is not a regular file: {src}")
        if not src.resolve().is_relative_to(programs_resolved):
            raise ValueError(f"MSIX program source escapes {programs_dir}: {src}")
        sources.append((name, src))
    if absent:
        raise FileNotFoundError(f"programs listed in the MSIX contents are missing from {programs_dir}: {absent}")
    out_dir.mkdir(parents=True, exist_ok=True)
    out_resolved = out_dir.resolve()
    written: list[Path] = []
    for name, src in sources:
        dest = (out_dir / name).resolve()
        if not dest.is_relative_to(out_resolved):
            raise ValueError("MSIX program destination escapes output directory")
        shutil.copy2(src, dest)
        written.append(dest)
    logo_src = confine_repo_path(root, str(brand["assets"]["icon_desktop_png"]))
    assets_rel = _safe_rel_path(str(contents["package"]["assets_dir"]), "package.assets_dir")
    logo_dest = (out_dir / assets_rel / logo_src.name).resolve()
    if not logo_dest.is_relative_to(out_resolved):
        raise ValueError("MSIX logo destination escapes output directory")
    logo_dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(logo_src, logo_dest)
    written.append(logo_dest)
    descriptor_rel = _safe_rel_path(str(contents["descriptor"]["file"]), "descriptor.file", single_segment=True)
    descriptor_path = (out_dir / descriptor_rel).resolve()
    if not descriptor_path.is_relative_to(out_resolved):
        raise ValueError("MSIX install descriptor escapes output directory")
    descriptor_path.write_text(render_install_descriptor(contents), "utf-8", newline="\n")
    written.append(descriptor_path)
    manifest_path = out_dir / "AppxManifest.xml"
    manifest_path.write_text(manifest, "utf-8", newline="\n")
    written.append(manifest_path)
    return written


def render_app_installer(publisher: str, bundle_version: str, root: Path = ROOT) -> str:
    contents, components_cfg, brand, dist = load_msix_context(root)
    sources = [item for item in dist["updates"]["sources"] if item["role"] == "targets"]
    if not sources:
        raise ValueError("dist.toml has no [[updates.sources]] with role = \"targets\"")
    origin, head, tail = _validate_targets_origin(str(min(sources, key=lambda item: int(item["priority"]))["uri"]))
    namespace = str(brand["identity"]["namespace"])
    version = msix_version(bundle_version)
    bundle = artefact_name(contents, "bundle", namespace=namespace, version=bundle_version)
    installer = artefact_name(contents, "app_installer", namespace=namespace)
    stable_segment = str(contents["app_installer"]["stable_segment"])
    if not SAFE_SEGMENT_RE.match(stable_segment) or stable_segment in (".", ".."):
        raise ValueError(f"app_installer.stable_segment must be a single safe segment: {stable_segment!r}")
    tag = bundle_tag_for_version(bundle_version, root=root, components_cfg=components_cfg)
    text = _render_token_template(
        _template(contents, "app_installer", root),
        {
            "APP_INSTALLER_URI": _xml(f"{head}/{stable_segment}/{tail}/{installer}"),
            "BUNDLE_URI": _xml(f"{origin}/{tag}/{bundle}"),
            "VERSION": version,
            "IDENTITY_NAME": _xml(str(brand["os_identity"]["windows_package_name"])),
            "PUBLISHER": _xml(publisher),
            "HOURS_BETWEEN_UPDATE_CHECKS": str(int(contents["app_installer"]["hours_between_update_checks"])),
        },
        "AppInstaller",
    )
    ET.fromstring(text)
    return text


def check_msix_rendering(root: Path = ROOT) -> int:
    contents, _components_cfg, _brand, _dist = load_msix_context(root)
    version = (root / "deploy" / "release" / "VERSION").read_text("utf-8").strip()
    for arch in contents["architectures"]:
        render_manifest(arch, CHECK_PUBLISHER, version, root)
    render_app_installer(CHECK_PUBLISHER, version, root)
    return len(contents["architectures"])


def render_install_notes(manifest: dict[str, Any]) -> str:
    artefacts = manifest.get("artefacts", [])
    certificates = [item["name"] for item in artefacts if item["kind"] == "windows-test-certificate"]
    labelled = [item for item in artefacts if item.get("install_label")]
    if not labelled:
        return ""
    lines = ["## Install notes", ""]
    for item in labelled:
        lines.append(
            f"- `{item['name']}` is labelled `{item['install_label']}`: it is signed with a test certificate, "
            "so Windows installs it only after you trust that certificate or turn on developer mode. "
            "Use it for testing."
        )
    if certificates:
        lines.append(f"- Test certificate: `{certificates[0]}`.")
    return "\n".join(lines) + "\n"


def add_parsers(sub: Any) -> None:
    rm = sub.add_parser("render-msix-manifest")
    rm.add_argument("--check", action="store_true")
    rm.add_argument("--arch")
    rm.add_argument("--programs-dir", type=Path)
    rm.add_argument("--out-dir", type=Path)
    rm.add_argument("--app-installer-out", type=Path)
    rm.add_argument("--publisher")
    rm.add_argument("--version")
    notes = sub.add_parser("render-install-notes")
    notes.add_argument("--manifest", type=Path, required=True)
    notes.add_argument("--out", type=Path, required=True)


def run_render_install_notes(args: argparse.Namespace) -> int:
    text = render_install_notes(json.loads(args.manifest.read_text("utf-8")))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, "utf-8", newline="\n")
    print(f"render-install-notes PASS ({'labelled' if text else 'nothing to label'} -> {args.out})")
    return 0


def run_render_msix_manifest(args: argparse.Namespace, root: Path = ROOT) -> int:
    if args.check:
        count = check_msix_rendering(root)
        print(f"render-msix-manifest PASS ({count} architectures)")
        return 0
    version = args.version or (root / "deploy" / "release" / "VERSION").read_text("utf-8").strip()
    dist = load_dist_contract(root)
    publisher = resolve_publisher(dist, args.publisher)
    if args.arch is not None:
        if args.programs_dir is None or args.out_dir is None:
            raise ValueError("--arch needs --programs-dir and --out-dir")
        written = stage_msix_layout(args.arch, args.programs_dir, args.out_dir, publisher, version, root)
        print(f"render-msix-manifest PASS ({args.arch}, {len(written)} files -> {args.out_dir})")
        return 0
    if args.app_installer_out is None:
        raise ValueError("pass --check, --arch or --app-installer-out")
    args.app_installer_out.parent.mkdir(parents=True, exist_ok=True)
    args.app_installer_out.write_text(render_app_installer(publisher, version, root), "utf-8", newline="\n")
    print(f"render-msix-manifest PASS (app installer -> {args.app_installer_out})")
    return 0
