# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Data-driven component manifest loading, artefact classification, and drift validation."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tomllib
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
COMPONENTS_REL = "deploy/release/components.toml"
WINDOWS_SERVICES_REL = "deploy/packaging/windows/grdr-services.json"
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
NFPM_BIN_SRC_RE = re.compile(r"\$\{GRDR_BIN_DIR\}/([A-Za-z0-9_.-]+)")
WIX_VAR_REF_RE = re.compile(r"\$\(var\.([A-Za-z0-9_]+)\)")
REQUIRED_COMPONENT_FIELDS = (
    "package",
    "manifest_path",
    "workspace",
    "artifact_stem",
    "kind",
    "fips_capable",
    "os",
    "archives",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def confine_repo_path(root: Path, rel_path: str) -> Path:
    root_resolved = root.resolve()
    candidate = (root_resolved / rel_path).resolve()
    if not candidate.is_relative_to(root_resolved):
        raise ValueError(f"configured path escapes repository root: {rel_path}")
    return candidate


def load_components_config(
    root: Path = ROOT, components_path: Path | None = None
) -> dict[str, Any]:
    path = components_path if components_path is not None else (root / COMPONENTS_REL)
    cfg = tomllib.loads(path.read_text("utf-8"))
    if cfg.get("schema") != "grdr.release-components.v1alpha1":
        raise ValueError(f"unexpected components schema: {cfg.get('schema')!r}")
    return cfg


def load_brand_contract(
    root: Path = ROOT, components_cfg: dict[str, Any] | None = None
) -> dict[str, Any]:
    cfg = components_cfg or load_components_config(root)
    rel = str(cfg.get("brand", {}).get("contract", ""))
    if not rel:
        raise ValueError("components.toml missing brand.contract path")
    brand_path = confine_repo_path(root, rel)
    brand = tomllib.loads(brand_path.read_text("utf-8"))
    if brand.get("schema") != "grdr.brand.v1alpha1":
        raise ValueError(f"unexpected brand schema: {brand.get('schema')!r}")
    if not brand.get("identity", {}).get("namespace"):
        raise ValueError("brand contract missing identity.namespace")
    if not brand.get("identity", {}).get("domain"):
        raise ValueError("brand contract missing identity.domain")
    if "repository" in brand:
        raise ValueError("brand contract must not define [repository] (moved to dist.toml)")
    if "releases" in brand.get("hosts", {}):
        raise ValueError("brand contract must not define hosts.releases (moved to dist.toml)")
    return brand


def load_dist_contract(
    root: Path = ROOT, components_cfg: dict[str, Any] | None = None
) -> dict[str, Any]:
    cfg = components_cfg or load_components_config(root)
    rel = str(cfg.get("dist", {}).get("contract", ""))
    if not rel:
        raise ValueError("components.toml missing dist.contract path")
    dist_path = confine_repo_path(root, rel)
    dist = tomllib.loads(dist_path.read_text("utf-8"))
    if dist.get("schema") != "grdr.dist.v1alpha1":
        raise ValueError(f"unexpected dist schema: {dist.get('schema')!r}")
    brand_rel = str(cfg.get("brand", {}).get("contract", ""))
    if brand_rel and dist.get("brand_manifest") != brand_rel:
        raise ValueError(
            f"dist.toml brand_manifest ({dist.get('brand_manifest')!r}) != components.toml ({brand_rel!r})"
        )
    release_origin = str(dist.get("endpoints", {}).get("release_origin", "")).strip()
    if not release_origin.startswith("https://"):
        raise ValueError(f"dist.toml missing https:// endpoints.release_origin: {release_origin!r}")
    workflow_repo = str(dist.get("signing", {}).get("workflow_repository", "")).strip()
    if not REPO_SLUG_RE.match(workflow_repo):
        raise ValueError(f"dist.toml signing.workflow_repository invalid: {workflow_repo!r}")
    return dist


def bundle_tag_for_version(
    bundle_version: str,
    root: Path = ROOT,
    components_cfg: dict[str, Any] | None = None,
) -> str:
    brand = load_brand_contract(root, components_cfg)
    namespace = str(brand["identity"]["namespace"])
    return f"{namespace}-v{bundle_version}"


def release_uri_for_asset(
    asset_name: str,
    bundle_version: str,
    repo: str,
    root: Path = ROOT,
    components_cfg: dict[str, Any] | None = None,
) -> str:
    if not REPO_SLUG_RE.match(repo):
        raise ValueError(f"invalid repository slug: {repo!r}")
    cfg = components_cfg or load_components_config(root)
    dist = load_dist_contract(root, cfg)
    dist_repo = str(dist["signing"]["workflow_repository"]).strip()
    release_origin = str(dist["endpoints"]["release_origin"]).strip().rstrip("/")
    if repo != dist_repo:
        parsed = urlsplit(release_origin)
        if f"/{dist_repo}/" not in f"{parsed.path}/":
            raise ValueError(f"cannot substitute repo {repo!r} in endpoints.release_origin {release_origin!r}")
        new_path = parsed.path.replace(dist_repo, repo, 1)
        release_origin = urlunsplit((parsed.scheme, parsed.netloc, new_path, parsed.query, parsed.fragment)).rstrip("/")
    tag = bundle_tag_for_version(bundle_version, root=root, components_cfg=cfg)
    return f"{release_origin}/{tag}/{asset_name}"


def component_filename(
    comp: dict[str, Any], target_os: str, components_cfg: dict[str, Any]
) -> str:
    targets = components_cfg["targets"]
    if target_os not in targets:
        raise ValueError(f"unknown target OS {target_os!r} in components config")
    t_cfg = targets[target_os]
    stem = str(comp["artifact_stem"])
    kind = str(comp["kind"])
    if kind == "bin":
        return f"{stem}{t_cfg['exe_ext']}"
    if kind == "cdylib":
        return f"{t_cfg['shared_lib_prefix']}{stem}{t_cfg['shared_lib_ext']}"
    raise ValueError(f"unsupported component kind {kind!r} for {comp.get('package')}")


def components_for_os(
    components_cfg: dict[str, Any],
    target_os: str,
    archive: str | None = None,
    scope: str | None = None,
) -> list[dict[str, Any]]:
    targets = components_cfg["targets"]
    if target_os not in targets:
        raise ValueError(f"unknown target OS {target_os!r}")
    out: list[dict[str, Any]] = []
    for comp in components_cfg.get("components", []):
        if target_os not in comp.get("os", []):
            continue
        if archive is not None and archive not in comp.get("archives", []):
            continue
        if scope == "workspace" and not bool(comp.get("workspace")):
            continue
        if scope == "standalone" and bool(comp.get("workspace")):
            continue
        if scope == "fips-test" and (not bool(comp.get("workspace")) or not bool(comp.get("fips_capable"))):
            continue
        out.append(comp)
    return out


def list_packages_for(
    components_cfg: dict[str, Any],
    target_os: str,
    archive: str | None = None,
    scope: str | None = None,
) -> list[str]:
    if scope == "fips-test":
        extra = [str(p) for p in components_cfg.get("fips", {}).get("extra_test_packages", [])]
        ws = [str(c["package"]) for c in components_for_os(components_cfg, target_os, archive=archive, scope="fips-test")]
        return list(dict.fromkeys(extra + ws))
    return [str(c["package"]) for c in components_for_os(components_cfg, target_os, archive=archive, scope=scope)]


def list_standalone_entries(
    components_cfg: dict[str, Any],
    target_os: str,
    archive: str | None = None,
) -> list[dict[str, Any]]:
    return components_for_os(components_cfg, target_os, archive=archive, scope="standalone")


def installer_spec(components_cfg: dict[str, Any], installer: str) -> dict[str, Any]:
    installers = components_cfg.get("installers", {})
    if installer not in installers:
        known = ", ".join(sorted(installers)) or "<none>"
        raise ValueError(f"unknown installer {installer!r} in components config (known: {known})")
    spec = installers[installer]
    if not isinstance(spec, dict) or not spec.get("os") or not spec.get("manifest"):
        raise ValueError(f"installer {installer!r} must declare 'os' and 'manifest'")
    return spec


def components_for_installer(
    components_cfg: dict[str, Any],
    installer: str,
    scope: str | None = None,
) -> list[dict[str, Any]]:
    installer_spec(components_cfg, installer)
    out: list[dict[str, Any]] = []
    for comp in components_cfg.get("components", []):
        if installer not in comp.get("installers", []):
            continue
        if scope == "workspace" and not bool(comp.get("workspace")):
            continue
        if scope == "standalone" and bool(comp.get("workspace")):
            continue
        out.append(comp)
    return out


def list_installer_packages_for(
    components_cfg: dict[str, Any],
    installer: str,
    scope: str | None = None,
) -> list[str]:
    return [str(c["package"]) for c in components_for_installer(components_cfg, installer, scope=scope)]


def installer_expected_filenames(
    comp: dict[str, Any],
    target_os: str,
    components_cfg: dict[str, Any],
) -> list[str]:
    names = [component_filename(comp, target_os, components_cfg)]
    for alias in comp.get("aliases", []):
        alias_str = str(alias)
        if alias_str not in names:
            names.append(alias_str)
    return names


def stage_installer_bins(
    installer: str,
    target_triple: str,
    dest_dir: Path,
    root: Path = ROOT,
    components_cfg: dict[str, Any] | None = None,
    bin_dirs: list[Path] | None = None,
    target_dir_override: dict[str, Path] | None = None,
    verify_arch_fn: Callable[[Path, str], Any] | None = None,
) -> list[Path]:
    cfg = components_cfg or load_components_config(root)
    spec = installer_spec(cfg, installer)
    target_os = str(spec["os"])
    selected = components_for_installer(cfg, installer)
    if not selected:
        raise ValueError(f"no components registered for installer {installer!r} in {COMPONENTS_REL}")

    resolved_search_dirs = [Path(p) for p in (bin_dirs or [])]
    dir_cache: dict[str, Path] = dict(target_dir_override or {})
    dest_dir.mkdir(parents=True, exist_ok=True)
    staged: list[Path] = []
    staged_names: set[str] = set()

    for comp in selected:
        pkg = str(comp["package"])
        fname = component_filename(comp, target_os, cfg)
        candidates: list[Path] = []
        for sdir in resolved_search_dirs:
            candidates.append(sdir / fname)
        if not resolved_search_dirs:
            cache_key = "workspace" if comp.get("workspace") else str(comp["manifest_path"])
            if cache_key not in dir_cache:
                mpath = None if comp.get("workspace") else confine_repo_path(root, str(comp["manifest_path"]))
                dir_cache[cache_key] = _cargo_target_directory(mpath, root=root)
            candidates.append(dir_cache[cache_key] / target_triple / "release" / fname)
            candidates.append(dir_cache[cache_key] / "release" / fname)

        src = next((c for c in candidates if c.is_file()), None)
        if src is None:
            checked = ", ".join(str(c) for c in candidates)
            raise FileNotFoundError(
                f"missing required binary for installer {installer!r}: {fname} "
                f"(package {pkg!r}; searched: {checked})"
            )
        if verify_arch_fn is not None:
            verify_arch_fn(src, target_triple)

        for out_name in installer_expected_filenames(comp, target_os, cfg):
            dst = dest_dir / out_name
            shutil.copy2(src, dst)
            if os.name != "nt":
                os.chmod(dst, int(cfg["targets"][target_os].get("bin_mode", 0o755)))
            staged.append(dst)
            staged_names.add(out_name)

    manifest_rel = str(spec["manifest"])
    manifest_path = confine_repo_path(root, manifest_rel)
    fmt = str(spec.get("format", ""))
    expected_from_manifest: set[str] = set()
    if fmt in ("deb", "rpm"):
        expected_from_manifest = extract_nfpm_binaries(manifest_path)
    elif fmt == "msi":
        expected_from_manifest = extract_wix_binaries(manifest_path)
    missing_from_stage = sorted(expected_from_manifest - staged_names)
    if missing_from_stage:
        raise FileNotFoundError(
            f"missing staged binary referenced by {manifest_rel} for installer {installer!r}: {missing_from_stage}"
        )
    return staged


def archive_asset_stem(
    archive_name: str,
    bundle_version: str,
    target_triple: str,
    fips_enabled: bool,
    root: Path = ROOT,
    components_cfg: dict[str, Any] | None = None,
    brand: dict[str, Any] | None = None,
) -> str:
    cfg = components_cfg or load_components_config(root)
    brand_doc = brand or load_brand_contract(root, cfg)
    namespace = str(brand_doc["identity"]["namespace"])
    archives = cfg.get("archives", {})
    if archive_name not in archives:
        raise ValueError(f"unknown archive {archive_name!r} in components config")
    spec = archives[archive_name]
    fips_suffix = str(cfg["fips"]["asset_suffix"]) if fips_enabled else ""
    layout = str(spec.get("layout", ""))
    if layout == "archive":
        suffix = str(spec.get("suffix", ""))
        return f"{namespace}-{bundle_version}-{target_triple}{fips_suffix}{suffix}"
    if layout == "standalone":
        name_suffix = str(spec.get("name_suffix", ""))
        return f"{namespace}{name_suffix}-{bundle_version}-{target_triple}{fips_suffix}"
    raise ValueError(f"unsupported archive layout {layout!r} for {archive_name!r}")


def archive_asset_filename(
    archive_name: str,
    bundle_version: str,
    target_os: str,
    target_triple: str,
    fips_enabled: bool,
    root: Path = ROOT,
    components_cfg: dict[str, Any] | None = None,
    brand: dict[str, Any] | None = None,
) -> str:
    cfg = components_cfg or load_components_config(root)
    spec = cfg["archives"][archive_name]
    stem = archive_asset_stem(
        archive_name,
        bundle_version,
        target_triple,
        fips_enabled,
        root=root,
        components_cfg=cfg,
        brand=brand,
    )
    layout = str(spec.get("layout", ""))
    if layout == "archive":
        fmt = spec.get("formats", {}).get(target_os)
        if not fmt:
            raise ValueError(f"archive {archive_name!r} missing format for OS {target_os!r}")
        return f"{stem}.{fmt}"
    if layout == "standalone":
        ext = str(cfg["targets"][target_os]["exe_ext"])
        return f"{stem}{ext}"
    raise ValueError(f"unsupported archive layout {layout!r} for {archive_name!r}")


def list_archive_sbom_targets(
    target_os: str,
    target_triple: str,
    bundle_version: str,
    fips_enabled: bool,
    root: Path = ROOT,
    components_cfg: dict[str, Any] | None = None,
) -> list[tuple[str, str]]:
    cfg = components_cfg or load_components_config(root)
    brand = load_brand_contract(root, cfg)
    out: list[tuple[str, str]] = []
    for archive_name, spec in cfg.get("archives", {}).items():
        if not components_for_os(cfg, target_os, archive=archive_name):
            continue
        stem = archive_asset_stem(
            archive_name, bundle_version, target_triple, fips_enabled, root=root, components_cfg=cfg, brand=brand
        )
        out.append((archive_name, f"{stem}{spec['sbom_suffix']}"))
    return out


def support_triple_map(root: Path = ROOT) -> dict[str, tuple[str, str]]:
    support = tomllib.loads((root / "contracts" / "support.toml").read_text("utf-8"))
    out: dict[str, tuple[str, str]] = {}
    for os_name, spec in support.get("os", {}).items():
        if not isinstance(spec, dict):
            continue
        for triple in spec.get("architectures", []):
            arch = str(triple).split("-", 1)[0]
            out[str(triple)] = (str(os_name), arch)
    return out


def classify_artefact_name(
    name: str,
    bundle_version: str,
    root: Path = ROOT,
    components_cfg: dict[str, Any] | None = None,
    brand: dict[str, Any] | None = None,
) -> tuple[str, str, str] | None:
    cfg = components_cfg or load_components_config(root)
    brand_doc = brand or load_brand_contract(root, cfg)
    namespace = str(brand_doc["identity"]["namespace"])
    fips_suffix = str(cfg["fips"]["asset_suffix"])
    triple_map = support_triple_map(root)

    # Signature sidecars bind to their parent via sigstore_bundle rather than standalone entries.
    for p_suffix in cfg.get("artefact_kinds", {}).get("provenance", {}).get("suffixes", []):
        if name.endswith(str(p_suffix)):
            return None

    def _infer_os_arch(filename: str) -> tuple[str, str]:
        for triple, (os_k, arch_k) in triple_map.items():
            if triple in filename:
                return os_k, arch_k
        os_k = (
            "linux"
            if "linux" in filename
            else ("macos" if "darwin" in filename else ("windows" if "windows" in filename else "any"))
        )
        arch_k = "aarch64" if "aarch64" in filename else ("x86_64" if "x86_64" in filename else "noarch")
        return os_k, arch_k

    # Check longest explicit suffixes first so compound suffixes (.o.manifest.json) precede .o.
    suffix_pairs: list[tuple[str, str]] = []
    for key, spec in cfg.get("artefact_kinds", {}).items():
        if key == "provenance":
            continue
        kind_name = str(spec["kind"])
        for suf in spec.get("suffixes", []):
            suffix_pairs.append((str(suf), kind_name))
    suffix_pairs.sort(key=lambda item: len(item[0]), reverse=True)
    for suf, kind_name in suffix_pairs:
        if name.endswith(suf):
            os_k, arch_k = _infer_os_arch(name)
            return kind_name, os_k, arch_k

    ver_prefix = re.escape(f"-{bundle_version}-")
    for spec in cfg.get("archives", {}).values():
        layout = str(spec.get("layout", ""))
        kind_name = str(spec["kind"])
        if layout == "archive":
            arc_suffix = str(spec.get("suffix", ""))
            for os_name, fmt in spec.get("formats", {}).items():
                ext = f".{fmt}"
                if not name.endswith(ext):
                    continue
                pattern = re.compile(
                    rf"^{re.escape(namespace)}{ver_prefix}(?P<triple>[A-Za-z0-9_.-]+?)"
                    rf"(?:{re.escape(fips_suffix)})?{re.escape(arc_suffix)}{re.escape(ext)}\Z"
                )
                m = pattern.match(name)
                if not m:
                    continue
                triple = m.group("triple")
                if triple in triple_map and triple_map[triple][0] == os_name:
                    return kind_name, os_name, triple_map[triple][1]
                os_k, arch_k = _infer_os_arch(triple)
                if os_k == os_name:
                    return kind_name, os_k, arch_k
        elif layout == "standalone":
            name_suffix = str(spec.get("name_suffix", ""))
            prefix = f"{namespace}{name_suffix}-{bundle_version}-"
            if not name.startswith(prefix):
                continue
            rest = name[len(prefix) :]
            for os_name, t_cfg in cfg.get("targets", {}).items():
                exe_ext = str(t_cfg.get("exe_ext", ""))
                if exe_ext and not rest.endswith(exe_ext):
                    continue
                if not exe_ext and any(
                    str(other.get("exe_ext", "")) and rest.endswith(str(other["exe_ext"]))
                    for other_os, other in cfg.get("targets", {}).items()
                    if other_os != os_name
                ):
                    continue
                candidate = rest[: -len(exe_ext)] if (exe_ext and rest.endswith(exe_ext)) else rest
                triple = (
                    candidate[: -len(fips_suffix)]
                    if candidate.endswith(fips_suffix)
                    else candidate
                )
                if triple in triple_map and triple_map[triple][0] == os_name:
                    return kind_name, os_name, triple_map[triple][1]
                if not exe_ext:
                    os_k, arch_k = _infer_os_arch(triple)
                    if os_k == os_name:
                        return kind_name, os_k, arch_k
    return None


def _cargo_target_directory(manifest_path: Path | None, root: Path = ROOT) -> Path:
    env_dir = os.environ.get("CARGO_TARGET_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    cmd = ["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"]
    if manifest_path is not None:
        cmd.extend(["--manifest-path", str(manifest_path)])
    proc = subprocess.run(cmd, cwd=root, capture_output=True, encoding="utf-8", check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"cargo metadata target_directory lookup failed: {(proc.stderr or '').strip()}")
    return Path(json.loads(proc.stdout)["target_directory"])


def resolve_built_component_paths(
    target_os: str,
    target_triple: str,
    root: Path = ROOT,
    components_cfg: dict[str, Any] | None = None,
    target_dir_override: dict[str, Path] | None = None,
) -> list[tuple[dict[str, Any], Path]]:
    cfg = components_cfg or load_components_config(root)
    selected = components_for_os(cfg, target_os)
    dir_cache: dict[str, Path] = dict(target_dir_override or {})
    results: list[tuple[dict[str, Any], Path]] = []
    for comp in selected:
        cache_key = "workspace" if comp.get("workspace") else str(comp["manifest_path"])
        if cache_key not in dir_cache:
            mpath = None if comp.get("workspace") else confine_repo_path(root, str(comp["manifest_path"]))
            dir_cache[cache_key] = _cargo_target_directory(mpath, root=root)
        fname = component_filename(comp, target_os, cfg)
        results.append((comp, dir_cache[cache_key] / target_triple / "release" / fname))
    return results


def load_wix_service_vars(root: Path = ROOT) -> dict[str, str]:
    services_path = confine_repo_path(root, WINDOWS_SERVICES_REL)
    if not services_path.is_file():
        return {}
    decl = json.loads(services_path.read_text("utf-8"))
    wsl_plugin = decl.get("wsl_plugin", {})
    dll_name = wsl_plugin.get("dll_name")
    if not isinstance(dll_name, str) or not dll_name.strip():
        raise ValueError(f"{WINDOWS_SERVICES_REL} missing wsl_plugin.dll_name")
    return {"WindowsWslPluginDll": dll_name.strip()}


def extract_wix_binaries(path: Path, wix_vars: dict[str, str] | None = None) -> set[str]:
    resolved_vars = load_wix_service_vars(ROOT) if wix_vars is None else wix_vars
    tree = ET.parse(path)
    names: set[str] = set()
    for elem in tree.getroot().iter():
        if not elem.tag.endswith("File"):
            continue
        src = elem.attrib.get("Source", "")
        if "$(var.BinDir)" not in src:
            continue
        leaf = src.replace("\\", "/").rsplit("/", 1)[-1].strip()
        if leaf and resolved_vars:
            leaf = WIX_VAR_REF_RE.sub(
                lambda match: resolved_vars.get(match.group(1), match.group(0)),
                leaf,
            )
        if leaf:
            names.add(leaf)
    return names


def extract_nfpm_binaries(path: Path) -> set[str]:
    return set(NFPM_BIN_SRC_RE.findall(path.read_text("utf-8")))


def check_component_manifest_drift(
    root: Path = ROOT,
    components_path: Path | None = None,
    wix_paths: list[Path] | None = None,
    nfpm_paths: list[Path] | None = None,
) -> list[str]:
    cfg = load_components_config(root, components_path=components_path)
    known: set[str] = set()
    for comp in cfg.get("components", []):
        known.add(str(comp["artifact_stem"]))
        known.add(str(comp["package"]))
        for os_name in comp.get("os", []):
            known.add(component_filename(comp, str(os_name), cfg))
        for alias in comp.get("aliases", []):
            known.add(str(alias))

    drift_cfg = cfg.get("drift_checks", {})
    w_paths = (
        wix_paths
        if wix_paths is not None
        else [confine_repo_path(root, p) for p in drift_cfg.get("wix_manifests", [])]
    )
    n_paths = (
        nfpm_paths
        if nfpm_paths is not None
        else [confine_repo_path(root, p) for p in drift_cfg.get("nfpm_manifests", [])]
    )

    wix_vars = load_wix_service_vars(root)
    referenced: set[str] = set()
    for wp in w_paths:
        referenced |= extract_wix_binaries(wp, wix_vars=wix_vars)
    for np in n_paths:
        referenced |= extract_nfpm_binaries(np)

    missing = sorted(referenced - known)
    if missing:
        raise ValueError(f"packaging manifests reference programs absent from components.toml: {missing}")

    if wix_paths is None and nfpm_paths is None and isinstance(cfg.get("installers"), dict):
        for inst_id, inst_spec in cfg["installers"].items():
            fmt = str(inst_spec.get("format", ""))
            manifest_path = confine_repo_path(root, str(inst_spec["manifest"]))
            os_name = str(inst_spec["os"])
            declared_bins: set[str] = set()
            for comp in components_for_installer(cfg, str(inst_id)):
                declared_bins.update(installer_expected_filenames(comp, os_name, cfg))
            if fmt in ("deb", "rpm"):
                manifest_bins = extract_nfpm_binaries(manifest_path)
            elif fmt == "msi":
                manifest_bins = extract_wix_binaries(manifest_path)
            else:
                continue
            extra_in_manifest = sorted(manifest_bins - declared_bins)
            if extra_in_manifest:
                raise ValueError(
                    f"{inst_spec['manifest']} references binaries not registered for installer {inst_id!r} in components.toml: {extra_in_manifest}"
                )
            missing_in_manifest = sorted(
                component_filename(comp, os_name, cfg)
                for comp in components_for_installer(cfg, str(inst_id))
                if not any(
                    fname in manifest_bins
                    for fname in installer_expected_filenames(comp, os_name, cfg)
                )
            )
            if missing_in_manifest:
                raise ValueError(
                    f"{inst_spec['manifest']} omits components registered for installer {inst_id!r} in components.toml: {missing_in_manifest}"
                )

    return sorted(referenced)


def validate_components_config(
    root: Path = ROOT, components_path: Path | None = None
) -> dict[str, Any]:
    cfg = load_components_config(root, components_path=components_path)
    load_brand_contract(root, cfg)
    load_dist_contract(root, cfg)
    targets = cfg.get("targets", {})
    archives = cfg.get("archives", {})
    if not targets or not archives or not cfg.get("artefact_kinds"):
        raise ValueError("components.toml must declare targets, archives, and artefact_kinds")
    seen_pkgs: set[str] = set()
    user_count = 0
    server_count = 0
    for comp in cfg.get("components", []):
        for field in REQUIRED_COMPONENT_FIELDS:
            if field not in comp:
                raise ValueError(f"component entry missing field {field!r}: {comp}")
        pkg = str(comp["package"])
        if pkg in seen_pkgs:
            raise ValueError(f"duplicate component package in components.toml: {pkg}")
        seen_pkgs.add(pkg)
        mpath = confine_repo_path(root, str(comp["manifest_path"]))
        if not mpath.is_file():
            raise FileNotFoundError(f"component Cargo.toml missing: {mpath}")
        cargo_doc = tomllib.loads(mpath.read_text("utf-8"))
        actual_pkg = str(cargo_doc.get("package", {}).get("name", ""))
        if actual_pkg != pkg:
            raise ValueError(f"{comp['manifest_path']} declares package {actual_pkg!r}, expected {pkg!r}")
        if not bool(comp["workspace"]) and not (mpath.parent / "Cargo.lock").is_file():
            raise FileNotFoundError(f"standalone component missing Cargo.lock next to {mpath}")
        for os_name in comp["os"]:
            if os_name not in targets:
                raise ValueError(f"component {pkg} declares unknown OS {os_name!r}")
        for arc in comp["archives"]:
            if arc not in archives:
                raise ValueError(f"component {pkg} declares unknown archive {arc!r}")
        for inst in comp.get("installers", []):
            inst_spec = installer_spec(cfg, str(inst))
            _ = component_filename(comp, str(inst_spec["os"]), cfg)
        if "user" in comp["archives"]:
            user_count += 1
        if "server" in comp["archives"]:
            server_count += 1
    referenced = check_component_manifest_drift(root=root, components_path=components_path)
    return {
        "component_count": len(seen_pkgs),
        "user_count": user_count,
        "server_count": server_count,
        "packaging_referenced": len(referenced),
    }
