# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Build and stage native OS installers (.deb, .rpm, .msi, .pkg) from components.toml."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import xml.etree.ElementTree as ET

_ROOT = Path(__file__).resolve().parents[2]
_RELEASE_DIR = _ROOT / "deploy" / "release"
if str(_RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(_RELEASE_DIR))

from component_tools import (  # noqa: E402
    component_filename,
    confine_repo_path,
    load_brand_contract,
    load_components_config,
)
from installer_tools import (  # noqa: E402
    components_for_installer,
    installer_spec,
    stage_installer_bins,
)
from sbom_tools import verify_binary_architecture  # noqa: E402


_NFPM_ENVSUBST_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
_NFPM_REL_PATH_RE = re.compile(
    r'^(\s*(?:-\s*)?(?:src|postinstall|preremove|postremove):\s*")([^"]+)("\s*)$'
)


def _render_nfpm_manifest(
    manifest_path: Path,
    env: dict[str, str],
    out_file: Path,
    root: Path = _ROOT,
) -> Path:
    def replace_var(match: re.Match[str]) -> str:
        name = match.group(1)
        default = match.group(2)
        val = env.get(name, "")
        if val:
            return val
        if default is not None:
            return default
        raise ValueError(f"{manifest_path}: required environment variable {name!r} is unset")

    rendered = _NFPM_ENVSUBST_RE.sub(replace_var, manifest_path.read_text("utf-8"))
    out_lines: list[str] = []
    for line in rendered.splitlines():
        m = _NFPM_REL_PATH_RE.match(line)
        if m:
            raw_p = m.group(2)
            if not Path(raw_p).is_absolute() and (root / raw_p).exists():
                line = f"{m.group(1)}{(root / raw_p).resolve().as_posix()}{m.group(3)}"
        out_lines.append(line)
    out_file.write_bytes(("\n".join(out_lines) + "\n").encode("utf-8"))
    return out_file


def _default_nfpm_path() -> Path | None:
    local = _ROOT / "target" / "tools" / "bin" / "nfpm"
    if local.is_file():
        return local
    found = shutil.which("nfpm")
    return Path(found) if found else None


def _run_checked(cmd: list[str], env: dict[str, str] | None = None, cwd: Path = _ROOT) -> None:
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"command {cmd!r} failed ({proc.returncode}): {detail}")


def _copy_mode(src: Path, dst: Path, mode: int) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    if os.name != "nt":
        os.chmod(dst, mode)


def build_nfpm_package(
    fmt: str,
    version: str,
    arch: str,
    target_triple: str,
    out_dir: Path,
    bin_dirs: list[Path],
    nfpm_bin: Path | None = None,
    server: bool = False,
    verify_arch: bool = True,
) -> Path:
    if fmt not in ("deb", "rpm"):
        raise ValueError(f"unsupported nfpm format {fmt!r}")
    installer_id = f"{fmt}-server" if server else fmt
    nfpm = nfpm_bin or _default_nfpm_path()
    if nfpm is None or not nfpm.is_file():
        raise FileNotFoundError(f"pinned nfpm binary not found (checked {nfpm})")

    cfg = load_components_config(_ROOT)
    spec = installer_spec(cfg, installer_id)
    brand = load_brand_contract(_ROOT, cfg)
    ns = str(brand["identity"]["namespace"])
    pkg_base = f"{ns}-server" if server else ns

    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"grdr-{installer_id}-stage-") as tmp:
        staged_dir = Path(tmp) / "bin"
        verify_fn = verify_binary_architecture if verify_arch else None
        stage_installer_bins(
            installer=installer_id,
            target_triple=target_triple,
            dest_dir=staged_dir,
            root=_ROOT,
            components_cfg=cfg,
            bin_dirs=bin_dirs,
            verify_arch_fn=verify_fn,
        )
        out_name = (
            f"{pkg_base}_{version}_{arch}.deb"
            if fmt == "deb"
            else f"{pkg_base}-{version}-1.{arch}.rpm"
        )
        out_path = out_dir / out_name
        env = os.environ.copy()
        env["GRDR_VERSION"] = version
        env["GRDR_BIN_DIR"] = str(staged_dir)
        env["NFPM_ARCH"] = arch
        manifest_path = confine_repo_path(_ROOT, str(spec["manifest"]))
        rendered_manifest = _render_nfpm_manifest(
            manifest_path, env, Path(tmp) / "nfpm.rendered.yaml", root=_ROOT
        )
        _run_checked(
            [str(nfpm), "package", "-f", str(rendered_manifest), "-p", fmt, "-t", str(out_path)],
            env=env,
        )
    if not out_path.is_file():
        raise FileNotFoundError(f"nfpm did not produce expected archive {out_path}")
    return out_path


def _product_stem(brand: dict[str, object]) -> str:
    identity = brand["identity"]
    if not isinstance(identity, dict):
        raise ValueError("brand identity must be a table")
    return "".join(str(identity["product_name"]).split())


def build_msi_package(
    version: str,
    arch: str,
    target_triple: str,
    out_dir: Path,
    bin_dirs: list[Path],
    verify_arch: bool = True,
) -> Path:
    cfg = load_components_config(_ROOT)
    brand = load_brand_contract(_ROOT, cfg)
    product_stem = _product_stem(brand)
    out_dir.mkdir(parents=True, exist_ok=True)
    wixproj = _ROOT / "deploy" / "packaging" / "wix" / "Package.wixproj"
    if not wixproj.is_file():
        raise FileNotFoundError(f"missing WiX project: {wixproj}")

    with tempfile.TemporaryDirectory(prefix="grdr-msi-stage-") as tmp:
        tmp_path = Path(tmp)
        staged_dir = tmp_path / "bin"
        wix_out = tmp_path / "out"
        wix_obj = tmp_path / "obj"
        verify_fn = verify_binary_architecture if verify_arch else None
        stage_installer_bins(
            installer="msi",
            target_triple=target_triple,
            dest_dir=staged_dir,
            root=_ROOT,
            components_cfg=cfg,
            bin_dirs=bin_dirs,
            verify_arch_fn=verify_fn,
        )
        _run_checked(
            [
                "dotnet",
                "build",
                str(wixproj),
                "-c",
                "Release",
                "-p:RestoreLockedMode=true",
                f"-p:InstallerPlatform={arch}",
                f"-p:ProductVersion={version}",
                f"-p:BinDir={staged_dir}",
                f"-p:OutputPath={wix_out}{os.sep}",
                f"-p:BaseIntermediateOutputPath={wix_obj}{os.sep}",
            ]
        )
        output_name = (ET.parse(wixproj).findtext(".//OutputName") or "").strip() or product_stem
        built_msi = wix_out / f"{output_name}.msi"
        if not built_msi.is_file():
            raise FileNotFoundError(f"WiX build succeeded without producing {built_msi}")
        dest_msi = out_dir / f"{product_stem}-{version}-{arch}.msi"
        shutil.copy2(built_msi, dest_msi)
    return dest_msi


def _read_launchd_label(plist_path: Path) -> str:
    with plist_path.open("rb") as fh:
        data = plistlib.load(fh)
    label = str(data.get("Label", "")).strip()
    if not label:
        raise ValueError(f"{plist_path} missing Label")
    return label


def _stamp_distribution_xml(dist_src: Path, version: str) -> tuple[str, dict[str, str]]:
    tree = ET.parse(dist_src)
    root = tree.getroot()
    pkg_ids: dict[str, str] = {}
    for ref in root.findall("pkg-ref"):
        ref_id = ref.attrib.get("id", "").strip()
        target_pkg = (ref.text or "").strip().lstrip("#")
        if ref_id and target_pkg:
            pkg_ids[target_pkg] = ref_id
        ref.attrib["version"] = version
    return ET.tostring(root, encoding="unicode"), pkg_ids


def build_macos_pkg(
    version: str,
    arch: str,
    target_triple: str,
    out_dir: Path,
    bin_dirs: list[Path],
    verify_arch: bool = True,
) -> Path:
    cfg = load_components_config(_ROOT)
    spec = installer_spec(cfg, "pkg")
    brand = load_brand_contract(_ROOT, cfg)
    ns = str(brand["identity"]["namespace"])
    os_ident = brand.get("os_identity", {})
    daemon_label = str(os_ident["macos_daemon_label"])
    agent_label = str(os_ident["macos_agent_label"])
    app_components = {str(name) for name in spec.get("app_components", [])}

    product_name = str(brand["identity"]["product_name"])
    product_stem = _product_stem(brand)
    info_plist_src = _ROOT / "platform" / "macos" / "ContainerApp" / "Info.plist"
    with info_plist_src.open("rb") as fh:
        info_plist = plistlib.load(fh)
    bundle_name = str(info_plist.get("CFBundleName") or product_name)
    bundle_exec = str(info_plist.get("CFBundleExecutable") or product_stem)

    daemon_plist_src = _ROOT / "deploy" / "packaging" / "launchd" / f"{daemon_label}.plist"
    agent_plist_src = _ROOT / "deploy" / "packaging" / "launchd" / f"{agent_label}.plist"
    dist_src = confine_repo_path(_ROOT, str(spec["manifest"]))
    scripts_dir = _ROOT / "deploy" / "packaging" / "macos-pkg" / "scripts"
    if _read_launchd_label(daemon_plist_src) != daemon_label:
        raise ValueError(f"{daemon_plist_src} Label disagrees with brand.toml {daemon_label!r}")
    if _read_launchd_label(agent_plist_src) != agent_label:
        raise ValueError(f"{agent_plist_src} Label disagrees with brand.toml {agent_label!r}")

    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="grdr-pkg-stage-") as tmp:
        tmp_path = Path(tmp)
        staged_dir = tmp_path / "staged-bin"
        verify_fn = verify_binary_architecture if verify_arch else None
        stage_installer_bins(
            installer="pkg",
            target_triple=target_triple,
            dest_dir=staged_dir,
            root=_ROOT,
            components_cfg=cfg,
            bin_dirs=bin_dirs,
            verify_arch_fn=verify_fn,
        )

        core_root = tmp_path / "core-root"
        core_bin_dir = core_root / "Library" / "Application Support" / ns / "bin"
        core_daemon_dir = core_root / "Library" / "LaunchDaemons"
        desktop_root = tmp_path / "desktop-root"
        app_contents = desktop_root / "Applications" / f"{bundle_name}.app" / "Contents"
        app_macos = app_contents / "MacOS"
        agent_dir = desktop_root / "Library" / "LaunchAgents"

        for comp in components_for_installer(cfg, "pkg"):
            pkg = str(comp["package"])
            fname = component_filename(comp, "macos", cfg)
            src = staged_dir / fname
            if pkg in app_components:
                dst_name = bundle_exec if pkg == "grdr-desktop" else fname
                _copy_mode(src, app_macos / dst_name, 0o755)
            else:
                _copy_mode(src, core_bin_dir / fname, 0o755)

        _copy_mode(daemon_plist_src, core_daemon_dir / daemon_plist_src.name, 0o644)
        project_root_src = _ROOT / "deploy" / "release" / "tuf" / "1.root.json"
        if not project_root_src.is_file():
            raise FileNotFoundError(f"TUF project root metadata not found: {project_root_src}")
        _copy_mode(project_root_src, core_root / "Library" / "Application Support" / ns / "project-root.json", 0o644)
        _copy_mode(agent_plist_src, agent_dir / agent_plist_src.name, 0o644)

        stamped_info = dict(info_plist)
        stamped_info["CFBundleShortVersionString"] = version
        stamped_info["CFBundleVersion"] = version
        app_contents.mkdir(parents=True, exist_ok=True)
        with (app_contents / "Info.plist").open("wb") as fh:
            plistlib.dump(stamped_info, fh)
        if os.name != "nt":
            os.chmod(app_contents / "Info.plist", 0o644)

        dist_xml_text, pkg_ids = _stamp_distribution_xml(dist_src, version)
        core_pkg_name = f"{ns}-core.pkg"
        desktop_pkg_name = f"{ns}-desktop.pkg"
        core_id = pkg_ids.get(core_pkg_name)
        desktop_id = pkg_ids.get(desktop_pkg_name)
        if not core_id or not desktop_id:
            raise ValueError(f"{dist_src} must declare pkg-ref for {core_pkg_name} and {desktop_pkg_name}")

        pkg_work = tmp_path / "pkgs"
        pkg_work.mkdir(parents=True, exist_ok=True)
        pkg_scripts = pkg_work / "scripts"
        pkg_scripts.mkdir(parents=True, exist_ok=True)
        for src_script in sorted(scripts_dir.iterdir()):
            if src_script.is_file():
                dst_script = pkg_scripts / src_script.name
                shutil.copy2(src_script, dst_script)
                if os.name == "posix":
                    os.chmod(dst_script, 0o755)
        _run_checked(
            [
                "pkgbuild",
                "--root",
                str(core_root),
                "--identifier",
                core_id,
                "--version",
                version,
                "--ownership",
                "recommended",
                "--scripts",
                str(pkg_scripts),
                "--install-location",
                "/",
                str(pkg_work / core_pkg_name),
            ]
        )
        _run_checked(
            [
                "pkgbuild",
                "--root",
                str(desktop_root),
                "--identifier",
                desktop_id,
                "--version",
                version,
                "--ownership",
                "recommended",
                "--install-location",
                "/",
                str(pkg_work / desktop_pkg_name),
            ]
        )
        dist_out = tmp_path / "distribution.xml"
        dist_out.write_text('<?xml version="1.0" encoding="utf-8"?>\n' + dist_xml_text + "\n", "utf-8")
        out_pkg = out_dir / f"{product_stem}-{version}-{arch}.pkg"
        _run_checked(
            [
                "productbuild",
                "--distribution",
                str(dist_out),
                "--package-path",
                str(pkg_work),
                "--version",
                version,
                str(out_pkg),
            ]
        )
    if not out_pkg.is_file():
        raise FileNotFoundError(f"productbuild did not produce expected package {out_pkg}")
    return out_pkg


def compute_smoke_versions(root: Path = _ROOT) -> tuple[str, str]:
    """The manifest version and its next patch. Both packages come from the same tree, so the
    smoke proves the package manager accepts a version bump over a running install, not an
    upgrade from a published release (none exists before the first release)."""
    manifest_path = root / "deploy" / "release" / ".release-please-manifest.json"
    manifest = json.loads(manifest_path.read_text("utf-8"))
    base = str(manifest.get("programs/grdr") or manifest.get(".") or "").strip()
    parts = base.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        raise ValueError(f"unexpected base version {base!r} in {manifest_path}")
    major, minor, patch = int(parts[0]), int(parts[1]), int(parts[2])
    return f"{major}.{minor}.{patch}", f"{major}.{minor}.{patch + 1}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build OS installer packages.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sv = sub.add_parser("smoke-versions")
    sv.add_argument("--github-output", type=Path)

    for cmd_name in ("build-deb", "build-rpm"):
        p = sub.add_parser(cmd_name)
        p.add_argument("--version", required=True)
        p.add_argument("--arch", required=True)
        p.add_argument("--target", required=True)
        p.add_argument("--out-dir", type=Path, required=True)
        p.add_argument("--bin-dir", type=Path, action="append", default=[])
        p.add_argument("--nfpm", type=Path)
        p.add_argument("--server", action="store_true")
        p.add_argument("--no-verify-arch", action="store_true")

    bm = sub.add_parser("build-msi")
    bm.add_argument("--version", required=True)
    bm.add_argument("--arch", choices=["x64", "arm64"], default="x64")
    bm.add_argument("--target", required=True)
    bm.add_argument("--out-dir", type=Path, required=True)
    bm.add_argument("--bin-dir", type=Path, action="append", default=[])
    bm.add_argument("--no-verify-arch", action="store_true")

    bp = sub.add_parser("build-pkg")
    bp.add_argument("--version", required=True)
    bp.add_argument("--arch", choices=["arm64", "x86_64"], default="arm64")
    bp.add_argument("--target", required=True)
    bp.add_argument("--out-dir", type=Path, required=True)
    bp.add_argument("--bin-dir", type=Path, action="append", default=[])
    bp.add_argument("--no-verify-arch", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "smoke-versions":
            v_old, v_new = compute_smoke_versions(_ROOT)
            if args.github_output is not None:
                args.github_output.parent.mkdir(parents=True, exist_ok=True)
                with args.github_output.open("a", encoding="utf-8") as fh:
                    fh.write(f"version_old={v_old}\nversion_new={v_new}\n")
            print(f"{v_old}\t{v_new}")
            return 0
        if args.cmd in ("build-deb", "build-rpm"):
            out = build_nfpm_package(
                fmt="deb" if args.cmd == "build-deb" else "rpm",
                version=args.version,
                arch=args.arch,
                target_triple=args.target,
                out_dir=args.out_dir,
                bin_dirs=args.bin_dir,
                nfpm_bin=args.nfpm,
                server=args.server,
                verify_arch=not args.no_verify_arch,
            )
            print(f"{args.cmd} PASS ({out})")
            return 0
        if args.cmd == "build-msi":
            out = build_msi_package(
                version=args.version,
                arch=args.arch,
                target_triple=args.target,
                out_dir=args.out_dir,
                bin_dirs=args.bin_dir,
                verify_arch=not args.no_verify_arch,
            )
            print(f"build-msi PASS ({out})")
            return 0
        if args.cmd == "build-pkg":
            out = build_macos_pkg(
                version=args.version,
                arch=args.arch,
                target_triple=args.target,
                out_dir=args.out_dir,
                bin_dirs=args.bin_dir,
                verify_arch=not args.no_verify_arch,
            )
            print(f"build-pkg PASS ({out})")
            return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
