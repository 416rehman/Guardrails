# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Reproducible archive packing, unpacking, rebuilder verification, and bundle completeness."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
from typing import Any
import zipfile

from component_tools import (
    ROOT,
    archive_asset_filename,
    archive_asset_stem,
    classify_artefact_name,
    components_for_os,
    load_brand_contract,
    load_components_config,
    resolve_built_component_paths,
    sha256_file,
    support_triple_map,
)

ZIP_EPOCH_FLOOR = 315532800


def _zip_datetime(source_date_epoch: int) -> tuple[int, int, int, int, int, int]:
    dt = datetime.fromtimestamp(max(ZIP_EPOCH_FLOOR, int(source_date_epoch)), tz=timezone.utc)
    return (dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second)


def _run_zstd(args: list[str], failure_label: str) -> None:
    zstd_bin = shutil.which("zstd")
    if not zstd_bin:
        raise RuntimeError(f"zstd binary is required to {failure_label}")
    proc = subprocess.run([zstd_bin, *args], capture_output=True, encoding="utf-8", check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"zstd {failure_label} failed ({proc.returncode}): {(proc.stderr or '').strip()}")


def write_deterministic_tar(
    tar_path: Path,
    top_dir: str,
    files: list[tuple[str, Path, int]],
    source_date_epoch: int,
) -> None:
    epoch = max(0, int(source_date_epoch))
    tar_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for arc_name, src_path, mode in sorted(files, key=lambda item: item[0]):
            info = tarfile.TarInfo(name=f"{top_dir}/{arc_name}")
            info.size = src_path.stat().st_size
            info.mtime = epoch
            info.mode = mode
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            with src_path.open("rb") as fh:
                tf.addfile(info, fh)


def write_reproducible_archive(
    archive_path: Path,
    fmt: str,
    top_dir: str,
    files: list[tuple[str, Path, int]],
    source_date_epoch: int,
    *,
    zstd_level: int = 19,
) -> None:
    if isinstance(zstd_level, bool) or not isinstance(zstd_level, int) or not (1 <= zstd_level <= 19):
        raise ValueError(f"zstd_level must be an integer between 1 and 19, got {zstd_level!r}")
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    ordered = sorted(files, key=lambda item: item[0])
    if fmt == "zip":
        dt_tuple = _zip_datetime(source_date_epoch)
        with zipfile.ZipFile(archive_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for arc_name, src_path, mode in ordered:
                zi = zipfile.ZipInfo(filename=f"{top_dir}/{arc_name}", date_time=dt_tuple)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.create_system = 3
                zi.external_attr = (mode & 0xFFFF) << 16
                zf.writestr(zi, src_path.read_bytes())
        return
    if fmt == "tar.zst":
        with tempfile.TemporaryDirectory() as tmp:
            tar_tmp = Path(tmp) / f"{top_dir}.tar"
            write_deterministic_tar(tar_tmp, top_dir, ordered, source_date_epoch)
            _run_zstd(
                ["-q", "-f", f"-{zstd_level}", "--threads=1", str(tar_tmp), "-o", str(archive_path)],
                "compress .tar.zst",
            )
        return
    raise ValueError(f"unsupported reproducible archive format {fmt!r}")


def _extract_tar_safely(tf: tarfile.TarFile, dest_dir: Path) -> None:
    if hasattr(tarfile, "data_filter"):
        tf.extractall(dest_dir, filter="data")
        return
    dest_resolved = dest_dir.resolve()
    for member in tf.getmembers():
        if member.name.startswith(("/", "\\")) or Path(member.name).is_absolute():
            raise ValueError(f"tar member uses absolute path: {member.name}")
        target = (dest_resolved / member.name).resolve()
        if not target.is_relative_to(dest_resolved):
            raise ValueError(f"tar member escapes target dir: {member.name}")
        if member.isdir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        if not member.isreg():
            raise ValueError(f"tar member uses unsupported file type: {member.name}")
        target.parent.mkdir(parents=True, exist_ok=True)
        src = tf.extractfile(member)
        if src is None:
            raise ValueError(f"tar member unreadable: {member.name}")
        with src, target.open("wb") as dst:
            shutil.copyfileobj(src, dst)
        target.chmod(member.mode & 0o777)


def unpack_archive(archive_path: Path, dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    name = archive_path.name
    if name.endswith(".zip"):
        with zipfile.ZipFile(archive_path, mode="r") as zf:
            dest_resolved = dest_dir.resolve()
            for member in zf.infolist():
                target = (dest_resolved / member.filename).resolve()
                if not target.is_relative_to(dest_resolved):
                    raise ValueError(f"zip member escapes target dir: {member.filename}")
            zf.extractall(dest_dir)
        return dest_dir
    if name.endswith(".tar.zst"):
        with tempfile.TemporaryDirectory() as tmp:
            tar_tmp = Path(tmp) / "unpacked.tar"
            _run_zstd(["-d", "-q", "-f", str(archive_path), "-o", str(tar_tmp)], "decompress .tar.zst")
            with tarfile.open(tar_tmp, mode="r:") as tf:
                _extract_tar_safely(tf, dest_dir)
        return dest_dir
    if name.endswith(".tar"):
        with tarfile.open(archive_path, mode="r:") as tf:
            _extract_tar_safely(tf, dest_dir)
        return dest_dir
    raise ValueError(f"unsupported archive extension for unpack: {name}")


def pack_release_assets(
    target_os: str,
    target_triple: str,
    bundle_version: str,
    fips_enabled: bool,
    source_date_epoch: int,
    out_dir: Path,
    root: Path = ROOT,
    verify_arch_fn: Any = None,
    target_dir_override: dict[str, Path] | None = None,
) -> list[Path]:
    cfg = load_components_config(root)
    brand = load_brand_contract(root, cfg)
    if target_os == "macos" and fips_enabled:
        raise ValueError("macOS carries no FIPS build or claim")
    resolved = resolve_built_component_paths(
        target_os, target_triple, root=root, components_cfg=cfg, target_dir_override=target_dir_override
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    t_cfg = cfg["targets"][target_os]
    verified: list[tuple[dict[str, Any], Path, str, str, int]] = []
    for comp, bin_path in resolved:
        if not bin_path.is_file():
            raise FileNotFoundError(f"expected built component missing: {bin_path}")
        if verify_arch_fn is not None:
            verify_arch_fn(bin_path, target_triple)
        mode = int(t_cfg["lib_mode"] if comp["kind"] == "cdylib" else t_cfg["bin_mode"])
        verified.append((comp, bin_path, bin_path.name, sha256_file(bin_path), mode))

    for archive_name, spec in cfg.get("archives", {}).items():
        members = [item for item in verified if archive_name in item[0].get("archives", [])]
        if not members:
            continue
        stem = archive_asset_stem(
            archive_name, bundle_version, target_triple, fips_enabled, root=root, components_cfg=cfg, brand=brand
        )
        layout = str(spec["layout"])
        if layout == "archive":
            fmt = str(spec["formats"][target_os])
            arc_path = out_dir / f"{stem}.{fmt}"
            write_reproducible_archive(
                arc_path, fmt, stem, [(fname, path, mode) for _, path, fname, _, mode in members], source_date_epoch
            )
            written.append(arc_path)
            sum_lines = "".join(f"{digest}  {fname}\n" for _, _, fname, digest, _ in sorted(members, key=lambda x: x[2]))
            sum_path = out_dir / f"{stem}{spec['checksum_suffix']}"
            sum_path.write_text(sum_lines, "utf-8")
            written.append(sum_path)
        elif layout == "standalone":
            if len(members) != 1:
                raise ValueError(f"standalone archive {archive_name!r} expects exactly 1 component for {target_os}")
            _, src_path, _, digest, mode = members[0]
            dest_name = f"{stem}{t_cfg['exe_ext']}"
            dest_path = out_dir / dest_name
            shutil.copy2(src_path, dest_path)
            dest_path.chmod(mode)
            written.append(dest_path)
            sum_path = out_dir / f"{stem}{spec['checksum_suffix']}"
            sum_path.write_text(f"{digest}  {dest_name}\n", "utf-8")
            written.append(sum_path)
        else:
            raise ValueError(f"unsupported archive layout {layout!r}")
    return written


def _verify_single_rebuilder_target(
    cfg: dict[str, Any],
    brand: dict[str, Any],
    target_os: str,
    target_triple: str,
    bundle_version: str,
    fips_enabled: bool,
    primary_dir: Path,
    label: str,
    built: list[tuple[dict[str, Any], Path]],
    root: Path,
) -> dict[str, str]:
    rebuilt_hashes: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as unpack_tmp:
        unpacked_roots: dict[str, Path] = {}
        for archive_name, spec in cfg.get("archives", {}).items():
            if not components_for_os(cfg, target_os, archive=archive_name):
                continue
            stem = archive_asset_stem(
                archive_name, bundle_version, target_triple, fips_enabled, root=root, components_cfg=cfg, brand=brand
            )
            primary_asset = primary_dir / archive_asset_filename(
                archive_name, bundle_version, target_os, target_triple, fips_enabled, root=root, components_cfg=cfg, brand=brand
            )
            if not primary_asset.is_file():
                raise FileNotFoundError(f"primary release asset missing for {archive_name}: {primary_asset}")
            if spec["layout"] == "archive":
                dest = Path(unpack_tmp) / archive_name
                unpack_archive(primary_asset, dest)
                unpacked_roots[archive_name] = dest / stem
            elif spec["layout"] == "standalone":
                unpacked_roots[archive_name] = primary_asset

        for comp, built_path in built:
            if not built_path.is_file():
                raise FileNotFoundError(f"rebuilt binary missing: {built_path}")
            r_hash = sha256_file(built_path)
            fname = built_path.name
            rebuilt_hashes[fname] = r_hash
            for archive_name in comp.get("archives", []):
                spec = cfg["archives"][archive_name]
                p_file = (
                    unpacked_roots[archive_name] / fname
                    if spec["layout"] == "archive"
                    else unpacked_roots[archive_name]
                )
                if not p_file.is_file():
                    raise FileNotFoundError(f"primary component missing from {archive_name}: {p_file}")
                p_hash = sha256_file(p_file)
                if p_hash != r_hash:
                    raise ValueError(f"rebuilder SHA-256 mismatch for {label} {fname}: {p_hash} != {r_hash}")
    return rebuilt_hashes


def _reproduced_assets(
    target_os: str,
    target_triple: str,
    bundle_version: str,
    fips_enabled: bool,
    source_date_epoch: int,
    primary_dir: Path,
    root: Path,
    target_dir_override: dict[str, Path] | None,
) -> dict[str, str]:
    """The release assets the rebuilt binaries pack into byte for byte, with their SHA-256."""
    with tempfile.TemporaryDirectory() as repack_tmp:
        repacked = pack_release_assets(
            target_os,
            target_triple,
            bundle_version,
            fips_enabled,
            source_date_epoch,
            Path(repack_tmp),
            root=root,
            target_dir_override=target_dir_override,
        )
        reproduced: dict[str, str] = {}
        for path in repacked:
            primary = primary_dir / path.name
            digest = sha256_file(path)
            if not primary.is_symlink() and primary.is_file() and sha256_file(primary) == digest:
                reproduced[path.name] = digest
    return reproduced


def verify_rebuilder_pairs(
    bundle_version: str,
    pairs: list[tuple[str, bool, Path]],
    *,
    source_date_epoch: int,
    root: Path = ROOT,
    out_file: Path | None = None,
    target_dir_overrides: dict[str, dict[str, Path]] | None = None,
) -> dict[str, Any]:
    cfg = load_components_config(root)
    brand = load_brand_contract(root, cfg)
    triple_map = support_triple_map(root)
    fips_suffix = str(cfg["fips"]["asset_suffix"])
    attestation: dict[str, Any] = {"bundle_version": bundle_version, "rebuilder_verified": True}
    assets: dict[str, str] = {}

    for target_triple, fips_enabled, primary_dir in pairs:
        if target_triple not in triple_map:
            raise ValueError(f"unsupported rebuilder target triple: {target_triple}")
        target_os = triple_map[target_triple][0]
        label = f"{target_triple}{fips_suffix}" if fips_enabled else target_triple
        built = resolve_built_component_paths(
            target_os,
            target_triple,
            root=root,
            components_cfg=cfg,
            target_dir_override=(target_dir_overrides or {}).get(label),
        )
        attestation[label] = _verify_single_rebuilder_target(
            cfg, brand, target_os, target_triple, bundle_version, fips_enabled, primary_dir, label, built, root
        )
        assets.update(
            _reproduced_assets(
                target_os,
                target_triple,
                bundle_version,
                fips_enabled,
                source_date_epoch,
                primary_dir,
                root,
                (target_dir_overrides or {}).get(label),
            )
        )
    attestation["assets"] = dict(sorted(assets.items()))

    if out_file is not None:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(json.dumps(attestation, indent=2) + "\n", "utf-8")
    return attestation


def stage_release_dist(
    in_dir: Path,
    dist_dir: Path,
    bundle_version: str,
    attestation_path: Path | None = None,
    root: Path = ROOT,
) -> list[Path]:
    if attestation_path is not None:
        doc = json.loads(attestation_path.read_text("utf-8"))
        if doc.get("rebuilder_verified") is not True:
            raise ValueError("rebuilder attestation verification missing or false")
    cfg = load_components_config(root)
    brand = load_brand_contract(root, cfg)
    dist_dir.mkdir(parents=True, exist_ok=True)
    seen: dict[str, Path] = {}
    staged: list[Path] = []
    for path in sorted(in_dir.rglob("*")):
        if not path.is_file():
            continue
        if classify_artefact_name(path.name, bundle_version, root=root, components_cfg=cfg, brand=brand) is None:
            continue
        if path.name in seen:
            raise ValueError(f"duplicate release artefact filename {path.name!r}: {seen[path.name]} vs {path}")
        seen[path.name] = path
        dest = dist_dir / path.name
        shutil.copy2(path, dest)
        staged.append(dest)
    if not staged:
        raise ValueError(f"no release artefacts discovered under {in_dir}")
    return staged


def check_release_bundle_completeness(
    manifest_path: Path,
    dist_dir: Path,
    bundle_dir: Path,
    require_signatures: bool = True,
) -> list[Path]:
    manifest = json.loads(manifest_path.read_text("utf-8"))
    artefacts = manifest.get("artefacts", [])
    if not isinstance(artefacts, list) or not artefacts:
        raise ValueError("release-manifest.json contains no artefacts")

    expected_dist_files: set[str] = set()
    upload_paths: list[Path] = []
    for entry in artefacts:
        name = str(entry["name"])
        if "oci_digest" in entry:
            if entry["oci_digest"] != f"sha256:{entry['sha256']}" or not str(entry["uri"]).endswith(f"@{entry['oci_digest']}"):
                raise ValueError(f"manifest registry artefact {name} does not name its own digest")
            continue
        asset_path = dist_dir / name
        if not asset_path.is_file():
            raise FileNotFoundError(f"manifest asset missing from dist directory: {name}")
        actual_sha = sha256_file(asset_path)
        if actual_sha != entry["sha256"]:
            raise ValueError(f"manifest SHA-256 mismatch for {name}: {actual_sha} != {entry['sha256']}")
        expected_dist_files.add(name)
        upload_paths.append(asset_path)
        sig_name = entry.get("sigstore_bundle")
        if require_signatures and not sig_name:
            raise ValueError(f"manifest asset {name} missing sigstore_bundle")
        if sig_name:
            sig_path = dist_dir / str(sig_name)
            if not sig_path.is_file():
                raise FileNotFoundError(f"sigstore bundle missing from dist directory: {sig_name}")
            expected_dist_files.add(str(sig_name))
            upload_paths.append(sig_path)

    actual_dist_files = {p.name for p in dist_dir.iterdir() if p.is_file()}
    extras = sorted(actual_dist_files - expected_dist_files)
    if extras:
        raise ValueError(f"unlisted extra files present in release dist directory: {extras}")

    required_bundle_files = ["release-manifest.json", "upgrade-path.json", "support-matrix.json"]
    if any(
        isinstance(entry, dict)
        and entry.get("kind") == "user-archive"
        and entry.get("os") == "linux"
        for entry in artefacts
    ):
        required_bundle_files.append("install.sh")
    if require_signatures:
        required_bundle_files.extend([f"{n}.sigstore.json" for n in list(required_bundle_files)])
    for bname in required_bundle_files:
        bpath = bundle_dir / bname
        if not bpath.is_file():
            raise FileNotFoundError(f"required release metadata file missing: {bpath}")
        upload_paths.append(bpath)
    return sorted(upload_paths, key=lambda p: p.name)
