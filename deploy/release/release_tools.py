# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Release CLI entrypoint and public facade over cohesive release tooling modules."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tomllib

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from archive_tools import (
    check_release_bundle_completeness as check_release_bundle_completeness,
    pack_release_assets as pack_release_assets,
    stage_release_dist as stage_release_dist,
    verify_rebuilder_pairs as verify_rebuilder_pairs,
)
from asset_kind_tools import (
    binaries_target_component as binaries_target_component,
    validate_binaries_targets as validate_binaries_targets,
)
from chart_tools import stamp_chart_digests as stamp_chart_digests
from component_tools import (
    REPO_SLUG_RE as REPO_SLUG_RE,
    ROOT as ROOT,
    bundle_tag_for_version as bundle_tag_for_version,
    classify_artefact_name as classify_artefact_name,
    confine_repo_path as _confine_repo_path,
    list_archive_sbom_targets as list_archive_sbom_targets,
    list_packages_for as list_packages_for,
    list_standalone_entries as list_standalone_entries,
    load_components_config as load_components_config,
    release_uri_for_asset as release_uri_for_asset,
    sha256_file as sha256_file,
    support_triple_map as support_triple_map,
)
from installer_tools import (
    components_for_installer as components_for_installer,
    list_installer_packages_for as list_installer_packages_for,
    stage_installer_bins as stage_installer_bins,
    validate_components_config as validate_components_config,
)
from config_tools import (
    AGENT_SUPPORT_REL as AGENT_SUPPORT_REL,
    CARGO_DEP_SECTIONS as CARGO_DEP_SECTIONS,
    COMMIT_SHA_RE as COMMIT_SHA_RE,
    SEMVER_RE as SEMVER_RE,
    _cargo_lock_package_version as _cargo_lock_package_version,
    _check_cargo_self_dependencies as _check_cargo_self_dependencies,
    _collect_cargo_manifests as _collect_cargo_manifests,
    _expand_workspace_paths as _expand_workspace_paths,
    _iter_cargo_dep_tables as _iter_cargo_dep_tables,
    _parse_prerelease_token as _parse_prerelease_token,
    check_lifecycle_and_support_drift as check_lifecycle_and_support_drift,
    check_release_configs as check_release_configs,
    compare_semver as compare_semver,
    load_lifecycle_contract as load_lifecycle_contract,
    load_support_contract as load_support_contract,
    parse_semver as parse_semver,
    tier1_agents as tier1_agents,
)
from dist_tools import dist_source_origin as dist_source_origin
import msix_build
import msix_tools
from manifest_tools import (
    build_release_manifest as build_release_manifest,
    build_support_matrix as build_support_matrix,
    build_upgrade_path_doc as build_upgrade_path_doc,
    check_workflow_matrix_coverage as check_workflow_matrix_coverage,
    collect_release_artefacts as collect_release_artefacts,
    compute_upgrade_hops as compute_upgrade_hops,
)
from sbom_tools import (
    cross_check_sbom as cross_check_sbom,
    generate_workspace_sbom as generate_workspace_sbom,
    load_fips_policy as load_fips_policy,
    validate_fips_sbom_document as validate_fips_sbom_document,
)
from security_tools import (
    check_fuzz_targets_parity as check_fuzz_targets_parity,
    check_grype_report as check_grype_report,
    install_grype_verified as install_grype_verified,
    verify_binary_architecture as verify_binary_architecture,
    verify_containerfile_hardening as verify_containerfile_hardening,
)
from template_tools import (
    DEFAULT_BRAND_REL as DEFAULT_BRAND_REL,
    DEFAULT_BRAND_TOML as DEFAULT_BRAND_TOML,
    DEFAULT_DIST_REL as DEFAULT_DIST_REL,
    DEFAULT_DIST_TOML as DEFAULT_DIST_TOML,
    DEFAULT_HOMEBREW_TEMPLATE as DEFAULT_HOMEBREW_TEMPLATE,
    HEX64_RE as HEX64_RE,
    PLACEHOLDER_TOKEN_RE as PLACEHOLDER_TOKEN_RE,
    _escape_identity_regex as _escape_identity_regex,
    _escape_ruby_string as _escape_ruby_string,
    _render_token_template as _render_token_template,
    _resolve_homebrew_archive_entry as _resolve_homebrew_archive_entry,
    _ruby_formula_class as _ruby_formula_class,
    _sh_single_quote as _sh_single_quote,
    _sh_write_file_body as _sh_write_file_body,
    homebrew_tap_github_repo as homebrew_tap_github_repo,
    render_default_install_config as render_default_install_config,
    render_homebrew_formula as render_homebrew_formula,
    render_user_install as render_user_install,
)
from trust_tools import (
    ED25519_SPKI_PREFIX as ED25519_SPKI_PREFIX,
    KID_RE as KID_RE,
    TUF_ROLE_ORDER as TUF_ROLE_ORDER,
    _canonical_root_signed_message as _canonical_root_signed_message,
    _extract_dist_oidc as _extract_dist_oidc,
    _verify_ed25519_signature as _verify_ed25519_signature,
    format_utc_now as format_utc_now,
    max_root_expires_days as max_root_expires_days,
    parse_utc_timestamp as parse_utc_timestamp,
    validate_sigstore_trusted_root as validate_sigstore_trusted_root,
    validate_tuf_root_doc as validate_tuf_root_doc,
)


def _ensure_rust_target(target_triple: str, root: Path = ROOT) -> None:
    tc_cfg = tomllib.loads((root / "rust-toolchain.toml").read_text("utf-8"))
    pinned_channel = str(tc_cfg["toolchain"]["channel"])
    proc = subprocess.run(["rustup", "target", "add", "--toolchain", pinned_channel, target_triple], check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"failed adding pinned target {target_triple} on toolchain {pinned_channel}")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Guardrails ADR release pipeline utilities")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check-config")

    sm = sub.add_parser("support-matrix")
    sm.add_argument("--out", type=Path)
    sm.add_argument("--check-workflow", type=Path, action="append", default=[])

    fs = sub.add_parser("validate-fips-sbom")
    fs.add_argument("--sbom", type=Path, required=True)
    fs.add_argument("--os", choices=["linux", "windows", "macos"], required=True)
    fs.add_argument("--fips", action="store_true")

    rm = sub.add_parser("build-manifest")
    rm.add_argument("--version", required=True)
    rm.add_argument("--commit", required=True)
    rm.add_argument("--channel", default="stable")
    rm.add_argument("--artefacts-json", type=Path, required=True)
    rm.add_argument("--out-manifest", type=Path, required=True)
    rm.add_argument("--out-upgrade-path", type=Path, required=True)
    rm.add_argument("--component-digest", action="append", default=[], metavar="COMPONENT=SHA256")

    sc = sub.add_parser("stamp-chart-digests")
    sc.add_argument("--manifest", type=Path, required=True)

    ca = sub.add_parser("collect-artefacts")
    ca.add_argument("--dist-dir", type=Path, required=True)
    ca.add_argument("--version", required=True)
    ca.add_argument("--repo", required=True)
    ca.add_argument("--out", type=Path, required=True)

    et = sub.add_parser("ensure-rust-target")
    et.add_argument("--target", required=True)

    va = sub.add_parser("verify-binary-arch")
    va.add_argument("--target", required=True)
    va.add_argument("--binary", type=Path, action="append", required=True)

    gs = sub.add_parser("generate-workspace-sbom")
    gs.add_argument("--out", type=Path, required=True)
    gs.add_argument("--version", required=True)
    gs.add_argument("--os", choices=["linux", "windows", "macos"], required=True)
    gs.add_argument("--target", required=True)
    gs.add_argument("--fips", action="store_true")
    gs.add_argument("--package", action="append", default=[])
    gs.add_argument("--manifest-path", type=Path, action="append", default=[])

    cs = sub.add_parser("cross-check-sbom")
    cs.add_argument("--sbom", type=Path, required=True)
    cs.add_argument("--target", required=True)
    cs.add_argument("--fips", action="store_true")
    cs.add_argument("--package", action="append", default=[])
    cs.add_argument("--manifest-path", type=Path, action="append", default=[])

    bt = sub.add_parser("bundle-tag")
    bt.add_argument("--version", required=True)

    lp = sub.add_parser("list-packages")
    lp_target = lp.add_mutually_exclusive_group(required=True)
    lp_target.add_argument("--os", choices=["linux", "windows", "macos"])
    lp_target.add_argument("--installer")
    lp.add_argument("--archive")
    lp.add_argument("--scope", choices=["workspace", "standalone", "fips-test", "all"], default="all")

    sb = sub.add_parser("stage-installer-bins")
    sb.add_argument("--installer", required=True)
    sb.add_argument("--target", required=True)
    sb.add_argument("--dest", type=Path, required=True)
    sb.add_argument("--bin-dir", type=Path, action="append", default=[])
    sb.add_argument("--no-verify-arch", action="store_true")

    lm = sub.add_parser("list-manifests")
    lm.add_argument("--os", choices=["linux", "windows", "macos"], required=True)
    lm.add_argument("--archive")

    ls = sub.add_parser("list-archive-sboms")
    ls.add_argument("--os", choices=["linux", "windows", "macos"], required=True)
    ls.add_argument("--target", required=True)
    ls.add_argument("--version", required=True)
    ls.add_argument("--fips", action="store_true")

    pa = sub.add_parser("pack-release-assets")
    pa.add_argument("--os", choices=["linux", "windows", "macos"], required=True)
    pa.add_argument("--target", required=True)
    pa.add_argument("--version", required=True)
    pa.add_argument("--source-date-epoch", type=int, required=True)
    pa.add_argument("--out-dir", type=Path, required=True)
    pa.add_argument("--fips", action="store_true")

    vr = sub.add_parser("verify-rebuilder")
    vr.add_argument("--version", required=True)
    vr.add_argument("--source-date-epoch", type=int, required=True)
    vr.add_argument("--pair", action="append", required=True)
    vr.add_argument("--out", type=Path, required=True)

    sr = sub.add_parser("stage-release-dist")
    sr.add_argument("--in-dir", type=Path, required=True)
    sr.add_argument("--dist-dir", type=Path, required=True)
    sr.add_argument("--version", required=True)
    sr.add_argument("--attestation", type=Path)

    cb = sub.add_parser("check-release-bundle")
    cb.add_argument("--manifest", type=Path, required=True)
    cb.add_argument("--dist-dir", type=Path, required=True)
    cb.add_argument("--bundle-dir", type=Path, required=True)
    cb.add_argument("--no-require-signatures", action="store_true")
    cb.add_argument("--print-upload-files", action="store_true")

    vc = sub.add_parser("verify-containerfile")
    vc.add_argument("--path", type=Path, action="append", required=True)

    ru = sub.add_parser("render-user-install")
    ru.add_argument("--manifest", type=Path, required=True)
    ru.add_argument("--out", type=Path, required=True)
    ru.add_argument("--brand", type=Path)
    ru.add_argument("--dist", type=Path)

    rdc = sub.add_parser("render-default-install-config")
    rdc.add_argument("--dist", type=Path, default=DEFAULT_DIST_TOML)
    rdc.add_argument("--out", type=Path)

    fp = sub.add_parser("check-fuzz-parity")
    fp.add_argument("--targets", type=Path, default=ROOT / "security" / "fuzz-targets.toml")
    fp.add_argument("--build-script", type=Path, default=ROOT / ".clusterfuzzlite" / "build.sh")

    ig = sub.add_parser("install-grype")
    ig.add_argument("--version", required=True)
    ig.add_argument("--dest", type=Path, required=True)

    cg = sub.add_parser("check-grype-report")
    cg.add_argument("--report", type=Path, required=True)

    dv = sub.add_parser("dist-value", help="print one string of dist.toml, named by its dotted key")
    dv.add_argument("--key", required=True)

    dso = sub.add_parser("dist-source-origin", help="print the highest-priority [[updates.sources]] URI for a role")
    dso.add_argument("--role", required=True)

    hf = sub.add_parser("homebrew-formula")
    hf.add_argument("--manifest", type=Path, required=True)
    hf.add_argument("--out", type=Path, required=True)
    hf.add_argument("--dist", type=Path, default=DEFAULT_DIST_TOML)
    hf.add_argument("--brand", type=Path, default=DEFAULT_BRAND_TOML)
    hf.add_argument("--template", type=Path, default=DEFAULT_HOMEBREW_TEMPLATE)
    hf.add_argument("--json", action="store_true")
    msix_tools.add_parsers(sub)
    msix_build.add_parsers(sub)
    return parser


def _cmd_support_matrix(args: argparse.Namespace) -> int:
    matrix = build_support_matrix()
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(matrix, indent=2) + "\n", "utf-8")
    if args.check_workflow:
        missing = check_workflow_matrix_coverage(matrix, args.check_workflow)
        if missing:
            for item in missing:
                print(f"ERROR: {item}", file=sys.stderr)
            return 1
    print(f"support-matrix PASS ({len(matrix['tier1_cells'])} Tier 1 targets verified)")
    return 0


def _cmd_build_manifest(args: argparse.Namespace) -> int:
    artefacts = json.loads(args.artefacts_json.read_text("utf-8"))
    component_digests: dict[str, str] = {}
    for raw in args.component_digest:
        if "=" not in raw:
            raise ValueError(f"--component-digest must be COMPONENT=SHA256, got {raw!r}")
        comp, digest = raw.split("=", 1)
        if not comp or comp != comp.strip():
            raise ValueError(f"--component-digest component name must not be empty or whitespace-padded: {comp!r}")
        if comp in component_digests:
            raise ValueError(f"duplicate --component-digest for component {comp!r}")
        component_digests[comp] = digest
    manifest = build_release_manifest(
        args.version,
        args.commit,
        args.channel,
        artefacts,
        component_digests=component_digests or None,
    )
    args.out_manifest.parent.mkdir(parents=True, exist_ok=True)
    args.out_manifest.write_text(json.dumps(manifest, indent=2) + "\n", "utf-8")
    upgrade_path = build_upgrade_path_doc(args.version, manifest)
    args.out_upgrade_path.parent.mkdir(parents=True, exist_ok=True)
    args.out_upgrade_path.write_text(json.dumps(upgrade_path, indent=2) + "\n", "utf-8")
    print(f"release-manifest PASS ({args.out_manifest})")
    return 0


def _cmd_homebrew_formula(args: argparse.Namespace) -> int:
    rendered = render_homebrew_formula(
        args.manifest,
        args.out,
        dist_path=args.dist,
        brand_path=args.brand,
        template_path=args.template,
    )
    dist = tomllib.loads(args.dist.read_text("utf-8"))
    brand = tomllib.loads(args.brand.read_text("utf-8"))
    manifest_doc = json.loads(args.manifest.read_text("utf-8"))
    tap_slug = str(dist["registries"]["homebrew_tap"]).strip()
    formula_name = str(brand["identity"]["namespace"]).strip()
    if args.json:
        print(
            json.dumps(
                {
                    "formula_name": formula_name,
                    "formula_path": str(args.out),
                    "version": str(manifest_doc["bundle_version"]),
                    "tap_slug": tap_slug,
                    "tap_repo": homebrew_tap_github_repo(tap_slug),
                    "bytes": len(rendered.encode("utf-8")),
                }
            )
        )
    else:
        print(f"homebrew-formula PASS ({formula_name} {manifest_doc['bundle_version']} -> {args.out})")
    return 0


def dist_value(dotted_key: str) -> str:
    """The string at `dotted_key` of dist.toml, so a workflow never spells an origin or a path."""
    node: object = tomllib.loads(DEFAULT_DIST_TOML.read_text("utf-8"))
    for part in dotted_key.split("."):
        if not isinstance(node, dict) or part not in node:
            raise ValueError(f"dist.toml has no `{dotted_key}`")
        node = node[part]
    if not isinstance(node, str) or not node:
        raise ValueError(f"dist.toml `{dotted_key}` is not a non-empty string")
    return node


def _dispatch(args: argparse.Namespace) -> int:
    if args.cmd == "check-config":
        summary = check_release_configs()
        print(f"release config PASS (version={summary['bundle_version']}, packages={summary['package_count']})")
        return 0
    if args.cmd == "support-matrix":
        return _cmd_support_matrix(args)
    if args.cmd == "validate-fips-sbom":
        validate_fips_sbom_document(json.loads(args.sbom.read_text("utf-8")), args.os, args.fips)
        print(f"fips-sbom PASS (os={args.os}, fips={args.fips})")
        return 0
    if args.cmd == "build-manifest":
        return _cmd_build_manifest(args)
    if args.cmd == "stamp-chart-digests":
        stamped = stamp_chart_digests(args.manifest)
        print(f"stamp-chart-digests PASS ({len(stamped)} charts)")
        return 0
    if args.cmd == "collect-artefacts":
        items = collect_release_artefacts(args.dist_dir, args.version, args.repo, args.out)
        print(f"collect-artefacts PASS ({len(items)} artefacts -> {args.out})")
        return 0
    if args.cmd == "ensure-rust-target":
        _ensure_rust_target(args.target)
        print(f"ensure-rust-target PASS ({args.target})")
        return 0
    if args.cmd == "verify-binary-arch":
        for bin_path in args.binary:
            verify_binary_architecture(bin_path, args.target)
        print(f"verify-binary-arch PASS ({args.target}, {len(args.binary)} binaries)")
        return 0
    if args.cmd == "generate-workspace-sbom":
        doc = generate_workspace_sbom(
            out_path=args.out,
            bundle_version=args.version,
            target_os=args.os,
            target_triple=args.target,
            fips_enabled=args.fips,
            packages=args.package or None,
            manifest_paths=args.manifest_path or None,
        )
        print(f"workspace-sbom PASS ({len(doc['components'])} components -> {args.out})")
        return 0
    if args.cmd == "cross-check-sbom":
        count = cross_check_sbom(
            sbom_doc=json.loads(args.sbom.read_text("utf-8")),
            target_triple=args.target,
            fips_enabled=args.fips,
            packages=args.package or None,
            manifest_paths=args.manifest_path or None,
        )
        print(f"cross-check-sbom PASS ({count} dependencies verified)")
        return 0
    if args.cmd == "bundle-tag":
        print(bundle_tag_for_version(args.version))
        return 0
    if args.cmd == "list-packages":
        cfg = load_components_config()
        if args.installer:
            if args.scope == "standalone":
                for entry in components_for_installer(cfg, args.installer, scope="standalone"):
                    fips_flag = "true" if entry.get("fips_capable") else "false"
                    print(f"{entry['manifest_path']}\t{entry['package']}\t{fips_flag}")
                return 0
            scope_arg = None if args.scope == "all" else args.scope
            for pkg in list_installer_packages_for(cfg, args.installer, scope=scope_arg):
                print(pkg)
            return 0
        if args.scope == "standalone":
            for entry in list_standalone_entries(cfg, args.os, archive=args.archive):
                fips_flag = "true" if entry.get("fips_capable") else "false"
                print(f"{entry['manifest_path']}\t{entry['package']}\t{fips_flag}")
            return 0
        scope_arg = None if args.scope == "all" else args.scope
        for pkg in list_packages_for(cfg, args.os, archive=args.archive, scope=scope_arg):
            print(pkg)
        return 0
    if args.cmd == "stage-installer-bins":
        verify_fn = None if args.no_verify_arch else verify_binary_architecture
        staged = stage_installer_bins(
            installer=args.installer,
            target_triple=args.target,
            dest_dir=args.dest,
            bin_dirs=args.bin_dir or None,
            verify_arch_fn=verify_fn,
        )
        print(f"stage-installer-bins PASS ({args.installer}, {len(staged)} files -> {args.dest})")
        return 0
    if args.cmd == "list-manifests":
        cfg = load_components_config()
        seen: set[str] = set()
        for entry in list_standalone_entries(cfg, args.os, archive=args.archive):
            mpath = str(entry["manifest_path"])
            if mpath not in seen:
                seen.add(mpath)
                print(mpath)
        return 0
    if args.cmd == "list-archive-sboms":
        for arc_name, sbom_name in list_archive_sbom_targets(args.os, args.target, args.version, args.fips):
            print(f"{arc_name}\t{sbom_name}")
        return 0
    if args.cmd == "pack-release-assets":
        written = pack_release_assets(
            args.os,
            args.target,
            args.version,
            args.fips,
            args.source_date_epoch,
            args.out_dir,
            verify_arch_fn=verify_binary_architecture,
        )
        print(f"pack-release-assets PASS ({args.target}, {len(written)} files written)")
        return 0
    if args.cmd == "verify-rebuilder":
        parsed_pairs: list[tuple[str, bool, Path]] = []
        for raw in args.pair:
            parts = raw.split(":", 2)
            if len(parts) != 3 or parts[1] not in ("true", "false"):
                raise ValueError(f"invalid --pair {raw!r}; expected <triple>:<true|false>:<dir>")
            parsed_pairs.append((parts[0], parts[1] == "true", Path(parts[2])))
        verify_rebuilder_pairs(
            args.version, parsed_pairs, source_date_epoch=args.source_date_epoch, out_file=args.out
        )
        print(f"verify-rebuilder PASS ({len(parsed_pairs)} targets -> {args.out})")
        return 0
    if args.cmd == "stage-release-dist":
        staged = stage_release_dist(args.in_dir, args.dist_dir, args.version, attestation_path=args.attestation)
        print(f"stage-release-dist PASS ({len(staged)} assets)")
        return 0
    if args.cmd == "check-release-bundle":
        uploads = check_release_bundle_completeness(
            args.manifest,
            args.dist_dir,
            args.bundle_dir,
            require_signatures=not args.no_require_signatures,
        )
        if args.print_upload_files:
            for p in uploads:
                print(p)
        else:
            print(f"check-release-bundle PASS ({len(uploads)} verified upload paths)")
        return 0
    if args.cmd == "verify-containerfile":
        for p in args.path:
            verify_containerfile_hardening(p)
        print(f"verify-containerfile PASS ({len(args.path)} Containerfiles verified)")
        return 0
    if args.cmd == "check-fuzz-parity":
        names = check_fuzz_targets_parity(args.targets, args.build_script)
        print(f"fuzz-parity PASS ({len(names)} targets verified)")
        return 0
    if args.cmd == "install-grype":
        bin_path = install_grype_verified(args.version, args.dest)
        print(f"install-grype PASS ({bin_path})")
        return 0
    if args.cmd == "check-grype-report":
        total = check_grype_report(json.loads(args.report.read_text("utf-8")))
        print(f"check-grype-report PASS ({total} matches checked, 0 KEV/High/Critical)")
        return 0
    if args.cmd == "homebrew-formula":
        return _cmd_homebrew_formula(args)
    if args.cmd == "render-msix-manifest":
        return msix_tools.run_render_msix_manifest(args)
    if args.cmd == "render-install-notes":
        return msix_tools.run_render_install_notes(args)
    if args.cmd == "build-msix-bundle":
        return msix_build.run_build_msix_bundle(args)
    if args.cmd == "dist-value":
        print(dist_value(args.key))
        return 0
    if args.cmd == "dist-source-origin":
        print(dist_source_origin(tomllib.loads(DEFAULT_DIST_TOML.read_text("utf-8")), args.role))
        return 0
    if args.cmd == "render-user-install":
        script_out, unit_out = render_user_install(
            args.manifest,
            args.out,
            brand_path=args.brand,
            dist_path=args.dist,
        )
        print(f"render-user-install PASS ({script_out}, {unit_out})")
        return 0
    if args.cmd == "render-default-install-config":
        rendered = render_default_install_config(dist_path=args.dist, out_path=args.out)
        if args.out is None:
            sys.stdout.write(rendered)
        else:
            print(f"render-default-install-config PASS ({args.out})")
        return 0
    return 2


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(newline="\n")
    args = _build_parser().parse_args(argv)
    return _dispatch(args)


if __name__ == "__main__":
    sys.exit(main())
