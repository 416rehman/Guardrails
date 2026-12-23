# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Argparse CLI definition for deploy/release/release_tools.py."""

from __future__ import annotations

import argparse
from pathlib import Path

from component_tools import ROOT
import msix_build
import msix_tools
from template_tools import DEFAULT_BRAND_TOML, DEFAULT_DIST_TOML, DEFAULT_HOMEBREW_TEMPLATE


def build_parser() -> argparse.ArgumentParser:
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
