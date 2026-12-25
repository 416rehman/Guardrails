# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Release commands that plan, record and render the container images and charts of a release."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from oci_compose import render_release_compose
from oci_tools import (
    build_plan,
    chart_record,
    collect_digests,
    index_record,
    leg_digest,
    load_digests,
    platform_arch,
)

COMMANDS = ("oci-plan", "oci-record", "oci-leg-digests", "oci-collect", "render-release-compose")


def add_parsers(sub: Any) -> None:
    plan = sub.add_parser("oci-plan", help="print the images, charts, tags and registry of a release as one JSON line")
    plan.add_argument("--version", required=True)
    plan.add_argument("--namespace", default="", help="publish under this registry namespace instead of dist.toml's")

    record = sub.add_parser("oci-record", help="write the record of one pushed leg, image index or chart")
    kinds = record.add_subparsers(dest="record_kind", required=True)
    leg = kinds.add_parser("leg")
    leg.add_argument("--image", required=True)
    leg.add_argument("--platform", required=True)
    leg.add_argument("--metadata", type=Path, required=True, help="the buildx --metadata-file of the push")
    image = kinds.add_parser("image")
    image.add_argument("--name", required=True)
    image.add_argument("--repository", required=True)
    image.add_argument("--platforms", required=True, help="space-separated platforms the index must list")
    image.add_argument("--index", type=Path, required=True, help="the raw index the registry serves")
    chart = kinds.add_parser("chart")
    chart.add_argument("--name", required=True)
    chart.add_argument("--repository", required=True)
    chart.add_argument("--version", required=True)
    chart.add_argument("--push-output", type=Path, required=True, help="what `helm push` printed")
    chart.add_argument("--manifest", type=Path, required=True, help="the raw manifest the registry serves")
    record.add_argument("--out", type=Path, required=True)

    legs = sub.add_parser("oci-leg-digests", help="print the digest of each platform image of one image, one per line")
    legs.add_argument("--records-dir", type=Path, required=True)
    legs.add_argument("--image", required=True)
    legs.add_argument("--platforms", required=True)

    collect = sub.add_parser("oci-collect", help="gather the image and chart records into the release's digests file")
    collect.add_argument("--records-dir", type=Path, required=True)
    collect.add_argument("--version", required=True)
    collect.add_argument("--out", type=Path, required=True)

    compose = sub.add_parser("render-release-compose", help="render the Compose files to pull the released images by digest")
    compose.add_argument("--digests", type=Path, required=True)
    compose.add_argument("--version", required=True)
    compose.add_argument("--out-dir", type=Path, required=True)


def _write(path: Path, doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", "utf-8")


def _run_record(args: argparse.Namespace) -> int:
    if args.record_kind == "leg":
        doc: dict[str, Any] = leg_digest(args.image, args.platform, json.loads(args.metadata.read_text("utf-8")))
        _write(args.out, doc)
        print(f"digest={doc['digest']}")
        return 0
    if args.record_kind == "image":
        doc = index_record(args.name, args.repository, args.platforms.split(), args.index.read_bytes())
    else:
        doc = chart_record(
            args.name,
            args.repository,
            args.version,
            args.push_output.read_text("utf-8"),
            args.manifest.read_bytes(),
        )
    _write(args.out, doc)
    print(f"digest={doc['digest']}")
    return 0


def _run_leg_digests(args: argparse.Namespace) -> int:
    for platform in args.platforms.split():
        path = args.records_dir / f"{args.image}-{platform_arch(platform)}.leg.json"
        if not path.is_file():
            raise FileNotFoundError(f"no pushed image of {args.image} for {platform}: {path}")
        leg = json.loads(path.read_text("utf-8"))
        if leg.get("image") != args.image or leg.get("platform") != platform:
            raise ValueError(f"{path.name} records {leg.get('image')} {leg.get('platform')}, not {args.image} {platform}")
        print(leg_digest(args.image, platform, {"containerimage.digest": leg.get("digest")})["digest"])
    return 0


def run(args: argparse.Namespace) -> int:
    if args.cmd == "oci-plan":
        print(json.dumps(build_plan(args.version, args.namespace), separators=(",", ":")))
        return 0
    if args.cmd == "oci-record":
        return _run_record(args)
    if args.cmd == "oci-leg-digests":
        return _run_leg_digests(args)
    if args.cmd == "oci-collect":
        doc = collect_digests(args.records_dir, args.version)
        _write(args.out, doc)
        print(f"oci-collect PASS ({len(doc['images'])} images, {len(doc['charts'])} charts -> {args.out})")
        return 0
    written = render_release_compose(load_digests(args.digests), args.out_dir, args.version)
    print(f"render-release-compose PASS ({len(written)} files -> {args.out_dir})")
    return 0
