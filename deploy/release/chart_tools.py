# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Write the released image digest into each Helm chart's values."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from component_tools import ROOT, confine_repo_path, load_components_config

OCI_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ZERO_DIGEST = "sha256:" + "0" * 64
IMAGE_BLOCK_RE = re.compile(r"^image:[ \t]*(?:#.*)?$")
DIGEST_LINE_RE = re.compile(r"^(?P<indent>[ \t]+)digest:[ \t]*(?:\"[^\"]*\"|'[^']*'|[^#\s]*)[ \t]*(?P<comment>#.*)?$")


@dataclass(frozen=True)
class ChartTarget:
    path: str
    component: str


def chart_targets(cfg: dict[str, Any]) -> list[ChartTarget]:
    targets = []
    for entry in cfg.get("charts", []):
        path, component = str(entry.get("path", "")), str(entry.get("component", ""))
        if not path or not component:
            raise ValueError(f"components.toml [[charts]] entry needs path and component: {entry}")
        targets.append(ChartTarget(path, component))
    if not targets:
        raise ValueError("components.toml declares no [[charts]]")
    return targets


def component_digest(manifest: dict[str, Any], component: str) -> str:
    entry = manifest.get("components", {}).get(component)
    if entry is None:
        raise ValueError(f"release manifest has no component {component!r}")
    digest = str(entry.get("oci_digest", ""))
    if not OCI_DIGEST_RE.match(digest) or digest == ZERO_DIGEST:
        raise ValueError(f"release manifest component {component!r} has no valid oci_digest")
    return digest


def stamp_values_text(text: str, digest: str) -> str:
    lines = text.split("\n")
    in_image = False
    for index, line in enumerate(lines):
        if IMAGE_BLOCK_RE.match(line):
            in_image = True
            continue
        if in_image and line and not line[0].isspace():
            break
        match = DIGEST_LINE_RE.match(line) if in_image else None
        if match:
            comment = f" {match['comment']}" if match["comment"] else ""
            lines[index] = f'{match["indent"]}digest: "{digest}"{comment}'
            return "\n".join(lines)
    raise ValueError("values.yaml has no image.digest line to stamp")


def stamp_chart_digests(manifest_path: Path, root: Path = ROOT) -> list[Path]:
    manifest = json.loads(manifest_path.read_text("utf-8"))
    stamped = {}
    for target in chart_targets(load_components_config(root)):
        values = confine_repo_path(root, f"{target.path}/values.yaml")
        digest = component_digest(manifest, target.component)
        stamped[values] = stamp_values_text(values.read_text("utf-8"), digest)
    for values, text in stamped.items():
        values.write_text(text, "utf-8", newline="")
    return list(stamped)
