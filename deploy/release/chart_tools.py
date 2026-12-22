# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Write the released image digest into each Helm chart's values."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import Any

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from component_tools import ROOT, confine_repo_path, load_components_config

OCI_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
ZERO_DIGEST = "sha256:" + "0" * 64
IMAGE_BLOCK_RE = re.compile(r"^image:[ \t]*(?:#.*)?\Z")
DIGEST_LINE_RE = re.compile(
    r"^(?P<indent>[ \t]+)digest:[ \t]*(?:\"[^\"]*\"|'[^']*'|[^#\s]*)[ \t]*(?P<comment>#.*)?\Z"
)


@dataclass(frozen=True)
class ChartTarget:
    path: str
    component: str


def validate_oci_digest(digest: Any, label: str = "oci_digest") -> str:
    if not isinstance(digest, str) or not OCI_DIGEST_RE.fullmatch(digest) or digest == ZERO_DIGEST:
        raise ValueError(f"{label} must be a valid non-zero sha256:<64 lowercase hex> digest")
    return digest


def chart_targets(cfg: dict[str, Any]) -> list[ChartTarget]:
    if not isinstance(cfg, dict):
        raise ValueError("components.toml config must be a table")
    raw_charts = cfg.get("charts", [])
    if not isinstance(raw_charts, list):
        raise ValueError("components.toml [[charts]] must be a list of tables")
    targets: list[ChartTarget] = []
    seen_paths: set[str] = set()
    for entry in raw_charts:
        if not isinstance(entry, dict):
            raise ValueError(f"components.toml [[charts]] entry must be a table: {entry!r}")
        path = entry.get("path")
        component = entry.get("component")
        if not isinstance(path, str) or not path.strip() or not isinstance(component, str) or not component.strip():
            raise ValueError(f"components.toml [[charts]] entry needs non-empty string path and component: {entry!r}")
        if path in seen_paths:
            raise ValueError(f"components.toml [[charts]] declares duplicate chart path: {path!r}")
        seen_paths.add(path)
        targets.append(ChartTarget(path, component))
    if not targets:
        raise ValueError("components.toml declares no [[charts]]")
    return targets


def component_digest(manifest: dict[str, Any], component: str) -> str:
    if not isinstance(manifest, dict):
        raise ValueError("release manifest must be a JSON object")
    components = manifest.get("components")
    if not isinstance(components, dict):
        raise ValueError("release manifest components must be a JSON object")
    entry = components.get(component)
    if not isinstance(entry, dict):
        raise ValueError(f"release manifest has no component {component!r}")
    return validate_oci_digest(entry.get("oci_digest"), f"release manifest component {component!r} oci_digest")


def stamp_values_text(text: str, digest: str) -> str:
    validate_oci_digest(digest, "image.digest")
    lines = text.splitlines(keepends=True)
    in_image = False
    for index, raw_line in enumerate(lines):
        if raw_line.endswith("\r\n"):
            line, eol = raw_line[:-2], "\r\n"
        elif raw_line.endswith("\n"):
            line, eol = raw_line[:-1], "\n"
        else:
            line, eol = raw_line, ""
        if IMAGE_BLOCK_RE.fullmatch(line):
            in_image = True
            continue
        if in_image and line and not line[0].isspace():
            break
        match = DIGEST_LINE_RE.fullmatch(line) if in_image else None
        if match:
            comment = f" {match['comment']}" if match["comment"] else ""
            lines[index] = f'{match["indent"]}digest: "{digest}"{comment}{eol}'
            return "".join(lines)
    raise ValueError("values.yaml has no image.digest line to stamp")


def _write_atomic(target: Path, text: str) -> None:
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            mode="w",
            encoding="utf-8",
            newline="",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        if target.exists():
            os.chmod(tmp_path, stat.S_IMODE(target.stat().st_mode))
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def stamp_chart_digests(manifest_path: Path, root: Path = ROOT) -> list[Path]:
    manifest = json.loads(manifest_path.read_text("utf-8"))
    helm_root = (root / "deploy" / "helm").resolve()
    stamped: dict[Path, str] = {}
    for target in chart_targets(load_components_config(root)):
        values = confine_repo_path(root, f"{target.path}/values.yaml")
        try:
            values.relative_to(helm_root)
        except ValueError as err:
            raise ValueError(f"chart path must stay under deploy/helm/: {target.path!r}") from err
        if values in stamped:
            raise ValueError(f"components.toml [[charts]] resolves to duplicate values path: {target.path!r}")
        digest = component_digest(manifest, target.component)
        stamped[values] = stamp_values_text(values.read_text("utf-8"), digest)
    for values, text in stamped.items():
        _write_atomic(values, text)
    return list(stamped)
