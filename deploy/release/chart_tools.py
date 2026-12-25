# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Write the released image digest and registry into each Helm chart's values."""

from __future__ import annotations

from dataclasses import dataclass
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
REGISTRY_RE = re.compile(r"[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*\Z")
IMAGE_BLOCK_RE = re.compile(r"^image:[ \t]*(?:#.*)?\Z")
GLOBAL_BLOCK_RE = re.compile(r"^global:[ \t]*(?:#.*)?\Z")
DIGEST_LINE_RE = re.compile(
    r"^(?P<indent>[ \t]+)digest:[ \t]*(?:\"[^\"]*\"|'[^']*'|[^#\s]*)[ \t]*(?P<comment>#.*)?\Z"
)
REGISTRY_LINE_RE = re.compile(
    r"^(?P<indent>[ \t]+)imageRegistry:[ \t]*(?:\"[^\"]*\"|'[^']*'|[^#\s]*)[ \t]*(?P<comment>#.*)?\Z"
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


def component_digest(digests: dict[str, str], component: str) -> str:
    if component not in digests:
        raise ValueError(f"no image digest recorded for component {component!r}")
    return validate_oci_digest(digests[component], f"image digest of component {component!r}")


def _stamp_key(
    text: str, block_re: re.Pattern[str], key_re: re.Pattern[str], label: str, value: str
) -> str:
    lines = text.splitlines(keepends=True)
    in_block = False
    for index, raw_line in enumerate(lines):
        if raw_line.endswith("\r\n"):
            line, eol = raw_line[:-2], "\r\n"
        elif raw_line.endswith("\n"):
            line, eol = raw_line[:-1], "\n"
        else:
            line, eol = raw_line, ""
        if block_re.fullmatch(line):
            in_block = True
            continue
        if in_block and line and not line[0].isspace():
            break
        match = key_re.fullmatch(line) if in_block else None
        if match:
            comment = f" {match['comment']}" if match["comment"] else ""
            key = label.rsplit(".", 1)[-1]
            lines[index] = f'{match["indent"]}{key}: "{value}"{comment}{eol}'
            return "".join(lines)
    raise ValueError(f"values.yaml has no {label} line to stamp")


def stamp_values_text(text: str, digest: str) -> str:
    validate_oci_digest(digest, "image.digest")
    return _stamp_key(text, IMAGE_BLOCK_RE, DIGEST_LINE_RE, "image.digest", digest)


def stamp_registry_text(text: str, registry: str) -> str:
    if not REGISTRY_RE.fullmatch(registry):
        raise ValueError(f"global.imageRegistry must be a registry host and path: {registry!r}")
    return _stamp_key(text, GLOBAL_BLOCK_RE, REGISTRY_LINE_RE, "global.imageRegistry", registry)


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


def stamp_chart_digests(
    digests: dict[str, str], image_registry: str | None = None, root: Path = ROOT
) -> list[Path]:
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
        text = stamp_values_text(values.read_text("utf-8"), component_digest(digests, target.component))
        stamped[values] = stamp_registry_text(text, image_registry) if image_registry else text
    for values, text in stamped.items():
        _write_atomic(values, text)
    return list(stamped)
