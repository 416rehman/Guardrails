# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Render the in-tree Compose files for a release: each image that is built locally is pulled by digest instead."""

from __future__ import annotations

from pathlib import Path
import re
import sys

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from component_tools import ROOT, bundle_tag_for_version, load_brand_contract, load_components_config
from oci_tools import compose_files, digest_ref, load_images

SERVICE_KEY_RE = re.compile(r"^(?P<indent> +)(?P<key>[A-Za-z_][\w-]*):(?P<rest>.*)$")
DOCKERFILE_RE = re.compile(r"^\s+dockerfile:\s*(?P<path>\S+)\s*$")
IMAGE_DEFAULT_RE = re.compile(r"\$\{(?P<variable>[A-Z][A-Z0-9_]*):-[^}]*\}")


def render_compose(text: str, refs: dict[str, str], version: str) -> str:
    """Drops each `build:` block and points the `image:` line after it at the digest reference of its Containerfile."""
    lines = text.splitlines()
    out: list[str] = [f"# Rendered for release {version}: the images below are pulled by digest, never built."]
    index = 0
    pending: tuple[int, str] | None = None
    while index < len(lines):
        line = lines[index]
        match = SERVICE_KEY_RE.match(line)
        if match and match["key"] == "build" and not match["rest"].strip():
            indent = len(match["indent"])
            block: list[str] = []
            index += 1
            while index < len(lines) and (not lines[index].strip() or len(lines[index]) - len(lines[index].lstrip()) > indent):
                block.append(lines[index])
                index += 1
            paths = [m["path"] for m in map(DOCKERFILE_RE.match, block) if m]
            if len(paths) != 1 or paths[0] not in refs:
                raise ValueError(f"compose build block names a Containerfile with no published image: {paths}")
            pending = (indent, refs[paths[0]])
            continue
        if pending is not None and match and len(match["indent"]) < pending[0]:
            raise ValueError("compose build block has no image line after it")
        if pending is not None and match and match["key"] == "image" and len(match["indent"]) == pending[0]:
            override = IMAGE_DEFAULT_RE.search(match["rest"])
            image = f"${{{override['variable']}:-{pending[1]}}}" if override else pending[1]
            out.append(f"{match['indent']}image: {image}")
            pending = None
        else:
            out.append(line)
        index += 1
    if pending is not None:
        raise ValueError("compose build block has no image line after it")
    rendered = "\n".join(out) + "\n"
    if re.search(r"^\s+build:", rendered, re.MULTILINE):
        raise ValueError("rendered compose file still builds an image")
    return rendered


def render_release_compose(digests: dict, out_dir: Path, version: str, root: Path = ROOT) -> list[Path]:
    cfg = load_components_config(root)
    namespace = str(load_brand_contract(root, cfg)["identity"]["namespace"])
    by_name = {entry["name"]: digest_ref(entry) for entry in digests["images"]}
    refs = {image.containerfile: by_name[image.name] for image in load_images(cfg, root) if image.name in by_name}
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for source in compose_files(cfg, root):
        target = out_dir / f"{namespace}-{version}-{source.stem}.compose.yml"
        target.write_text(render_compose(source.read_text("utf-8"), refs, bundle_tag_for_version(version, root)), "utf-8")
        written.append(target)
    return written
