# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Install the pinned Helm release: its version and archive digests come from security/supply-chain/build-tools.toml."""

from __future__ import annotations

import hashlib
import io
import os
import platform
from pathlib import Path
import re
import sys
import tarfile
import tomllib
from typing import Any
import urllib.request

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from component_tools import ROOT

BUILD_TOOLS_REL = "security/supply-chain/build-tools.toml"
VERSION_RE = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+\Z")
DOWNLOAD_TIMEOUT_SECONDS = 120
ARCHIVE_ARCHES = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}


def helm_pin(root: Path = ROOT) -> dict[str, Any]:
    table = tomllib.loads((root / BUILD_TOOLS_REL).read_text("utf-8")).get("tool", {}).get("helm")
    if not isinstance(table, dict) or not VERSION_RE.match(str(table.get("version", ""))):
        raise ValueError(f"{BUILD_TOOLS_REL} has no [tool.helm] with a vX.Y.Z version")
    release_url = table.get("release_url")
    sha256 = table.get("sha256")
    if not isinstance(release_url, str) or not release_url.startswith("https://") or not isinstance(sha256, dict):
        raise ValueError(f"{BUILD_TOOLS_REL} [tool.helm] needs an https release_url and a [tool.helm.sha256] table")
    return table


def archive_name(version: str, arch: str) -> str:
    return f"helm-{version}-linux-{arch}.tar.gz"


def install_helm_verified(version: str, dest_dir: Path, root: Path = ROOT, arch: str | None = None) -> Path:
    pin = helm_pin(root)
    if version != pin["version"]:
        raise ValueError(f"helm {version} is not the pinned version {pin['version']}")
    arch_key = ARCHIVE_ARCHES.get(arch or platform.machine().lower())
    expected = pin["sha256"].get(f"linux-{arch_key}") if arch_key else None
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError(f"no pinned SHA-256 digest for helm {version} on {arch or platform.machine()}")
    name = archive_name(version, str(arch_key))
    with urllib.request.urlopen(f"{pin['release_url'].rstrip('/')}/{name}", timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
        raw = response.read()
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected:
        raise ValueError(f"helm archive SHA-256 mismatch for {name}: expected {expected}, got {actual}")
    member_name = f"linux-{arch_key}/helm"
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        member = next((m for m in archive.getmembers() if m.name == member_name and m.isfile()), None)
        source = archive.extractfile(member) if member else None
        if source is None:
            raise ValueError(f"{name} holds no {member_name}")
        dest_dir.mkdir(parents=True, exist_ok=True)
        out_bin = dest_dir / "helm"
        with os.fdopen(os.open(out_bin, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o755), "wb") as target:
            target.write(source.read())
    return out_bin
