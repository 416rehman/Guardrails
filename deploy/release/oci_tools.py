# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""The container images and Helm charts a release publishes: the plan, the digests recorded as each is pushed, and the manifest entries they become (docs/design/24 sections 2 and 10)."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from chart_tools import chart_targets, validate_oci_digest
from component_tools import ROOT, confine_repo_path, load_components_config, load_dist_contract
from config_tools import parse_semver

DIGESTS_SCHEMA = "grdr.oci-digests.v1"
OCI_SCHEME = "oci://"
NAME_RE = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*\Z")
PLATFORM_RE = re.compile(r"[a-z0-9]+/[a-z0-9]+\Z")
REGISTRY_RE = re.compile(r"[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+\Z")
PACKAGE_FLAG_RE = re.compile(r"(?<![\w-])-p\s+([A-Za-z0-9_-]+)")


@dataclass(frozen=True)
class ImageSpec:
    name: str
    containerfile: str
    platforms: tuple[str, ...]
    packages: tuple[str, ...]
    kernel_object: bool


@dataclass(frozen=True)
class Registry:
    container: str
    helm_oci: str

    @property
    def host(self) -> str:
        return self.container.split("/", 1)[0]


def platform_arch(platform: str) -> str:
    return platform.split("/", 1)[1]


def _string_list(entry: dict[str, Any], key: str, where: str) -> tuple[str, ...]:
    value = entry.get(key)
    if not isinstance(value, list) or not value or not all(isinstance(item, str) and item for item in value):
        raise ValueError(f"{where} needs a non-empty list of strings in `{key}`")
    if len(set(value)) != len(value):
        raise ValueError(f"{where} lists a `{key}` entry twice")
    return tuple(value)


def load_runners(cfg: dict[str, Any]) -> dict[str, str]:
    runners = cfg.get("oci", {}).get("runners")
    if not isinstance(runners, dict) or not runners:
        raise ValueError("components.toml [oci.runners] must map each image platform to its runner")
    for platform, runner in runners.items():
        if not PLATFORM_RE.match(platform) or not isinstance(runner, str) or not runner:
            raise ValueError(f"components.toml [oci.runners] entry is invalid: {platform!r}")
    return dict(runners)


def load_images(cfg: dict[str, Any], root: Path = ROOT) -> list[ImageSpec]:
    raw_images = cfg.get("images")
    if not isinstance(raw_images, list) or not raw_images:
        raise ValueError("components.toml declares no [[images]]")
    runners = load_runners(cfg)
    images: list[ImageSpec] = []
    for entry in raw_images:
        name = entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not NAME_RE.match(name):
            raise ValueError(f"components.toml [[images]] entry needs a lowercase name: {entry!r}")
        where = f"components.toml image {name!r}"
        if any(image.name == name for image in images):
            raise ValueError(f"{where} is declared twice")
        containerfile = entry.get("containerfile")
        if not isinstance(containerfile, str) or not confine_repo_path(root, containerfile).is_file():
            raise ValueError(f"{where} names a Containerfile that does not exist: {containerfile!r}")
        platforms = _string_list(entry, "platforms", where)
        unknown = [p for p in platforms if p not in runners]
        if unknown:
            raise ValueError(f"{where} builds for {unknown} with no runner in [oci.runners]")
        kernel_object = entry.get("kernel_object")
        if not isinstance(kernel_object, bool):
            raise ValueError(f"{where} must set kernel_object to true or false")
        images.append(ImageSpec(name, containerfile, platforms, _string_list(entry, "packages", where), kernel_object))
    return images


def check_images(cfg: dict[str, Any], root: Path = ROOT) -> list[ImageSpec]:
    """Checks each image against its Containerfile and chart, and returns the images."""
    images = load_images(cfg, root)
    for image in images:
        text = confine_repo_path(root, image.containerfile).read_text("utf-8")
        built = set(PACKAGE_FLAG_RE.findall(text))
        if built != set(image.packages):
            raise ValueError(
                f"image {image.name!r} lists packages {sorted(image.packages)} but {image.containerfile} builds {sorted(built)}"
            )
        if image.kernel_object != ("KERNEL_OBJECT_DIR" in text):
            raise ValueError(f"image {image.name!r} kernel_object disagrees with {image.containerfile}")
    named = {image.name for image in images}
    for target in chart_targets(cfg):
        if target.component not in named:
            raise ValueError(f"chart {target.path!r} names component {target.component!r}, which no [[images]] entry builds")
        declared = re.search(r"^name:\s*(\S+)\s*$", confine_repo_path(root, f"{target.path}/Chart.yaml").read_text("utf-8"), re.MULTILINE)
        if declared is None or declared[1] != Path(target.path).name:
            raise ValueError(f"chart {target.path!r} must be named after its folder in Chart.yaml")
    compose_files(cfg, root)
    return images


def compose_files(cfg: dict[str, Any], root: Path = ROOT) -> list[Path]:
    listed = _string_list(cfg.get("oci", {}), "compose_files", "components.toml [oci]")
    paths = [confine_repo_path(root, rel) for rel in listed]
    missing = [rel for rel, path in zip(listed, paths) if not path.is_file()]
    if missing:
        raise ValueError(f"components.toml [oci] compose_files lists files that do not exist: {missing}")
    return paths


def resolve_registry(dist: dict[str, Any], namespace: str = "") -> Registry:
    registries = dist.get("registries", {})
    container = str(registries.get("container", "")).strip()
    helm_oci = str(registries.get("helm_oci", "")).strip()
    if not REGISTRY_RE.match(container) or not helm_oci.startswith(f"{OCI_SCHEME}{container}/"):
        raise ValueError("dist.toml [registries] container and helm_oci must name one registry, helm_oci beneath container")
    if not namespace:
        return Registry(container, helm_oci)
    if not REGISTRY_RE.match(namespace):
        raise ValueError(f"registry namespace must be a lowercase registry host and path: {namespace!r}")
    charts_path = helm_oci.removeprefix(f"{OCI_SCHEME}{container}")
    return Registry(namespace, f"{OCI_SCHEME}{namespace}{charts_path}")


def release_tags(version: str) -> list[str]:
    """`<v>` always, and `<major>.<minor>` for a release that is not a prerelease."""
    major, minor, _ = parse_semver(version)
    return [version] if "-" in version else [version, f"{major}.{minor}"]


def build_plan(version: str, namespace: str = "", root: Path = ROOT) -> dict[str, Any]:
    cfg = load_components_config(root)
    registry = resolve_registry(load_dist_contract(root, cfg), namespace)
    images = check_images(cfg, root)
    runners = load_runners(cfg)
    tags = release_tags(version)
    return {
        "version": version,
        "registry": registry.container,
        "registry_host": registry.host,
        "helm_registry": registry.helm_oci,
        "tags": " ".join(tags),
        "build_matrix": {
            "include": [
                {
                    "image": image.name,
                    "platform": platform,
                    "arch": platform_arch(platform),
                    "runner": runners[platform],
                    "containerfile": image.containerfile,
                    "repository": f"{registry.container}/{image.name}",
                    "kernel_object": image.kernel_object,
                }
                for image in images
                for platform in image.platforms
            ]
        },
        "image_matrix": {
            "include": [
                {
                    "image": image.name,
                    "repository": f"{registry.container}/{image.name}",
                    "platforms": " ".join(image.platforms),
                    "packages": " ".join(image.packages),
                }
                for image in images
            ]
        },
        "charts": [
            {"name": Path(t.path).name, "path": t.path, "component": t.component} for t in chart_targets(cfg)
        ],
    }


def _sha256_digest(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _positive_size(size: Any, label: str) -> int:
    if isinstance(size, bool) or not isinstance(size, int) or size < 1:
        raise ValueError(f"{label} size must be a positive integer")
    return size


def index_record(name: str, repository: str, platforms: list[str], index: bytes) -> dict[str, Any]:
    """The record of a pushed image index, from the raw index the registry serves, which must hold exactly the platforms."""
    try:
        doc = json.loads(index)
        listed = sorted(
            f"{m['platform']['os']}/{m['platform']['architecture']}" for m in doc["manifests"]
        )
    except (ValueError, KeyError, TypeError) as err:
        raise ValueError(f"image {name!r} is not an index of platform images") from err
    if listed != sorted(platforms):
        raise ValueError(f"image {name!r} index lists {listed}, expected {sorted(platforms)}")
    return {
        "kind": "image",
        "name": name,
        "repository": repository,
        "digest": _sha256_digest(index),
        "size_bytes": _positive_size(len(index), f"image {name!r}"),
    }


def chart_record(name: str, repository: str, version: str, push_output: str, manifest: bytes) -> dict[str, Any]:
    """The record of a pushed chart: the digest `helm push` printed must be the digest of the manifest the registry serves."""
    printed = re.findall(r"^Digest: (\S+)$", push_output, re.MULTILINE)
    if len(printed) != 1:
        raise ValueError(f"helm push of chart {name!r} printed {len(printed)} digests, expected one")
    digest = validate_oci_digest(printed[0], f"chart {name!r} digest")
    if _sha256_digest(manifest) != digest:
        raise ValueError(f"chart {name!r} manifest does not hash to the digest helm push printed")
    return {
        "kind": "chart",
        "name": name,
        "repository": repository,
        "version": version,
        "digest": digest,
        "size_bytes": _positive_size(len(manifest), f"chart {name!r}"),
    }


def leg_digest(image: str, platform: str, metadata: dict[str, Any]) -> dict[str, str]:
    digest = metadata.get("containerimage.digest")
    return {"image": image, "platform": platform, "digest": validate_oci_digest(digest, f"{image} {platform} digest")}


def _read_records(records_dir: Path, kind: str) -> dict[str, dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}
    for path in sorted(records_dir.glob(f"*.{kind}.json")):
        record = json.loads(path.read_text("utf-8"))
        if record.get("kind") != kind or not isinstance(record.get("name"), str):
            raise ValueError(f"{path.name} is not a {kind} record")
        if record["name"] in records:
            raise ValueError(f"two {kind} records name {record['name']!r}")
        validate_oci_digest(record.get("digest"), f"{path.name} digest")
        _positive_size(record.get("size_bytes"), path.name)
        records[record["name"]] = record
    return records


def image_digests(records_dir: Path, root: Path = ROOT) -> dict[str, str]:
    cfg = load_components_config(root)
    records = _read_records(records_dir, "image")
    missing = [image.name for image in load_images(cfg, root) if image.name not in records]
    if missing:
        raise ValueError(f"no image record for {missing}")
    return {name: record["digest"] for name, record in records.items()}


def collect_digests(records_dir: Path, version: str, root: Path = ROOT) -> dict[str, Any]:
    """The one digests file of a release; refuses when an image or a chart declared for the release has no record."""
    cfg = load_components_config(root)
    parse_semver(version)
    images = _read_records(records_dir, "image")
    charts = _read_records(records_dir, "chart")
    for kind, records, expected in (
        ("image", images, [image.name for image in load_images(cfg, root)]),
        ("chart", charts, [Path(t.path).name for t in chart_targets(cfg)]),
    ):
        missing = [name for name in expected if name not in records]
        if missing:
            raise ValueError(f"no {kind} record for {missing}")
    return {
        "schema": DIGESTS_SCHEMA,
        "version": version,
        "images": [images[name] for name in sorted(images)],
        "charts": [charts[name] for name in sorted(charts)],
    }


def load_digests(path: Path) -> dict[str, Any]:
    doc = json.loads(path.read_text("utf-8"))
    if not isinstance(doc, dict) or doc.get("schema") != DIGESTS_SCHEMA:
        raise ValueError(f"{path} is not a {DIGESTS_SCHEMA} file")
    for kind in ("images", "charts"):
        entries = doc.get(kind)
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"{path} lists no {kind}")
        for entry in entries:
            validate_oci_digest(entry.get("digest"), f"{path.name} {kind} digest")
            _positive_size(entry.get("size_bytes"), f"{path.name} {kind}")
    return doc


def digest_ref(entry: dict[str, Any]) -> str:
    return f"{entry['repository'].removeprefix(OCI_SCHEME)}@{entry['digest']}"


def component_digests(doc: dict[str, Any]) -> dict[str, str]:
    return {entry["name"]: entry["digest"] for entry in doc["images"]}


def oci_artefacts(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Manifest entries for what the registry holds. Their signatures are in the registry, so they carry no sigstore bundle."""
    entries: list[dict[str, Any]] = []
    for kind, key, name_prefix, os_kind, arch in (
        ("container-image", "images", "", "linux", "multi"),
        ("helm-chart", "charts", "charts/", "any", "noarch"),
    ):
        for entry in doc[key]:
            entries.append(
                {
                    "name": f"{name_prefix}{entry['name']}",
                    "kind": kind,
                    "os": os_kind,
                    "arch": arch,
                    "uri": digest_ref(entry),
                    "sha256": entry["digest"].removeprefix("sha256:"),
                    "size_bytes": entry["size_bytes"],
                    "oci_digest": entry["digest"],
                    "platform_signature_present": False,
                }
            )
    return entries
