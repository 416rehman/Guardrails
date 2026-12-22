# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
"""Classify changed repository paths into fail-safe CI job toggles.

Usage:
  python3 -I -B ci_scope.py --mode verify (--diff <base> <head> | --paths [<path>...]) [--root <dir>]
  python3 -I -B ci_scope.py --mode fuzz   (--diff <base> <head> | --paths [<path>...]) [--root <dir>]

Prints `<key>=true|false` lines for the requested mode. Exits 0 on success and 2 on invalid
inputs, replacement refs, unreadable manifests, or git failures so callers fall back to running
every job.
"""

from __future__ import annotations

import argparse
import dataclasses
import pathlib
import sys
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2].resolve()
INSTALL_TOOL_DIR = HERE.parent / "install-tool"
if str(INSTALL_TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALL_TOOL_DIR))

import release_check_scope

VERIFY_OUTPUTS = (
    "rust",
    "pkcs11",
    "postgres",
    "desktop",
    "windows_driver",
    "deny",
    "vet_unsafe",
    "tools",
    "proto",
    "qa_e2e",
)
FUZZ_OUTPUT = "run_fuzz"
ALL_KEYS = (*VERIFY_OUTPUTS, "fuzz")
ALL_VERIFY = frozenset(VERIFY_OUTPUTS)
EVERYTHING = frozenset(ALL_KEYS)

# Root packages whose transitive Cargo path dependencies define each scoped job's inputs.
JOB_ROOTS: dict[str, tuple[str, ...]] = {
    "pkcs11": ("programs/grdr-keys-pkcs11",),
    "postgres": ("crates/grdr-rel-postgres", "programs/grdr-server", "programs/grdr"),
    "desktop": ("desktop/grdr-desktop",),
    "windows_driver": ("platform/windows/grdr-driver",),
    "vet_unsafe": ("crates/grdr-ipc-os", "crates/grdr-crypto"),
    "qa_e2e": ("programs/grdr-server",),
    "fuzz": ("fuzz",),
}

# Non-Rust files read at compile time or by tests in specific packages.
FILE_TO_PACKAGES: dict[str, tuple[str, ...]] = {
    "lifecycle.toml": ("crates/grdr-compat",),
    "contracts/support.toml": ("crates/grdr-compat",),
    "contracts/upgrade-path.json": ("crates/grdr-compat",),
    "deploy/release/dist.toml": ("crates/grdr-ports",),
    "deploy/packaging/uninstall.toml": ("crates/grdr-schema", "programs/grdr"),
    "deploy/packaging/wix/package.wxs": ("crates/grdr-schema",),
    "deploy/packaging/windows/grdr-services.json": ("crates/grdr-schema",),
    "deploy/packaging/deb/scripts/postrm.sh": ("programs/grdr",),
    "deploy/airgap/readme.md": ("programs/grdr",),
    "deploy/packaging/systemd/server.toml": ("crates/grdr-server-config",),
    "deploy/docker/server.toml": ("crates/grdr-server-config",),
    "deploy/helm/grdr-node-sensor/templates/daemonset.yaml": ("programs/grdr-daemon",),
    "spec/hook-broker/secret-indicators.yaml": ("crates/grdr-broker",),
    "sdk/conformance/rest-gitops-vectors.json": ("programs/grdr-server",),
    "bpf/grdr-sensor-linux-bpf/src/hooks_inventory.rs": ("crates/grdr-sensor-linux",),
}

# Explicit extra job triggers for files read directly by CI commands or tests.
EXACT_TRIGGERS: dict[str, frozenset[str]] = {
    "cargo.toml": EVERYTHING,
    "cargo.lock": EVERYTHING,
    "rust-toolchain.toml": EVERYTHING,
    "rustfmt.toml": frozenset({"rust", "desktop", "windows_driver"}),
    "clippy.toml": frozenset({"rust", "desktop", "windows_driver"}),
    "contracts/architecture.toml": ALL_VERIFY,
    "contracts/limits.toml": frozenset(
        {"rust", "pkcs11", "postgres", "desktop", "windows_driver", "vet_unsafe", "qa_e2e", "fuzz"}
    ),
    "contracts/interface/docs-rules.json": frozenset(),
    "deploy/compose/ha.yml": frozenset({"postgres"}),
    "scripts/postgres-live.mjs": frozenset({"postgres"}),
    "scripts/postgres-live.test.mjs": frozenset({"postgres"}),
    "scripts/dev/buffa-redact.mjs": frozenset({"proto"}),
    "scripts/dev/buffa-redact.test.mjs": frozenset({"proto"}),
    "scripts/dev/proto-gate.mjs": frozenset({"proto"}),
    "scripts/dev/proto-gate.test.mjs": frozenset({"proto"}),
    "web/packages/api/src/enum_tables.ts": frozenset({"rust", "qa_e2e"}),
    ".github/workflows/verify.yml": ALL_VERIFY,
    ".github/workflows/fuzz.yml": frozenset({"tools", "fuzz"}),
    "desktop/rune.lock.toml": frozenset({"desktop"}),
}

GLOBAL_PREFIXES: tuple[tuple[str, frozenset[str]], ...] = (
    (".cargo/", EVERYTHING),
    (".github/actions/ci-scope/", EVERYTHING),
    (".github/actions/tree-paths/", EVERYTHING),
    ("security/", EVERYTHING),
    ("contracts/codes/", frozenset({"rust", "pkcs11", "postgres", "desktop", "vet_unsafe", "qa_e2e", "fuzz"})),
    ("packs/", frozenset({"rust", "pkcs11", "postgres", "desktop", "windows_driver", "vet_unsafe", "qa_e2e", "fuzz"})),
    (".clusterfuzzlite/", frozenset({"fuzz"})),
)

IGNORE_EXACT = frozenset({
    "license",
    "notice",
    "llms.txt",
    ".gitignore",
    ".gitattributes",
    ".dockerignore",
    ".semgrepignore",
})

IGNORE_PREFIXES = (
    "docs/",
    "resources/docs/",
    "dev-docs/",
    "website/",
    "rfcs/",
    "spec/",
    "sdk/",
    "deploy/",
    ".claude/",
    ".agents/",
    ".codex/",
    ".gemini/",
    "scripts/dev/",
    "platform/browser-ext/",
    "platform/macos/",
    "bpf/",
)

# Files scanned by .github/actions/install-tool/test_install_tool.py NoBuildFetchTest.
NO_BUILD_FETCH_NAMES = frozenset({"build.rs", "cargo.toml", "package.json", "pnpm-workspace.yaml"})
DENY_CONFIG_NAMES = frozenset({"deny.toml", ".deny.toml", ".deny.exceptions.toml"})


class ClassifierError(Exception):
    pass


@dataclasses.dataclass(frozen=True)
class ClosureIndex:
    jobs: dict[str, frozenset[str]]
    known_packages: frozenset[str]


def _is_no_build_fetch_input(path_lower: str) -> bool:
    parts = path_lower.split("/")
    name = parts[-1]
    if path_lower.startswith(".github/actions/install-tool/"):
        return False
    return (
        (len(parts) == 3 and path_lower.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")))
        or path_lower.startswith((".github/actions/", ".cargo/"))
        or name in NO_BUILD_FETCH_NAMES
        or (name.startswith("buf") and name.endswith(".yaml"))
    )


def _is_deny_file(name: str) -> bool:
    return name in DENY_CONFIG_NAMES or (name.startswith("deny.") and name.endswith(".toml"))


def _read_toml(path: pathlib.Path) -> dict:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ClassifierError(f"cannot read {path}: {error}") from None


def _collect_dep_refs(manifest: dict, manifest_dir: pathlib.Path, root: pathlib.Path) -> set[str]:
    deps: set[str] = set()
    sections = ("dependencies", "dev-dependencies", "build-dependencies")
    tables: list[dict] = [manifest]
    targets = manifest.get("target")
    if isinstance(targets, dict):
        tables.extend(entry for entry in targets.values() if isinstance(entry, dict))
    for table in tables:
        for section in sections:
            entries = table.get(section)
            if not isinstance(entries, dict):
                continue
            for key, value in entries.items():
                if not isinstance(value, dict):
                    continue
                if isinstance(value.get("path"), str):
                    target = (manifest_dir / value["path"]).resolve()
                    try:
                        deps.add(target.relative_to(root).as_posix().lower())
                    except ValueError:
                        raise ClassifierError(f"path dependency escapes repo root: {value['path']}") from None
                elif value.get("workspace"):
                    deps.add(f"ws:{key.lower()}")
    return deps


def load_job_closures(root: pathlib.Path) -> ClosureIndex:
    """Build transitive Cargo path-dependency closures for each scoped job."""
    resolved_root = root.resolve()
    root_manifest_path = resolved_root / "Cargo.toml"
    root_manifest = _read_toml(root_manifest_path)
    ws_deps = root_manifest.get("workspace", {}).get("dependencies", {})
    ws_paths = {
        key.lower(): value["path"].lower().rstrip("/")
        for key, value in ws_deps.items()
        if isinstance(value, dict) and isinstance(value.get("path"), str)
    }

    graph: dict[str, set[str]] = {}
    patterns = (
        "crates/*/Cargo.toml",
        "programs/*/Cargo.toml",
        "desktop/*/Cargo.toml",
        "platform/windows/*/Cargo.toml",
        "fuzz/Cargo.toml",
    )
    for pattern in patterns:
        for manifest_path in sorted(resolved_root.glob(pattern)):
            manifest = _read_toml(manifest_path)
            pkg_rel = manifest_path.parent.relative_to(resolved_root).as_posix().lower()
            raw_deps = _collect_dep_refs(manifest, manifest_path.parent, resolved_root)
            resolved_deps: set[str] = set()
            for dep in raw_deps:
                if dep.startswith("ws:"):
                    mapped = ws_paths.get(dep[3:])
                    if mapped:
                        resolved_deps.add(mapped)
                else:
                    resolved_deps.add(dep)
            graph[pkg_rel] = resolved_deps

    jobs: dict[str, frozenset[str]] = {}
    for job, starts in JOB_ROOTS.items():
        seen: set[str] = set()
        stack = [s.lower() for s in starts]
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            stack.extend(graph.get(current, ()))
        jobs[job] = frozenset(seen)
    return ClosureIndex(jobs=jobs, known_packages=frozenset(graph))


def _package_hits(pkg: str, closures: ClosureIndex) -> set[str]:
    hits = {"rust"}
    if pkg == "crates/grdr-proto":
        hits.add("proto")
    if pkg not in closures.known_packages:
        # Unknown, deleted, or newly relocated package under crates/ or programs/: fail safe.
        hits.update(JOB_ROOTS)
        return hits
    for job in JOB_ROOTS:
        if pkg in closures.jobs[job]:
            hits.add(job)
    return hits


def _classify_one(path_lower: str, closures: ClosureIndex) -> set[str]:
    name = path_lower.rsplit("/", 1)[-1]
    hits: set[str] = set()
    if _is_no_build_fetch_input(path_lower):
        hits.add("tools")

    if path_lower in FILE_TO_PACKAGES:
        for pkg in FILE_TO_PACKAGES[path_lower]:
            hits.update(_package_hits(pkg, closures))
        return hits

    if path_lower in EXACT_TRIGGERS:
        hits.update(EXACT_TRIGGERS[path_lower])
        return hits

    for prefix, trigger in GLOBAL_PREFIXES:
        if path_lower.startswith(prefix):
            hits.update(trigger)
            return hits

    if path_lower.startswith((".github/actions/install-tool/", ".github/actions/pins/")):
        hits.update(("tools", "proto"))
        return hits

    if path_lower.startswith(".github/"):
        return hits

    if path_lower.startswith("contracts/proto/"):
        hits.add("proto")
        hits.update(_package_hits("crates/grdr-proto", closures))
        return hits

    if path_lower.startswith("contracts/interface/"):
        hits.update(_package_hits("crates/grdr-schema", closures))
        hits.update(("desktop", "windows_driver"))
        return hits

    if path_lower.startswith("contracts/"):
        hits.update(EVERYTHING - {"tools", "proto"})
        return hits

    if name.endswith(".md"):
        return hits

    if path_lower.startswith(("crates/", "programs/")):
        parts = path_lower.split("/")
        if len(parts) >= 3:
            pkg = f"{parts[0]}/{parts[1]}"
            hits.update(_package_hits(pkg, closures))
            if name == "cargo.toml" or _is_deny_file(name):
                hits.add("deny")
            if name == "cargo.toml":
                hits.add("vet_unsafe")
            return hits
        hits.update(EVERYTHING)
        return hits

    if path_lower.startswith("fuzz/"):
        hits.add("fuzz")
        if name in ("cargo.toml", "cargo.lock") or _is_deny_file(name):
            hits.add("deny")
        return hits

    if path_lower.startswith(("desktop/grdr-desktop/", "desktop/rune-patches/")):
        hits.add("desktop")
        return hits

    if path_lower.startswith("platform/windows/grdr-driver/"):
        hits.add("windows_driver")
        return hits

    if path_lower.startswith("web/"):
        hits.add("qa_e2e")
        return hits

    if path_lower in IGNORE_EXACT or path_lower.startswith(IGNORE_PREFIXES):
        return hits

    # Unrecognised path: fail safe and run every job.
    return set(EVERYTHING)


def classify_paths(
    paths: list[str],
    root: pathlib.Path = REPO_ROOT,
    *,
    closures: ClosureIndex | None = None,
) -> dict[str, bool]:
    """Return boolean CI toggles for a list of repository-relative paths."""
    if not paths:
        return {key: False for key in ALL_KEYS}
    resolved_closures = load_job_closures(root) if closures is None else closures
    active: set[str] = set()
    for raw in paths:
        try:
            normalized = release_check_scope.normalize_rel_path(raw)
        except release_check_scope.ScopeError as error:
            raise ClassifierError(str(error)) from None
        active.update(_classify_one(normalized.lower(), resolved_closures))
        if active == EVERYTHING:
            break
    return {key: key in active for key in ALL_KEYS}


def format_outputs(toggles: dict[str, bool], mode: str) -> list[str]:
    if mode == "fuzz":
        val = "true" if toggles["fuzz"] else "false"
        return [f"{FUZZ_OUTPUT}={val}"]
    return [f"{key}={'true' if toggles[key] else 'false'}" for key in VERIFY_OUTPUTS]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Classify changed paths for CI job scoping.")
    parser.add_argument("--mode", choices=("verify", "fuzz"), default="verify")
    parser.add_argument("--event", default="pull_request")
    source = parser.add_mutually_exclusive_group(required=False)
    source.add_argument("--diff", nargs=2, metavar=("BASE", "HEAD"))
    source.add_argument("--paths", nargs="*", metavar="PATH")
    parser.add_argument("--root", default=str(REPO_ROOT))
    args = parser.parse_args(argv)

    if args.event != "pull_request":
        for line in format_outputs({key: True for key in ALL_KEYS}, args.mode):
            print(line)
        return 0

    try:
        root = pathlib.Path(args.root)
        if args.diff is not None:
            paths = release_check_scope.changed_paths(args.diff[0], args.diff[1], root)
            if not paths:
                # An empty diff on a pull_request event is anomalous; fail safe.
                result = {key: True for key in ALL_KEYS}
            else:
                result = classify_paths(paths, root)
        elif args.paths is not None:
            result = classify_paths(args.paths, root)
        else:
            raise ClassifierError("expected --diff or --paths for pull_request event")
    except (release_check_scope.ScopeError, ClassifierError) as error:
        print(f"ci_scope: {error}", file=sys.stderr)
        return 2

    for line in format_outputs(result, args.mode):
        print(line)
    return 0


if __name__ == "__main__":
    try:
        status = main(sys.argv[1:])
    except Exception as error:
        print(f"ci_scope: stopped unexpectedly ({type(error).__name__})", file=sys.stderr)
        status = 2
    sys.exit(status)
