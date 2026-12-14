# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
"""Check whether changed paths affect pinned-tool release verification.

Usage: python3 -I -B release_check_scope.py --diff <base> <head> [--watch <path>]...
       python3 -I -B release_check_scope.py --paths [<path>...] [--watch <path>]...

Exits 0 when no changed path matches, 1 when at least one watched target matches (printing each
matched path), and 2 on an input error, replacement ref, or git failure so callers fail closed.
"""

import argparse
import dataclasses
import os
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2].resolve()
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import install_tool

OBJECT_ID = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")
GIT_NAMES = ("git.exe",) if os.name == "nt" else ("git",)
GIT_SETTINGS = ["-c", "core.ignorecase=false", "-c", "core.protectNTFS=false", "-c", "core.protectHFS=false"]
PATHSPEC_ENVIRONMENT = ("GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS")


class ScopeError(Exception):
    pass


@dataclasses.dataclass(frozen=True)
class WatchScope:
    files: tuple[str, ...]
    dirs: tuple[str, ...]


def is_absolute_folder(folder):
    return os.path.isabs(folder) and (os.name != "nt" or bool(os.path.splitdrive(folder)[0]))


def git_program():
    """Return git from an absolute PATH entry, never from the working directory."""
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        for name in GIT_NAMES if is_absolute_folder(folder) else ():
            candidate = os.path.join(folder, name)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
    raise ScopeError("git is not on PATH")


def run_git(args, root):
    environment = {key: value for key, value in os.environ.items() if key.upper() not in PATHSPEC_ENVIRONMENT}
    try:
        result = subprocess.run(
            [git_program(), "--no-replace-objects", *GIT_SETTINGS, *args],
            cwd=str(root),
            env=environment,
            capture_output=True,
            check=False,
        )
    except OSError as error:
        raise ScopeError(f"cannot run git: {type(error).__name__}") from None
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise ScopeError(message or f"git {args[0]} exited {result.returncode}")
    return result.stdout


def exact_rev(rev):
    if OBJECT_ID.fullmatch(rev) and set(rev) != {"0"}:
        return rev
    raise ScopeError(f"{rev!a} is not a non-zero full object id")


def normalize_rel_path(raw, *, allow_trailing_slash=False):
    text = raw.replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    trailing = allow_trailing_slash and text.endswith("/")
    core = text[:-1] if trailing else text
    if not core or core.startswith("/") or ":" in core:
        raise ScopeError(f"invalid repository-relative path {raw!a}")
    if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in core):
        raise ScopeError(f"non-ASCII or control character in path {raw!a}")
    if any(segment in ("", ".", "..") for segment in core.split("/")):
        raise ScopeError(f"unsafe path segments in {raw!a}")
    return f"{core}/" if trailing else core


def build_watch_scope(extra_watches):
    pins_file = install_tool.PINS.resolve().relative_to(REPO_ROOT).as_posix()
    install_dir = install_tool.HERE.resolve().relative_to(REPO_ROOT).as_posix() + "/"
    pins_dir = pathlib.Path(install_tool.read_pins.__file__).resolve().parent.relative_to(REPO_ROOT).as_posix() + "/"

    files = [pins_file.lower()]
    dirs = [install_dir.lower(), pins_dir.lower()]
    for raw in extra_watches:
        cleaned = raw.replace("\\", "/")
        if cleaned.endswith("/**"):
            dirs.append(normalize_rel_path(cleaned[:-2], allow_trailing_slash=True).lower())
        elif cleaned.endswith("/"):
            dirs.append(normalize_rel_path(cleaned, allow_trailing_slash=True).lower())
        else:
            files.append(normalize_rel_path(cleaned).lower())
    return WatchScope(files=tuple(dict.fromkeys(files)), dirs=tuple(dict.fromkeys(dirs)))


def matches_watch(path, scope):
    folded = path.lower()
    if folded in scope.files or any(folded.startswith(f"{entry}/") for entry in scope.files):
        return True
    return any(folded.startswith(prefix) or folded == prefix[:-1] for prefix in scope.dirs)


def changed_paths(base, head, root):
    base_rev = exact_rev(base)
    head_rev = exact_rev(head)
    if run_git(["for-each-ref", "--format=%(refname)", "refs/replace/"], root):
        raise ScopeError("the repository holds a ref under refs/replace/")
    for rev in (base_rev, head_rev):
        run_git(["cat-file", "-e", "--end-of-options", f"{rev}^{{commit}}"], root)
    output = run_git(
        [
            "diff",
            "--name-only",
            "--no-renames",
            "--no-relative",
            "--ignore-submodules=none",
            "-z",
            "--end-of-options",
            f"{base_rev}...{head_rev}",
            "--",
        ],
        root,
    )
    paths = []
    for entry in output.split(b"\0"):
        if not entry:
            continue
        try:
            paths.append(entry.decode("utf-8"))
        except UnicodeDecodeError:
            raise ScopeError("git diff produced a non-UTF-8 path") from None
    return paths


def matched_paths(paths, scope):
    matched = []
    seen = set()
    for raw in paths:
        norm = normalize_rel_path(raw)
        if norm in seen:
            continue
        seen.add(norm)
        if matches_watch(norm, scope):
            matched.append(norm)
    return matched


def main(argv):
    parser = argparse.ArgumentParser(description="Check whether changed paths affect release-pin verification.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--diff", nargs=2, metavar=("BASE", "HEAD"))
    source.add_argument("--paths", nargs="*", metavar="PATH")
    parser.add_argument("--watch", action="append", default=[])
    parser.add_argument("--root", default=str(REPO_ROOT))
    args = parser.parse_args(argv)
    try:
        scope = build_watch_scope(args.watch)
        paths = changed_paths(args.diff[0], args.diff[1], pathlib.Path(args.root)) if args.diff else args.paths
        hits = matched_paths(paths, scope)
    except ScopeError as error:
        print(f"release_check_scope: {error}", file=sys.stderr)
        return 2
    for path in hits:
        print(path)
    return 1 if hits else 0


if __name__ == "__main__":
    try:
        status = main(sys.argv[1:])
    except Exception as error:
        print(f"release_check_scope: stopped unexpectedly ({type(error).__name__})", file=sys.stderr)
        status = 2
    sys.exit(status)
