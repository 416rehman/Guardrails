# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Which workflows, and which jobs of them, may run in a custodian environment (docs/design/22 section 6.1)."""

from __future__ import annotations

from pathlib import Path
import re
import sys
from typing import Any

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import release_tools as rt

JOB_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,99}\Z")
JOB_LINE_RE = re.compile(r"^(\s*)([A-Za-z_][A-Za-z0-9_-]*):\s*(?:#.*)?$")
ENVIRONMENT_LINE_RE = re.compile(r"^(\s*)environment:\s*(.*?)\s*$")
NAME_LINE_RE = re.compile(r"^\s*name:\s*(.*?)\s*$")


def check_workflow_entries(root: Path, workflows: Any, rel: str) -> None:
    if not isinstance(workflows, list) or not workflows or not all(isinstance(w, dict) for w in workflows):
        raise ValueError(f"{rel}: list each workflow that may use a custodian environment as a [[workflows]] table")
    paths: set[str] = set()
    for entry in workflows:
        path = entry.get("path")
        if not isinstance(path, str) or not path:
            raise ValueError(f"{rel}: every [[workflows]] table needs a `path`")
        rt._confine_repo_path(root, path)
        if path in paths:
            raise ValueError(f"{rel}: workflow `{path}` is listed twice")
        paths.add(path)
        jobs = entry.get("jobs")
        if jobs is None:
            continue
        if not isinstance(jobs, list) or not jobs or len(set(jobs)) != len(jobs) or not all(
            isinstance(job, str) and JOB_ID_RE.match(job) for job in jobs
        ):
            raise ValueError(f"{rel}: `jobs` of `{path}` must list each job once by its id")


def workflow_jobs(request: dict[str, Any]) -> dict[str, set[str] | None]:
    """Each listed workflow's path and the jobs that may use a custodian environment (None: any job)."""
    return {
        Path(entry["path"]).as_posix(): set(entry["jobs"]) if "jobs" in entry else None
        for entry in request["workflows"]
    }


def environment_values(text: str) -> list[tuple[int, str]]:
    """`(line, value)` of every job `environment:`, inline or as the `name:` of a mapping."""
    lines = text.splitlines()
    values = []
    for index, line in enumerate(lines):
        match = ENVIRONMENT_LINE_RE.match(line)
        if not match:
            continue
        value = match.group(2)
        if not value:
            indent = len(match.group(1))
            for nested in lines[index + 1:]:
                if nested.strip() and len(nested) - len(nested.lstrip()) <= indent:
                    break
                name = NAME_LINE_RE.match(nested)
                if name:
                    value = name.group(1)
                    break
        values.append((index + 1, value.split("#", 1)[0].strip().strip("'\"")))
    return values


def owning_jobs(text: str) -> dict[int, str]:
    """The job id that owns each line of a workflow, found from the indentation under `jobs:`."""
    owners: dict[int, str] = {}
    in_jobs = False
    job_indent: int | None = None
    current: str | None = None
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            in_jobs = line.split("#", 1)[0].strip() == "jobs:"
            job_indent, current = None, None
            continue
        if not in_jobs:
            continue
        job = JOB_LINE_RE.match(line)
        if job_indent is None and job:
            job_indent = indent
        if job_indent is not None and indent == job_indent and job:
            current = job.group(2)
        elif current is not None:
            owners[number] = current
    return owners


def uncovered_environment_uses(
    workflows_dir: Path, root: Path, listed: dict[str, set[str] | None], custodian_envs: set[str]
) -> list[str]:
    """Every use of a custodian environment, or of an environment chosen by an expression, that the
    listed workflows and jobs do not cover. A workflow outside the list may name other environments,
    but not one chosen by an expression; a listed workflow with a job list may use a custodian
    environment only in those jobs, and only by a literal name."""
    problems = []
    for path in sorted(workflows_dir.glob("*.y*ml")):
        rel = path.relative_to(root).as_posix()
        if rel in listed and listed[rel] is None:
            continue
        text = path.read_text("utf-8")
        owners = owning_jobs(text) if rel in listed else {}
        for line, value in environment_values(text):
            if "${{" in value:
                problems.append(f"{rel}:{line} chooses its environment by an expression")
            elif value in custodian_envs and (rel not in listed or owners.get(line) not in listed[rel]):
                where = f" in job `{owners[line]}`" if line in owners else ""
                problems.append(f"{rel}:{line}{where} uses the custodian environment `{value}`")
    return problems
