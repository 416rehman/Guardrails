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

ALLOWED_WORKFLOW_KEYS = frozenset({"path", "jobs"})
JOB_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,99}\Z")
ENV_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+\Z")
JOB_LINE_RE = re.compile(r"^(\s*)([A-Za-z_][A-Za-z0-9_-]*):\s*(?:#.*)?$")
JOBS_HEADER_RE = re.compile(r"^jobs:\s*(?:#.*)?$")
QUOTED_JOBS_HEADER_RE = re.compile(r"""^(['"])jobs\1\s*:""")
ENVIRONMENT_LINE_RE = re.compile(r"^(\s*)environment:\s*(.*?)\s*$")
QUOTED_ENVIRONMENT_LINE_RE = re.compile(r"""^(\s*)(['"])environment\2\s*:""")
NAME_LINE_RE = re.compile(r"^(\s*)name:\s*(.*?)\s*$")
QUOTED_NAME_LINE_RE = re.compile(r"""^(\s*)(['"])name\2\s*:""")
FORBIDDEN_YAML_CHARS = frozenset("{}|>&*\t")


def check_workflow_entries(root: Path, workflows: Any, rel: str) -> None:
    if not isinstance(workflows, list) or not workflows or not all(isinstance(w, dict) for w in workflows):
        raise ValueError(f"{rel}: list each workflow that may use a custodian environment as a [[workflows]] table")
    paths: set[str] = set()
    for entry in workflows:
        extra = set(entry) - ALLOWED_WORKFLOW_KEYS
        if extra:
            raise ValueError(f"{rel}: [[workflows]] has unexpected key(s): {', '.join(sorted(extra))}")
        path = entry.get("path")
        if not isinstance(path, str) or not path:
            raise ValueError(f"{rel}: every [[workflows]] table needs a `path`")
        rt._confine_repo_path(root, path)
        norm = Path(path).as_posix()
        if norm in paths:
            raise ValueError(f"{rel}: workflow `{norm}` is listed twice")
        paths.add(norm)
        jobs = entry.get("jobs")
        if jobs is None:
            continue
        if not isinstance(jobs, list) or not jobs or len(set(jobs)) != len(jobs) or not all(
            isinstance(job, str) and JOB_ID_RE.match(job) for job in jobs
        ):
            raise ValueError(f"{rel}: `jobs` of `{norm}` must list each job once by its id")


def workflow_jobs(request: dict[str, Any]) -> dict[str, set[str] | None]:
    """Each listed workflow's path and the jobs that may use a custodian environment (None: any job)."""
    return {
        Path(entry["path"]).as_posix(): set(entry["jobs"]) if "jobs" in entry else None
        for entry in request["workflows"]
    }


def _strip_yaml_scalar(raw: str) -> tuple[str | None, str | None]:
    """Parses a plain or single/double-quoted literal scalar, returning `(value, error)`."""
    if "${{" in raw:
        return None, "expression"
    if any(ch in FORBIDDEN_YAML_CHARS for ch in raw):
        return None, "uses unsupported YAML syntax"
    if not raw:
        return "", None
    if raw[0] in ("'", '"'):
        quote = raw[0]
        end = raw.find(quote, 1)
        if end < 0:
            return None, "has an unterminated quote"
        value = raw[1:end]
        tail = raw[end + 1:]
        if quote == '"' and "\\" in value:
            return None, "uses escape sequences in a quoted scalar"
        if tail and not tail.lstrip().startswith("#"):
            return None, "has unexpected trailing tokens after quote"
        if tail and not tail[0].isspace():
            return None, "has unexpected trailing tokens after quote"
        return value, None
    value = raw.split("#", 1)[0].strip()
    if any(ch in ("'", '"') for ch in value):
        return None, "contains quotes in an unquoted scalar"
    return value, None


def environment_values(text: str) -> list[tuple[int, str]]:
    """`(line, value)` of every job `environment:`, inline or as the `name:` of a mapping."""
    lines = text.splitlines()
    values = []
    for index, line in enumerate(lines):
        match = ENVIRONMENT_LINE_RE.match(line)
        if not match:
            continue
        raw = match.group(2)
        if not raw or raw.startswith("#"):
            indent = len(match.group(1))
            for nested in lines[index + 1:]:
                if nested.strip() and len(nested) - len(nested.lstrip()) <= indent:
                    break
                name = NAME_LINE_RE.match(nested)
                if name:
                    raw = name.group(2)
                    break
        value, _ = _strip_yaml_scalar(raw)
        values.append((index + 1, value if value is not None else raw))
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
            in_jobs = bool(JOBS_HEADER_RE.match(line))
            job_indent, current = None, None
            continue
        if not in_jobs:
            continue
        job = JOB_LINE_RE.match(line)
        if job_indent is None:
            if not job:
                current = None
                continue
            job_indent = indent
        if indent == job_indent:
            current = job.group(2) if job else None
        elif current is not None:
            owners[number] = current
    return owners


def _check_env_value(
    rel: str,
    line_no: int,
    raw: str,
    owner: str | None,
    listed_jobs: set[str] | None,
    custodian_envs: set[str],
    problems: list[str],
) -> None:
    value, err = _strip_yaml_scalar(raw)
    if err == "expression":
        problems.append(f"{rel}:{line_no} chooses its environment by an expression")
        return
    if err is not None:
        problems.append(f"{rel}:{line_no} environment {err}")
        return
    if not value or not ENV_NAME_RE.match(value):
        problems.append(f"{rel}:{line_no} environment `{value}` is not a plain literal name")
        return
    if value in custodian_envs and (listed_jobs is None or owner not in listed_jobs):
        where = f" in job `{owner}`" if owner else ""
        problems.append(f"{rel}:{line_no}{where} uses the custodian environment `{value}`")


def _scan_workflow_text(
    rel: str, text: str, listed_jobs: set[str] | None, custodian_envs: set[str]
) -> list[str]:
    problems: list[str] = []
    in_jobs = False
    job_indent: int | None = None
    current_job: str | None = None
    seen_jobs: set[str] = set()
    env_indent: int | None = None
    env_line = 0
    env_owner: str | None = None
    env_saw_name = False

    def finish_env_block() -> None:
        nonlocal env_indent, env_saw_name
        if env_indent is not None and not env_saw_name:
            problems.append(f"{rel}:{env_line} environment mapping has no literal `name:`")
        env_indent = None
        env_saw_name = False

    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        leading = line[: len(line) - len(line.lstrip())]
        indent = len(leading)
        if "\t" in leading:
            problems.append(f"{rel}:{line_no} uses tab indentation")
            continue
        if env_indent is not None:
            if indent <= env_indent:
                finish_env_block()
            else:
                if QUOTED_NAME_LINE_RE.match(line):
                    problems.append(f"{rel}:{line_no} uses a quoted `name` key inside environment")
                    env_saw_name = True
                    continue
                if any(ch in FORBIDDEN_YAML_CHARS for ch in line) and "${{" not in line:
                    problems.append(f"{rel}:{line_no} uses unsupported YAML syntax inside environment")
                    env_saw_name = True
                    continue
                name_match = NAME_LINE_RE.match(line)
                if name_match:
                    if env_saw_name:
                        problems.append(f"{rel}:{line_no} defines duplicate `name` inside environment")
                    else:
                        env_saw_name = True
                        _check_env_value(
                            rel, line_no, name_match.group(2), env_owner, listed_jobs, custodian_envs, problems
                        )
                continue
        if indent == 0:
            if QUOTED_JOBS_HEADER_RE.match(line):
                problems.append(f"{rel}:{line_no} uses a quoted `jobs` key")
                in_jobs = False
            elif line.split("#", 1)[0].strip().startswith("jobs:"):
                if not JOBS_HEADER_RE.match(line) or any(ch in FORBIDDEN_YAML_CHARS for ch in line):
                    problems.append(f"{rel}:{line_no} `jobs` uses unsupported YAML syntax")
                    in_jobs = False
                else:
                    in_jobs = True
            else:
                in_jobs = False
            job_indent, current_job = None, None
            continue
        if QUOTED_ENVIRONMENT_LINE_RE.match(line):
            problems.append(f"{rel}:{line_no} uses a quoted `environment` key")
            continue
        env_match = ENVIRONMENT_LINE_RE.match(line)
        if env_match:
            raw = env_match.group(2)
            if not raw or raw.startswith("#"):
                env_indent = indent
                env_line = line_no
                env_owner = current_job
                env_saw_name = False
            else:
                _check_env_value(rel, line_no, raw, current_job, listed_jobs, custodian_envs, problems)
            continue
        if not in_jobs:
            continue
        job = JOB_LINE_RE.match(line)
        if job_indent is None:
            if not job or any(ch in FORBIDDEN_YAML_CHARS for ch in line):
                problems.append(f"{rel}:{line_no} job key uses unsupported YAML syntax")
                current_job = None
                continue
            job_indent = indent
        if indent == job_indent:
            if not job or any(ch in FORBIDDEN_YAML_CHARS for ch in line):
                problems.append(f"{rel}:{line_no} job key uses unsupported YAML syntax")
                current_job = None
                continue
            job_id = job.group(2)
            if job_id in seen_jobs:
                problems.append(f"{rel}:{line_no} defines duplicate job `{job_id}`")
                current_job = None
            else:
                seen_jobs.add(job_id)
                current_job = job_id
    finish_env_block()
    return problems


def uncovered_environment_uses(
    workflows_dir: Path, root: Path, listed: dict[str, set[str] | None], custodian_envs: set[str]
) -> list[str]:
    """Every use of a custodian environment, expression, or unsupported YAML syntax that the
    listed workflows and jobs do not cover."""
    problems = []
    for path in sorted(workflows_dir.glob("*.y*ml")):
        rel = path.relative_to(root).as_posix()
        if rel in listed and listed[rel] is None:
            continue
        text = path.read_text("utf-8")
        problems.extend(_scan_workflow_text(rel, text, listed.get(rel), custodian_envs))
    return problems
