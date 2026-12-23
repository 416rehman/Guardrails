# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""Protected-profile installer lifecycle smoke runner (.deb, .rpm, .msi, .pkg)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

_QA_DIR = Path(__file__).resolve().parent
if str(_QA_DIR) not in sys.path:
    sys.path.insert(0, str(_QA_DIR))

from smoke_common import (  # noqa: E402,F401
    _check_doctor_payload,
    _isolated_doctor_env,
    _load_meta,
    _wait_doctor_protected,
    _wait_until,
)
from smoke_linux import DISTRO_SPECS, _linux_smoke_script, run_linux_container_smoke  # noqa: E402,F401
from smoke_macos import run_macos_pkg_smoke  # noqa: E402
from smoke_windows import run_windows_msi_smoke  # noqa: E402


def render_summary_markdown(records: list[dict[str, Any]]) -> str:
    lines = [
        "### Installer Build & Protected-Profile Smoke Results",
        "",
        "| Target | Package | Upgrade Path | Checks | Result |",
        "| --- | --- | --- | --- | --- |",
    ]
    for rec in records:
        checks = ", ".join(rec.get("checks", []))
        lines.append(
            f"| `{rec['target']}` | `{rec['package_new']}` | "
            f"`{rec['version_old']} -> {rec['version_new']}` | {checks} | **{rec['status'].upper()}** |"
        )
    lines.append("")
    return "\n".join(lines)


def _write_json(path: Path | None, payload: Any) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Protected installer smoke tests.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sl = sub.add_parser("smoke-linux")
    sl.add_argument("--deb-old", type=Path, required=True)
    sl.add_argument("--deb-new", type=Path, required=True)
    sl.add_argument("--rpm-old", type=Path, required=True)
    sl.add_argument("--rpm-new", type=Path, required=True)
    sl.add_argument("--version-old", required=True)
    sl.add_argument("--version-new", required=True)
    sl.add_argument("--distros", default="debian,ubuntu,rocky")
    sl.add_argument("--summary-json", type=Path)

    sw = sub.add_parser("smoke-windows")
    sw.add_argument("--msi-old", type=Path, required=True)
    sw.add_argument("--msi-new", type=Path, required=True)
    sw.add_argument("--version-old", required=True)
    sw.add_argument("--version-new", required=True)
    sw.add_argument("--summary-json", type=Path)

    sm = sub.add_parser("smoke-macos")
    sm.add_argument("--pkg-old", type=Path, required=True)
    sm.add_argument("--pkg-new", type=Path, required=True)
    sm.add_argument("--version-old", required=True)
    sm.add_argument("--version-new", required=True)
    sm.add_argument("--summary-json", type=Path)

    rs = sub.add_parser("render-summary")
    rs.add_argument("--result-json", type=Path, action="append", default=[])
    rs.add_argument("--github-step-summary", type=Path)

    args = parser.parse_args(argv)
    meta = _load_meta()

    if args.cmd == "smoke-linux":
        distros = [d.strip() for d in args.distros.split(",") if d.strip()]
        results = []
        for distro in distros:
            if distro not in DISTRO_SPECS:
                print(f"ERROR: unsupported Linux smoke distro {distro!r}", file=sys.stderr)
                return 2
            kind = DISTRO_SPECS[distro]["kind"]
            pkg_old = args.deb_old if kind == "deb" else args.rpm_old
            pkg_new = args.deb_new if kind == "deb" else args.rpm_new
            results.append(
                run_linux_container_smoke(distro, pkg_old, pkg_new, args.version_old, args.version_new, meta)
            )
        _write_json(args.summary_json, results)
        print(render_summary_markdown(results))
        return 0

    if args.cmd == "smoke-windows":
        res = run_windows_msi_smoke(args.msi_old, args.msi_new, args.version_old, args.version_new, meta)
        _write_json(args.summary_json, [res])
        print(render_summary_markdown([res]))
        return 0

    if args.cmd == "smoke-macos":
        res = run_macos_pkg_smoke(args.pkg_old, args.pkg_new, args.version_old, args.version_new, meta)
        _write_json(args.summary_json, [res])
        print(render_summary_markdown([res]))
        return 0

    if args.cmd == "render-summary":
        records: list[dict[str, Any]] = []
        for jp in args.result_json:
            if not jp.is_file():
                continue
            loaded = json.loads(jp.read_text("utf-8"))
            if isinstance(loaded, list):
                records.extend(loaded)
            elif isinstance(loaded, dict):
                records.append(loaded)
        md = render_summary_markdown(records) if records else "No package smoke results collected.\n"
        if args.github_step_summary is not None:
            args.github_step_summary.parent.mkdir(parents=True, exist_ok=True)
            with args.github_step_summary.open("a", encoding="utf-8") as fh:
                fh.write("\n" + md + "\n")
        print(md)
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
