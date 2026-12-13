# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors
"""End-to-end macOS Homebrew formula verification cell (arm64 and x64)."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[2]
RELEASE_DIR = ROOT / "deploy" / "release"
if str(RELEASE_DIR) not in sys.path:
    sys.path.insert(0, str(RELEASE_DIR))

import archive_tools as at  # noqa: E402
import component_tools as ct  # noqa: E402
import release_tools as rt  # noqa: E402

DEFAULT_CMD_TIMEOUT_S = 300.0
SMOKE_ZSTD_LEVEL = 1
ZSTD_UNZSTD_REL = pathlib.Path("opt") / "zstd" / "bin" / "unzstd"
BREW_ENV = {
    "HOMEBREW_NO_AUTO_UPDATE": "1",
    "HOMEBREW_NO_INSTALL_CLEANUP": "1",
    "HOMEBREW_NO_ENV_HINTS": "1",
    "HOMEBREW_NO_ANALYTICS": "1",
    "HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK": "1",
    "HOMEBREW_NO_INSTALL_UPGRADE": "1",
    "CI": "1",
}


def detect_macos_target(explicit: str | None = None) -> tuple[str, str]:
    if explicit:
        triple = explicit.strip()
        if triple.startswith("aarch64-"):
            return triple, "aarch64"
        if triple.startswith("x86_64-"):
            return triple, "x86_64"
        raise ValueError(f"unsupported macOS target triple: {triple!r}")
    machine = platform.machine().strip().lower()
    if machine in ("arm64", "aarch64"):
        return "aarch64-apple-darwin", "aarch64"
    if machine in ("x86_64", "amd64"):
        return "x86_64-apple-darwin", "x86_64"
    raise ValueError(f"unsupported host architecture for macOS Homebrew cell: {machine!r}")


def pack_local_user_archive(
    target_triple: str,
    bundle_version: str,
    cargo_bin_dir: pathlib.Path,
    out_dir: pathlib.Path,
    root: pathlib.Path = ROOT,
    zstd_level: int = SMOKE_ZSTD_LEVEL,
) -> tuple[pathlib.Path, str, list[str]]:
    cfg = ct.load_components_config(root)
    brand = ct.load_brand_contract(root, cfg)
    members: list[tuple[str, pathlib.Path, int]] = []
    installed_names: list[str] = []
    mode = int(cfg["targets"]["macos"]["bin_mode"])
    for comp in ct.components_for_os(cfg, "macos", archive="user", scope="workspace"):
        fname = ct.component_filename(comp, "macos", cfg)
        bin_path = cargo_bin_dir / fname
        if not bin_path.is_file():
            raise FileNotFoundError(f"built macOS user component missing: {bin_path}")
        members.append((fname, bin_path, mode))
        installed_names.append(fname)

    stem = ct.archive_asset_stem(
        "user", bundle_version, target_triple, False, root=root, components_cfg=cfg, brand=brand
    )
    fmt = str(cfg["archives"]["user"]["formats"]["macos"])
    arc_path = out_dir / f"{stem}.{fmt}"
    at.write_reproducible_archive(
        arc_path, fmt, stem, members, source_date_epoch=1700000000, zstd_level=zstd_level
    )
    digest = ct.sha256_file(arc_path)
    return arc_path, digest, installed_names


def build_test_manifest(
    bundle_version: str,
    target_triple: str,
    host_arch: str,
    archive_path: pathlib.Path,
    archive_sha256: str,
    root: pathlib.Path = ROOT,
) -> dict[str, Any]:
    dist = tomllib.loads((root / "deploy" / "release" / "dist.toml").read_text("utf-8"))
    brand = ct.load_brand_contract(root)
    release_origin = str(dist["endpoints"]["release_origin"]).rstrip("/")
    tag = ct.bundle_tag_for_version(bundle_version)
    other_arch = "x86_64" if host_arch == "aarch64" else "aarch64"
    other_triple = f"{other_arch}-apple-darwin"
    other_name = ct.archive_asset_filename(
        "user", bundle_version, "macos", other_triple, False, root=root, brand=brand
    )
    return {
        "schema_version": "grdr.release-manifest.v1",
        "bundle_version": bundle_version,
        "commit": "0" * 40,
        "channel": "broad",
        "artefacts": [
            {
                "name": archive_path.name,
                "kind": "user-archive",
                "os": "macos",
                "arch": host_arch,
                "uri": f"{release_origin}/{tag}/{archive_path.name}",
                "sha256": archive_sha256,
            },
            {
                "name": other_name,
                "kind": "user-archive",
                "os": "macos",
                "arch": other_arch,
                "uri": f"{release_origin}/{tag}/{other_name}",
                "sha256": "0" * 64,
            },
        ],
    }


def validate_doctor_report_for_brew(
    doctor_doc: dict[str, Any],
    formula_name: str,
    expected_service_label: str,
) -> None:
    data = doctor_doc.get("data")
    if not isinstance(data, dict):
        raise AssertionError(f"doctor JSON missing data object: {doctor_doc}")
    if data.get("install_profile") != "user":
        raise AssertionError(f"expected install_profile 'user', got {data.get('install_profile')!r}")
    if data.get("verdict") != "ready":
        raise AssertionError(f"expected doctor verdict 'ready', got {data.get('verdict')!r}: {data}")

    sections = {sec["id"]: sec for sec in data.get("sections", []) if isinstance(sec, dict) and "id" in sec}
    svc = sections.get("service")
    if not svc or svc.get("state") != "pass":
        raise AssertionError(f"doctor service section did not pass: {svc}")
    if svc.get("details", {}).get("service_name") != expected_service_label:
        raise AssertionError(
            f"expected service_name {expected_service_label!r}, got {svc.get('details', {}).get('service_name')!r}"
        )

    daemon = sections.get("daemon")
    if not daemon or daemon.get("state") != "pass":
        raise AssertionError(f"doctor daemon section did not pass: {daemon}")
    daemon_details = daemon.get("details", {})
    if daemon_details.get("engine") != "running":
        raise AssertionError(f"expected engine running in doctor report: {daemon_details}")
    if daemon_details.get("updater") != "running":
        raise AssertionError(f"expected updater running in doctor report: {daemon_details}")
    summary = str(daemon.get("summary", ""))
    if "decide and local" not in summary:
        raise AssertionError(f"expected doctor summary to confirm decide and local listeners: {summary!r}")

    updates = sections.get("updates")
    if not updates or updates.get("state") != "pass":
        raise AssertionError(f"doctor updates section did not pass: {updates}")
    if updates.get("details", {}).get("update_authority") != "managed":
        raise AssertionError(
            f"expected update_authority 'managed', got {updates.get('details', {}).get('update_authority')!r}"
        )
    if formula_name not in str(svc.get("details", {}).get("service_name", "")):
        raise AssertionError(f"service label missing formula name {formula_name!r}")


def _run(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: pathlib.Path | None = None,
    check: bool = True,
    timeout_s: float = DEFAULT_CMD_TIMEOUT_S,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    try:
        proc = subprocess.run(
            cmd, env=merged_env, cwd=cwd, stdin=subprocess.DEVNULL,
            text=True, capture_output=True, timeout=timeout_s, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        raise RuntimeError(
            f"command timed out after {timeout_s}s: {' '.join(cmd)}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        ) from exc
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def _run_brew_step(
    label: str, cmd: list[str], *, env: dict[str, str], timeout_s: float = DEFAULT_CMD_TIMEOUT_S,
) -> subprocess.CompletedProcess[str]:
    print(f"[homebrew-cell] -> {label}", flush=True)
    t0 = time.monotonic()
    proc = _run(cmd, env=env, timeout_s=timeout_s)
    print(f"[homebrew-cell] ok {label} ({time.monotonic() - t0:.1f}s)", flush=True)
    return proc


def _brew_install_cmd(formula_ref: str, brew_prefix: pathlib.Path) -> list[str]:
    # Skip unbottled Intel dep upgrades when zstd is already in the brew prefix.
    if (brew_prefix / ZSTD_UNZSTD_REL).is_file():
        return ["brew", "install", "--ignore-dependencies", formula_ref]
    return ["brew", "install", formula_ref]


def _run_brew_test_step(
    formula_ref: str, brew_prefix: pathlib.Path, cli_name: str, version: str, test_dir: pathlib.Path, *, env: dict[str, str], run_fn: Any = _run,
) -> None:
    print("[homebrew-cell] -> brew test", flush=True)
    t0 = time.monotonic()
    proc = run_fn(["brew", "test", formula_ref], env=env, check=False)
    if proc.returncode != 0:
        if "has outdated test dependencies:" not in f"{proc.stdout}\n{proc.stderr}" or not (brew_prefix / ZSTD_UNZSTD_REL).is_file():
            raise RuntimeError(f"command failed ({proc.returncode}): brew test {formula_ref}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        # Unbottled Intel runners ship older zstd/lz4/xz; run the formula CLI checks directly.
        print("[homebrew-cell] brew test blocked by outdated unbottled deps; running CLI checks", flush=True)
        test_dir.mkdir(parents=True, exist_ok=True)
        cli = str(brew_prefix / "bin" / cli_name)
        cli_env = {"HOME": str(test_dir), "USERPROFILE": str(test_dir), "XDG_STATE_HOME": str(test_dir / "state"), "XDG_DATA_HOME": str(test_dir / "data")}
        ver = run_fn([cli, "--version"], env=cli_env, cwd=test_dir)
        if version not in ver.stdout:
            raise AssertionError(f"{cli} --version missing {version!r}: {ver.stdout!r}")
        doc = run_fn([cli, "doctor", "--json", "--profile", "user"], env=cli_env, cwd=test_dir, check=False)
        data = json.loads(doc.stdout).get("data", {}) if doc.returncode == 1 else {}
        if doc.returncode != 1 or not str(data.get("schema_version", "")).endswith(".doctor.v1") or data.get("install_profile") != "user":
            raise AssertionError(f"unexpected doctor test result (rc={doc.returncode}): {doc.stdout}\n{doc.stderr}")
    print(f"[homebrew-cell] ok brew test ({time.monotonic() - t0:.1f}s)", flush=True)


def trust_ephemeral_formula(
    formula_ref: str,
    *,
    env: dict[str, str] | None = None,
    run_fn: Any = _run,
) -> bool:
    if run_fn(["brew", "command", "trust"], env=env, check=False).returncode != 0:
        return False
    run_fn(["brew", "trust", "--formula", formula_ref], env=env)
    return True


def untrust_ephemeral_formula(
    formula_ref: str,
    *,
    env: dict[str, str] | None = None,
    run_fn: Any = _run,
) -> None:
    run_fn(["brew", "untrust", "--formula", formula_ref], env=env, check=False)


def launchd_user_targets(uid: int, service_label: str) -> tuple[str, str]:
    return (f"gui/{uid}/{service_label}", f"user/{uid}/{service_label}")


def _wait_launchd_running(
    service_label: str,
    timeout_s: float = 20.0,
    *,
    uid: int | None = None,
    run_fn: Any = _run,
) -> str:
    resolved_uid = os.getuid() if uid is None else uid
    targets = launchd_user_targets(resolved_uid, service_label)
    deadline = time.monotonic() + timeout_s
    last_out = ""
    while time.monotonic() < deadline:
        attempts: list[str] = []
        for target in targets:
            proc = run_fn(["/bin/launchctl", "print", target], check=False)
            attempts.append(f"[{target}] rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}")
            if proc.returncode == 0 and "state = running" in proc.stdout:
                m = re.search(r"\bpid\s*=\s*(\d+)", proc.stdout)
                return m.group(1) if m else "running"
        last_out = "\n".join(attempts)
        time.sleep(0.5)
    raise RuntimeError(f"launchd job {targets} did not reach running state:\n{last_out}")


def _wait_doctor_ready(
    cli_path: pathlib.Path,
    formula_name: str,
    service_label: str,
    timeout_s: float = 25.0,
    *,
    cwd: pathlib.Path | None = None,
    run_fn: Any = _run,
) -> None:
    deadline = time.monotonic() + timeout_s
    last_detail = ""
    while time.monotonic() < deadline:
        proc = run_fn([str(cli_path), "doctor", "--profile", "user", "--json"], cwd=cwd, check=False)
        if proc.returncode == 0:
            doc = json.loads(proc.stdout)
            validate_doctor_report_for_brew(doc, formula_name, service_label)
            return
        last_detail = f"rc={proc.returncode}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        time.sleep(0.5)
    raise RuntimeError(f"grdr doctor did not report healthy user profile within timeout:\n{last_detail}")


def _verify_hook_answers(hook_path: pathlib.Path, *, cwd: pathlib.Path | None = None) -> None:
    payload = json.dumps(
        {
            "session_id": "homebrew-smoke",
            "tool_name": "Bash",
            "tool_input": {"command": "git status"},
        }
    )
    proc = subprocess.run(
        [str(hook_path), "--agent", "claude-code"],
        input=payload,
        cwd=cwd,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"hook decide probe failed ({proc.returncode}): stdout={proc.stdout}\nstderr={proc.stderr}"
        )


def _dump_daemon_logs(brew_prefix: pathlib.Path, ns: str) -> None:
    log_dir = brew_prefix / "var" / "log" / ns
    for fname in ("daemon.log", "daemon.err.log"):
        fpath = log_dir / fname
        if fpath.is_file():
            print(f"=== {fpath} ===", file=sys.stderr)
            print(fpath.read_text("utf-8", errors="replace"), file=sys.stderr)


def run_homebrew_cell(target_triple: str, cargo_profile: str = "debug") -> int:
    triple, host_arch = detect_macos_target(target_triple)
    version = (ROOT / "deploy" / "release" / "VERSION").read_text("utf-8").strip()
    brand = ct.load_brand_contract(ROOT)
    dist = tomllib.loads((ROOT / "deploy" / "release" / "dist.toml").read_text("utf-8"))
    ns = str(brand["identity"]["namespace"]).strip()
    tap_slug = str(dist["registries"]["homebrew_tap"]).strip()
    owner, repo = tap_slug.split("/", 1)
    tap_dir_name = repo if repo.startswith("homebrew-") else f"homebrew-{repo}"
    formula_ref = f"{tap_slug}/{ns}"
    service_label = f"homebrew.mxcl.{ns}"

    target_root = pathlib.Path(os.environ.get("CARGO_TARGET_DIR") or (ROOT / "target"))
    cargo_bin_dir = target_root / triple / cargo_profile

    brew_env = dict(BREW_ENV)
    brew_prefix = pathlib.Path(_run(["brew", "--prefix"], env=brew_env).stdout.strip())
    brew_repo = pathlib.Path(_run(["brew", "--repository"], env=brew_env).stdout.strip())
    tap_path = brew_repo / "Library" / "Taps" / owner / tap_dir_name
    formula_path = tap_path / "Formula" / f"{ns}.rb"
    user_data_dir = pathlib.Path.home() / "Library" / "Application Support" / ns
    slots_dir = user_data_dir / "state" / "updater-slots"

    _run(["brew", "untap", "--force", tap_slug], env=brew_env, check=False)
    _run(["brew", "services", "stop", ns], env=brew_env, check=False)
    _run(["brew", "uninstall", "--force", ns], env=brew_env, check=False)

    created_user_data = not user_data_dir.exists()
    cached_download: pathlib.Path | None = None
    trusted_formula = False
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            print("[homebrew-cell] -> pack_local_user_archive", flush=True)
            t0 = time.monotonic()
            arc_path, arc_sha, bin_names = pack_local_user_archive(triple, version, cargo_bin_dir, tmp_path)
            arc_mb = arc_path.stat().st_size / (1024 * 1024)
            print(
                f"[homebrew-cell] ok pack_local_user_archive ({arc_mb:.1f} MB, {time.monotonic() - t0:.1f}s)",
                flush=True,
            )
            manifest = build_test_manifest(version, triple, host_arch, arc_path, arc_sha)
            manifest_path = tmp_path / "release-manifest.json"
            manifest_path.write_text(json.dumps(manifest, indent=2), "utf-8")

            _run_brew_step("brew tap-new", ["brew", "tap-new", "--no-git", tap_slug], env=brew_env)
            rt.render_homebrew_formula(manifest_path, formula_path)
            trusted_formula = trust_ephemeral_formula(formula_ref, env=brew_env)

            _run_brew_step("brew style", ["brew", "style", str(formula_path)], env=brew_env)
            _run_brew_step("brew audit", ["brew", "audit", "--strict", "--formula", formula_ref], env=brew_env)

            cache_target = pathlib.Path(
                _run(["brew", "--cache", "-s", formula_ref], env=brew_env).stdout.strip()
            )
            cache_target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(arc_path, cache_target)
            cached_download = cache_target

            _run_brew_step("brew install", _brew_install_cmd(formula_ref, brew_prefix), env=brew_env)

            for bin_name in bin_names:
                resolved = shutil.which(bin_name, path=str(brew_prefix / "bin"))
                if not resolved:
                    raise AssertionError(f"{bin_name} not found in {brew_prefix / 'bin'}")

            hook_bin_name = f"{ns}-hook"
            hook_path = pathlib.Path(shutil.which(hook_bin_name) or "")
            if not str(hook_path).startswith(str(brew_prefix / "bin")):
                raise AssertionError(
                    f"command -v {hook_bin_name} resolved to {hook_path}, expected under {brew_prefix / 'bin'}"
                )

            _run_brew_test_step(formula_ref, brew_prefix, ns, version, tmp_path / "brew-test", env=brew_env)

            doctor_cwd = tmp_path / "doctor-cwd"
            doctor_cwd.mkdir(exist_ok=True)
            _run_brew_step("brew services start", ["brew", "services", "start", formula_ref], env=brew_env)
            try:
                pid1 = _wait_launchd_running(service_label)
                print(f"brew services start PASS ({service_label} pid={pid1})", flush=True)
                _wait_doctor_ready(brew_prefix / "bin" / ns, ns, service_label, cwd=doctor_cwd)
                _verify_hook_answers(hook_path, cwd=doctor_cwd)

                if (slots_dir / "slot_a.bin").exists() or (slots_dir / "slot_b.bin").exists():
                    raise AssertionError(f"managed Homebrew install must create zero A/B slot binaries in {slots_dir}")

                _run_brew_step("brew services restart", ["brew", "services", "restart", formula_ref], env=brew_env)
                pid2 = _wait_launchd_running(service_label)
                print(f"brew services restart PASS ({service_label} pid={pid2})", flush=True)
                _wait_doctor_ready(brew_prefix / "bin" / ns, ns, service_label, cwd=doctor_cwd)
                _verify_hook_answers(hook_path, cwd=doctor_cwd)
            except Exception:
                _dump_daemon_logs(brew_prefix, ns)
                raise

            _run_brew_step("brew services stop", ["brew", "services", "stop", formula_ref], env=brew_env)
            _run_brew_step("brew uninstall", ["brew", "uninstall", formula_ref], env=brew_env)

            uid = os.getuid()
            for target in launchd_user_targets(uid, service_label):
                after_print = _run(["/bin/launchctl", "print", target], check=False)
                if after_print.returncode == 0:
                    raise AssertionError(f"LaunchAgent {target} still registered after uninstall")

            launch_agents = pathlib.Path.home() / "Library" / "LaunchAgents"
            leftover = list(launch_agents.glob(f"homebrew.mxcl.*{ns}*"))
            if leftover:
                raise AssertionError(f"LaunchAgent plist remained after uninstall: {leftover}")

            if (brew_prefix / "bin" / ns).exists() or (brew_prefix / "bin" / hook_bin_name).exists():
                raise AssertionError("Homebrew bin symlinks remained after brew uninstall")

            print(f"homebrew-cell PASS ({triple}, {len(bin_names)} binaries verified)", flush=True)
            return 0
    finally:
        _run(["brew", "services", "stop", formula_ref], env=brew_env, check=False)
        _run(["brew", "uninstall", "--force", formula_ref], env=brew_env, check=False)
        if trusted_formula:
            untrust_ephemeral_formula(formula_ref, env=brew_env)
        _run(["brew", "untap", "--force", tap_slug], env=brew_env, check=False)
        if cached_download and cached_download.exists():
            cached_download.unlink()
        if created_user_data and user_data_dir.exists():
            shutil.rmtree(user_data_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify macOS Homebrew formula lifecycle")
    parser.add_argument("--target", help="Rust target triple (aarch64-apple-darwin or x86_64-apple-darwin)")
    parser.add_argument("--profile", default="debug", choices=["debug", "release"])
    args = parser.parse_args(argv)
    return run_homebrew_cell(args.target or detect_macos_target()[0], cargo_profile=args.profile)


if __name__ == "__main__":
    sys.exit(main())
