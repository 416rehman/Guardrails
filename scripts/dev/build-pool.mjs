// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// OS-portable pooled NVMe build runner and fast touched-crate verifier.

import { spawnSync } from "node:child_process";
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, renameSync, statfsSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { classifyLane, discoverRepoChanges } from "./risk-lane.mjs";

const NUM_RUST_SLOTS = 3;
const NUM_PRIO_SLOTS = 2;
const NUM_PNPM_SLOTS = 3;
const MIN_FREE_GB = 10;
const CRATE_NAME_RE = /^[A-Za-z0-9_][A-Za-z0-9_-]*$/;
const STALE_LOCK_MS = 5000;

export function resolveBuildRoot(env = process.env) {
  if (env.GRDR_BUILD_ROOT && env.GRDR_BUILD_ROOT.trim()) return resolve(env.GRDR_BUILD_ROOT.trim());
  if (process.platform === "win32" && existsSync("F:/")) return "F:/guardrails-build";
  return resolve(homedir(), ".cache", "guardrails-build");
}

export function resolveKachePath(env = process.env) {
  if (env.RUSTC_WRAPPER && env.RUSTC_WRAPPER.trim()) return env.RUSTC_WRAPPER.trim();
  const exe = process.platform === "win32" ? "kache.exe" : "kache";
  const cargoBin = join(homedir(), ".cargo", "bin", exe);
  if (existsSync(cargoBin)) return cargoBin;
  const whichCmd = process.platform === "win32" ? "where" : "which";
  const probe = spawnSync(whichCmd, ["kache"], { encoding: "utf8" });
  if (probe.status === 0 && probe.stdout.trim()) return probe.stdout.trim().split(/\r?\n/)[0].trim();
  return "";
}

export function assertMinFreeSpace(buildRoot, minGb = MIN_FREE_GB) {
  mkdirSync(buildRoot, { recursive: true });
  try {
    const stats = statfsSync(buildRoot);
    const freeBytes = Number(stats.bavail) * Number(stats.bsize);
    const minBytes = minGb * 1024 * 1024 * 1024;
    if (Number.isFinite(freeBytes) && freeBytes > 0 && freeBytes < minBytes) {
      const freeGb = (freeBytes / (1024 * 1024 * 1024)).toFixed(1);
      throw new Error(`GRDR-DEV-0002 build root ${buildRoot} has only ${freeGb}GB free (minimum ${minGb}GB)`);
    }
  } catch (err) {
    if (String(err?.message || "").includes("GRDR-DEV-0002")) throw err;
  }
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

export function normalizeSubprocessStatus(res) {
  return res.status ?? (res.error || res.signal ? 1 : 0);
}

function readSlotPid(lockPath, ownerPath) {
  for (const path of [lockPath, ownerPath]) {
    try {
      const first = readFileSync(path, "utf8").split(/\r?\n/)[0].trim();
      if (/^\d+$/.test(first)) return Number.parseInt(first, 10);
    } catch {}
  }
  return -1;
}

export function acquireSlot(slotsDir, prefix, count) {
  mkdirSync(slotsDir, { recursive: true });
  for (;;) {
    for (let i = 0; i < count; i += 1) {
      const lockPath = join(slotsDir, `${prefix}-${i}.lock`);
      const ownerPath = join(slotsDir, `${prefix}-${i}.owner`);
      for (let tries = 0; tries < 2; tries += 1) {
        try {
          const fd = openSync(lockPath, "wx");
          writeFileSync(fd, `${process.pid}\n${Date.now()}\n`);
          closeSync(fd);
          try {
            writeFileSync(ownerPath, `${process.pid}\n`, "utf8");
          } catch {}
          return { index: i, lockPath, ownerPath };
        } catch (err) {
          if (err?.code !== "EEXIST") throw err;
          let reclaimed = false;
          try {
            const ownerPid = readSlotPid(lockPath, ownerPath);
            if (Date.now() - statSync(lockPath).mtimeMs > STALE_LOCK_MS && !isPidAlive(ownerPid)) {
              const stalePath = `${lockPath}.stale.${process.pid}.${Date.now()}`;
              renameSync(lockPath, stalePath);
              try {
                unlinkSync(stalePath);
              } catch {}
              reclaimed = true;
            }
          } catch {}
          if (!reclaimed) break;
        }
      }
    }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 750);
  }
}

export function releaseSlot(lockPath) {
  if (!lockPath) return;
  try {
    unlinkSync(lockPath);
  } catch {}
  try {
    unlinkSync(lockPath.replace(/\.lock$/, ".owner"));
  } catch {}
}

export function buildSlotEnv({ buildRoot, slotName, prio = false, env = process.env }) {
  const next = { ...env };
  next.CARGO_INCREMENTAL = "0";
  next.CARGO_PROFILE_DEV_DEBUG = "0";
  next.CARGO_TERM_COLOR = "never";
  next.GH_PROMPT_DISABLED = "1";
  if (slotName) next.CARGO_TARGET_DIR = resolve(buildRoot, slotName);
  next.CARGO_BUILD_JOBS = env.CARGO_BUILD_JOBS || (prio ? "6" : "5");
  const kache = resolveKachePath(env);
  if (kache) next.RUSTC_WRAPPER = kache;
  return next;
}

export function classifyCommandKind(cmdArgs) {
  if (!cmdArgs.length) return "light";
  const exe = basename(cmdArgs[0]).toLowerCase().replace(/\.(?:exe|cmd|bat|ps1)$/, "");
  if (exe === "cargo" && ["fmt", "deny", "update", "metadata", "tree", "version"].includes(cmdArgs[1] || "")) {
    return "light";
  }
  if (["node", "git", "gh", "rustfmt", "python", "python3"].includes(exe)) return "light";
  if (["pnpm", "vitest", "playwright"].includes(exe)) return "pnpm";
  return "rust";
}

function resolvePnpmArgs(restArgs) {
  if (process.platform !== "win32") return ["pnpm", ...restArgs];
  const probe = spawnSync("where", ["pnpm"], { encoding: "utf8" });
  if (probe.status === 0 && probe.stdout) {
    const lines = probe.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    const exe = lines.find((l) => /\.exe$/i.test(l));
    if (exe) return [exe, ...restArgs];
    for (const candidate of lines) {
      const pnpmCjs = join(dirname(candidate), "node_modules", "pnpm", "bin", "pnpm.cjs");
      if (existsSync(pnpmCjs)) return [process.execPath, pnpmCjs, ...restArgs];
    }
  }
  return ["pnpm", ...restArgs];
}

function runSubprocess(args, { cwd, env, timeoutMs = 1_200_000 }) {
  const execArgs = process.platform === "win32" && /^pnpm(?:\.cmd)?$/i.test(basename(args[0]))
    ? resolvePnpmArgs(args.slice(1))
    : args;
  const res = spawnSync(execArgs[0], execArgs.slice(1), {
    cwd,
    env,
    stdio: "inherit",
    timeout: timeoutMs,
    shell: false,
  });
  return normalizeSubprocessStatus(res);
}

export function runWithPool(cwd, batches, { prio = false, kind = "rust", env = process.env } = {}) {
  const buildRoot = resolveBuildRoot(env);
  assertMinFreeSpace(buildRoot);
  if (kind === "light") {
    const lightEnv = buildSlotEnv({ buildRoot, slotName: "", prio, env });
    for (const args of batches) {
      const rc = runSubprocess(args, { cwd, env: lightEnv });
      if (rc !== 0) return rc;
    }
    return 0;
  }
  const slotsDir = join(buildRoot, ".slots");
  const prefix = kind === "pnpm" ? "pnpm" : prio ? "prio" : "slot";
  const count = kind === "pnpm" ? NUM_PNPM_SLOTS : prio ? NUM_PRIO_SLOTS : NUM_RUST_SLOTS;
  const slot = acquireSlot(slotsDir, prefix, count);
  const slotDirName = kind === "pnpm" ? "" : prio ? `pool-p${slot.index}` : `pool-${slot.index}`;
  const slotEnv = buildSlotEnv({ buildRoot, slotName: slotDirName, prio, env });
  try {
    for (const args of batches) {
      const rc = runSubprocess(args, { cwd, env: slotEnv });
      if (rc !== 0) return rc;
    }
    return 0;
  } finally {
    releaseSlot(slot.lockPath);
  }
}

export function buildRustVerifyBatches(touchedCrates) {
  if (!Array.isArray(touchedCrates) || touchedCrates.length === 0) {
    throw new Error("GRDR-DEV-0003 touchedCrates must be a non-empty array");
  }
  const pFlags = [];
  for (const crate of touchedCrates) {
    if (typeof crate !== "string" || !CRATE_NAME_RE.test(crate)) {
      throw new Error(`GRDR-DEV-0004 invalid crate name: ${String(crate)}`);
    }
    pFlags.push("-p", crate);
  }
  return [
    ["cargo", "clean", "--locked", "--workspace"],
    ["cargo", "clippy", "--locked", ...pFlags, "--all-targets", "--", "-D", "warnings"],
    ["cargo", "test", "--locked", ...pFlags],
  ];
}

export function verifyWorktree({ cwd = process.cwd(), base = "origin/latest-main", prio = false, env = process.env } = {}) {
  if (typeof cwd !== "string" || !cwd.trim()) {
    throw new Error("GRDR-DEV-0005 verifyWorktree requires a non-empty cwd string");
  }
  const root = resolve(cwd);
  const { files, diffLines } = discoverRepoChanges(root, base);
  const plan = classifyLane(files, { cwd: root, diffLines });
  if (plan.changedRustFiles.length > 0) {
    const rc = runWithPool(
      root,
      [["rustfmt", "--edition", "2024", "--check", "--config", "skip_children=true", "--", ...plan.changedRustFiles]],
      { kind: "light", env },
    );
    if (rc !== 0) return rc;
  }
  if (plan.touchedCrates.length > 0) {
    const rc = runWithPool(root, buildRustVerifyBatches(plan.touchedCrates), { prio, kind: "rust", env });
    if (rc !== 0) return rc;
  }
  if (plan.needsCargoDeny) {
    const rc = runWithPool(root, [["cargo", "deny", "--config", "security/deny.toml", "check"]], { kind: "light", env });
    if (rc !== 0) return rc;
  }
  if (plan.needsArchCheck) {
    const rc = runWithPool(root, [["node", "scripts/check-architecture.mjs"]], { kind: "light", env });
    if (rc !== 0) return rc;
  }
  if (plan.needsWeb) {
    const rc = runWithPool(
      root,
      [
        ["pnpm", "--dir", "web", "run", "typecheck"],
        ["pnpm", "--dir", "web", "run", "test"],
      ],
      { kind: "pnpm", env },
    );
    if (rc !== 0) return rc;
  }
  if (plan.needsHookTests) {
    const touchedSecurityTests = plan.changedFiles.some((f) =>
      /(?:^\.claude\/hooks\/security-audit|^security\/trust-core\.paths$)/i.test(f.replace(/\\/g, "/")),
    );
    const testFiles = [
      ".claude/hooks/branch-check.test.mjs",
      ".claude/hooks/ci-stop.test.mjs",
      ".claude/hooks/commit-commands.test.mjs",
      ".claude/hooks/design-check.test.mjs",
      ".claude/hooks/docs-check.test.mjs",
      ".claude/hooks/screenshot-ban.test.mjs",
      touchedSecurityTests ? ".claude/hooks/security-audit-check.test.mjs" : "",
      ".claude/hooks/structure-check.test.mjs",
      ".claude/hooks/visual-audit-check.test.mjs",
      ".agents/hooks/agy-pre-tool-use.test.mjs",
      ...plan.changedFiles.filter((f) => /^scripts\/.*\.test\.mjs$/i.test(f)),
    ]
      .filter(Boolean)
      .filter((f) => existsSync(resolve(root, f)));
    if (testFiles.length > 0) {
      const rc = runWithPool(root, [["node", "--test", ...new Set(testFiles)]], { kind: "light", env });
      if (rc !== 0) return rc;
    }
  }
  return 0;
}

function getFlag(argv, flag, fallback) {
  const idx = argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < argv.length) return argv[idx + 1];
  const pref = argv.find((a) => a.startsWith(`${flag}=`));
  return pref ? pref.slice(flag.length + 1) : fallback;
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const [sub, ...rest] = process.argv.slice(2);
  const cwd = getFlag(rest, "--cwd", process.cwd());
  const prio = rest.includes("--prio");
  if (sub === "verify") {
    process.exit(verifyWorktree({ cwd, base: getFlag(rest, "--base", "origin/latest-main"), prio }));
  } else if (sub === "run") {
    const sepIdx = rest.indexOf("--");
    const cmd = sepIdx !== -1 ? rest.slice(sepIdx + 1) : rest.filter((a) => !a.startsWith("--") && a !== cwd);
    if (!cmd.length) {
      console.error("Usage: build-pool.mjs run --cwd <wt> [--prio] -- <cmd...>");
      process.exit(2);
    }
    process.exit(runWithPool(resolve(cwd), [cmd], { prio, kind: classifyCommandKind(cmd) }));
  } else if (sub === "batch") {
    const batchText = rest.filter((a) => !a.startsWith("--") && a !== cwd).join(" ");
    const cmds = batchText.split("&&").map((s) => s.trim().split(/\s+/).filter(Boolean)).filter((a) => a.length > 0);
    if (!cmds.length) {
      console.error('Usage: build-pool.mjs batch --cwd <wt> [--prio] "<cmd1> && <cmd2>"');
      process.exit(2);
    }
    process.exit(runWithPool(resolve(cwd), cmds, { prio, kind: "rust" }));
  } else {
    console.error("Usage: build-pool.mjs <verify|run|batch> --cwd <wt> [options]");
    process.exit(2);
  }
}
