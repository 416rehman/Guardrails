// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// OS-portable pooled NVMe build runner and fast touched-crate verifier.

import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, statfsSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { availableParallelism, homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { classifyLane, discoverRepoChanges } from "./risk-lane.mjs";
import { formatPlan, planVerify } from "./verify-plan.mjs";

const NUM_PRIO_SLOTS = 2;
const NUM_PNPM_SLOTS = 3;
const MAX_RUST_SLOTS = 8;
const MIN_FREE_GB = 10;
const STALE_LOCK_MS = 5000;
const WORKTREE_MARKER = ".last-worktree";
const SERVED_WORKTREES = ".served-worktrees";
// A slot keeps every worktree's dependency artifacts so they are reused; it is wiped once it
// has served this many worktrees, which bounds its size.
const SLOT_WORKTREE_LIMIT = 12;
const CARGO_CLEAN = ["cargo", "clean"];
const CARGO_METADATA_MAX_BUFFER_BYTES = 256 * 1024 * 1024;
const CARGO_WRAPPER_SUBCMDS = new Set(["build", "check", "clippy", "test", "bench", "run"]);

export function resolveRustSlotCount(env = process.env, threads = availableParallelism()) {
  const raw = env?.GRDR_RUST_SLOTS;
  if (typeof raw === "string" && raw.trim()) {
    const parsed = Number.parseInt(raw.trim(), 10);
    if (Number.isSafeInteger(parsed) && parsed > 0) {
      return Math.min(MAX_RUST_SLOTS, Math.max(1, parsed));
    }
  }
  return threads >= 16 ? 5 : 3;
}

export function resolveBuildRoot(env = process.env) {
  if (env.GRDR_BUILD_ROOT && env.GRDR_BUILD_ROOT.trim()) return resolve(env.GRDR_BUILD_ROOT.trim());
  return resolve(homedir(), ".cache", "guardrails-build");
}

export function resolveKachePath(env = process.env) {
  if (env?.GRDR_NO_KACHE === "1") return "";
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

function readTicketPid(ticketPath) {
  try {
    const first = readFileSync(ticketPath, "utf8").split(/\r?\n/)[0].trim();
    return /^\d+$/.test(first) ? Number.parseInt(first, 10) : -1;
  } catch {
    return -1;
  }
}

export function registerWaitTicket(queueDir) {
  mkdirSync(queueDir, { recursive: true });
  for (;;) {
    const ticketName = `${String(Date.now()).padStart(15, "0")}-${String(process.pid).padStart(8, "0")}-${randomBytes(4).toString("hex")}.wait`;
    const ticketPath = join(queueDir, ticketName);
    try {
      writeFileSync(ticketPath, `${process.pid}\n`, { encoding: "utf8", flag: "wx" });
      return { ticketName, ticketPath };
    } catch (err) {
      if (err?.code !== "EEXIST") throw err;
    }
  }
}

export function isTurnInQueue(queueDir, ticketName, count) {
  let entries;
  try {
    entries = readdirSync(queueDir).filter((name) => name.endsWith(".wait")).sort();
  } catch {
    return true;
  }
  let liveAhead = 0;
  for (const entry of entries) {
    if (entry >= ticketName) break;
    const entryPath = join(queueDir, entry);
    try {
      const st = statSync(entryPath);
      const pid = readTicketPid(entryPath);
      if (Date.now() - st.mtimeMs > STALE_LOCK_MS && !isPidAlive(pid)) {
        unlinkSync(entryPath);
        continue;
      }
      liveAhead += 1;
    } catch {}
  }
  return liveAhead < count;
}

function normalizeSlotWorktree(cwd) {
  const abs = resolve(cwd);
  return process.platform === "win32" ? abs.toLowerCase() : abs;
}

function readSlotWorktree(slotDir) {
  try {
    return readFileSync(join(slotDir, WORKTREE_MARKER), "utf8").trim();
  } catch {
    return "";
  }
}

function writeSlotWorktree(slotDir, value) {
  try {
    mkdirSync(slotDir, { recursive: true });
    writeFileSync(join(slotDir, WORKTREE_MARKER), `${value}\n`, "utf8");
  } catch {}
}

export function resolveSlotOrder(buildRoot, prefix, count, preferredWorktree) {
  const defaultOrder = Array.from({ length: count }, (_, i) => i);
  if (!buildRoot || !preferredWorktree || prefix === "pnpm") return defaultOrder;
  const target = normalizeSlotWorktree(preferredWorktree);
  const slotPrefix = prefix === "prio" ? "pool-p" : "pool-";
  const matched = [];
  const rest = [];
  for (const i of defaultOrder) {
    if (readSlotWorktree(resolve(buildRoot, `${slotPrefix}${i}`)) === target) {
      matched.push(i);
    } else {
      rest.push(i);
    }
  }
  return [...matched, ...rest];
}

function readServedWorktrees(slotDir) {
  try {
    return readFileSync(join(slotDir, SERVED_WORKTREES), "utf8").split(/\r?\n/).filter(Boolean);
  } catch {
    return [];
  }
}

export function slotNeedsClean(slotDir, cwd, limit = SLOT_WORKTREE_LIMIT) {
  const served = readServedWorktrees(slotDir);
  return !served.includes(normalizeSlotWorktree(cwd)) && served.length >= limit;
}

// Cargo names a path crate's artifacts the same in every checkout and judges them fresh by
// mtime, so a slot that last built another worktree would hand this one that worktree's crates.
export function slotSwitchesWorktree(slotDir, cwd) {
  return readSlotWorktree(slotDir) !== normalizeSlotWorktree(cwd);
}

export function cargoManifestPaths(batches) {
  const manifests = new Set([""]);
  for (const args of batches) {
    const exe = basename(args[0] || "").toLowerCase().replace(/\.exe$/, "");
    if (exe !== "cargo") continue;
    const idx = args.indexOf("--manifest-path");
    if (idx !== -1 && idx + 1 < args.length) manifests.add(args[idx + 1]);
  }
  return [...manifests];
}

export function pathPackageNames(metadata) {
  return [...new Set(metadata.packages.filter((pkg) => pkg.source === null).map((pkg) => pkg.name))];
}

function readPathPackageNames(cwd, manifest, env) {
  const manifestArgs = manifest ? ["--manifest-path", manifest] : [];
  const res = spawnSync("cargo", ["metadata", "--format-version", "1", "--offline", ...manifestArgs], {
    cwd,
    env,
    encoding: "utf8",
    maxBuffer: CARGO_METADATA_MAX_BUFFER_BYTES,
    stdio: ["ignore", "pipe", "ignore"],
  });
  if (res.status !== 0) return null;
  try {
    return pathPackageNames(JSON.parse(res.stdout));
  } catch {
    return null;
  }
}

// Removes the slot's artifacts of every path crate the batches build, keeping registry
// dependencies; when the crates cannot be listed it wipes the slot instead.
function cleanPathCrates(cwd, batches, env) {
  for (const manifest of cargoManifestPaths(batches)) {
    const names = readPathPackageNames(cwd, manifest, env);
    if (names === null) return runSubprocess(CARGO_CLEAN, { cwd, env });
    if (!names.length) continue;
    const manifestArgs = manifest ? ["--manifest-path", manifest] : [];
    const rc = runSubprocess([...CARGO_CLEAN, ...manifestArgs, ...names.flatMap((name) => ["-p", name])], { cwd, env });
    if (rc !== 0) return rc;
  }
  return 0;
}

export function recordSlotWorktree(slotDir, cwd) {
  const target = normalizeSlotWorktree(cwd);
  const served = readServedWorktrees(slotDir);
  writeSlotWorktree(slotDir, target);
  if (served.includes(target)) return;
  try {
    writeFileSync(join(slotDir, SERVED_WORKTREES), `${[...served, target].join("\n")}\n`, "utf8");
  } catch {}
}

export function acquireSlot(slotsDir, prefix, count, { preferredOrder } = {}) {
  mkdirSync(slotsDir, { recursive: true });
  const queueDir = join(slotsDir, `${prefix}.queue`);
  const { ticketName, ticketPath } = registerWaitTicket(queueDir);
  const order = Array.isArray(preferredOrder) && preferredOrder.length === count
    ? preferredOrder
    : Array.from({ length: count }, (_, i) => i);
  try {
    for (;;) {
      if (isTurnInQueue(queueDir, ticketName, count)) {
        for (const i of order) {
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
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 750);
    }
  } finally {
    try {
      unlinkSync(ticketPath);
    } catch {}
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
  next.CARGO_BUILD_JOBS = env.CARGO_BUILD_JOBS || (prio ? "6" : "4");
  const kache = resolveKachePath(env);
  if (kache) {
    next.RUSTC_WRAPPER = kache;
  } else if (env?.GRDR_NO_KACHE === "1") {
    delete next.RUSTC_WRAPPER;
    delete next.CARGO_BUILD_RUSTC_WRAPPER;
  }
  return next;
}

export function withNoKacheCargoArgs(args, env = process.env) {
  if (env?.GRDR_NO_KACHE !== "1" || !Array.isArray(args) || args.length < 2) return args;
  const exe = basename(args[0]).toLowerCase().replace(/\.(?:exe|cmd|bat|ps1)$/, "");
  if (exe !== "cargo" || !CARGO_WRAPPER_SUBCMDS.has(args[1] || "")) return args;
  return [args[0], args[1], "--config", 'build.rustc-wrapper=""', ...args.slice(2)];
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

function runSubprocess(args, { cwd, env, timeoutMs = 3_600_000 }) {
  const cargoAdjusted = withNoKacheCargoArgs(args, env);
  const execArgs = process.platform === "win32" && /^pnpm(?:\.cmd)?$/i.test(basename(cargoAdjusted[0]))
    ? resolvePnpmArgs(cargoAdjusted.slice(1))
    : cargoAdjusted;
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
  const count = kind === "pnpm" ? NUM_PNPM_SLOTS : prio ? NUM_PRIO_SLOTS : resolveRustSlotCount(env);
  const preferredOrder = resolveSlotOrder(buildRoot, prefix, count, cwd);
  const slot = acquireSlot(slotsDir, prefix, count, { preferredOrder });
  const slotDirName = kind === "pnpm" ? "" : prio ? `pool-p${slot.index}` : `pool-${slot.index}`;
  const slotDir = slotDirName ? resolve(buildRoot, slotDirName) : "";
  const slotEnv = buildSlotEnv({ buildRoot, slotName: slotDirName, prio, env });
  try {
    if (slotDir) {
      if (slotNeedsClean(slotDir, cwd)) {
        const rc = runSubprocess(CARGO_CLEAN, { cwd, env: slotEnv });
        if (rc !== 0) return rc;
      } else if (slotSwitchesWorktree(slotDir, cwd)) {
        const rc = cleanPathCrates(cwd, batches, slotEnv);
        if (rc !== 0) return rc;
      }
      recordSlotWorktree(slotDir, cwd);
    }
    for (const args of batches) {
      const rc = runSubprocess(args, { cwd, env: slotEnv });
      if (rc !== 0) return rc;
    }
    return 0;
  } finally {
    releaseSlot(slot.lockPath);
  }
}

export function verifyWorktree({ cwd = process.cwd(), base = "origin/latest-main", prio = false, env = process.env, planOnly = false } = {}) {
  if (typeof cwd !== "string" || !cwd.trim()) {
    throw new Error("GRDR-DEV-0005 verifyWorktree requires a non-empty cwd string");
  }
  const root = resolve(cwd);
  const { files, diffLines } = discoverRepoChanges(root, base);
  const steps = planVerify(root, classifyLane(files, { cwd: root, diffLines }));
  if (planOnly) {
    console.log(formatPlan(steps));
    return 0;
  }
  for (const step of steps) {
    const rc = runWithPool(root, step.commands, { prio, kind: step.kind, env });
    if (rc !== 0) return rc;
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
    process.exit(verifyWorktree({ cwd, base: getFlag(rest, "--base", "origin/latest-main"), prio, planOnly: rest.includes("--plan") }));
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
    console.error("Usage: build-pool.mjs <verify [--plan]|run|batch> --cwd <wt> [options]");
    process.exit(2);
  }
}
