// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Deterministic batched-wave risk classifier and local verification planner.

import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { globSpecToMatcher, normalizeRepoRelPath } from "../../.claude/hooks/security-audit-glob.mjs";
import { parseSimpleToml } from "../toml-parse.mjs";

export const NON_UI_SECURITY_RE =
  /^(?:crates\/(?!grdr-ui-model\/)|programs\/|bpf\/|contracts\/(?:proto\/|cedar\/|limits\.toml$|support\.toml$)|deploy\/|scripts\/|platform\/|\.github\/(?:workflows|actions)\/|\.claude\/(?:hooks\/|settings\.json$)|\.agents\/(?:hooks\/|hooks\.json$)|security\/|web\/packages\/api\/)/i;
export const IGNORED_NON_UI_RE =
  /(?:^|\/)node_modules\/|^target\/|^(?:crates|programs)\/[^/]+\/target\/|^web\/(?:packages\/[^/]+\/)?dist(?:-operator)?\/|\.(?:png|jpe?g|gif|webp|ico|woff2?|pdf)$/i;
export const UI_AUDIT_RE =
  /^(?:web\/(?:packages|apps)\/|contracts\/interface\/brand\/|desktop\/grdr-desktop\/src\/|crates\/grdr-ui-model\/)/i;
export const TEST_ONLY_PATH_RE =
  /(?:^|\/)(?:tests?\/|__tests__\/|e2e\/|.*(?:\.test\.|\.spec\.|_test\.)[^/]+$)/i;

const MARKDOWN_RE = /\.md$/i;
const GENERATED_RUST_RE = /^crates\/grdr-proto\/src\/gen\//i;
const ARCH_RE = /^(?:crates\/|programs\/|contracts\/architecture\.toml$|contracts\/plans\.toml$|contracts\/codes\/|security\/trust-core\.paths$)/i;
const DENY_RE = /^(?:Cargo\.toml$|Cargo\.lock$|fuzz\/Cargo\.(?:toml|lock)$|security\/deny\.toml$|fuzz\/deny\.toml$|crates\/[^/]+\/Cargo\.toml$|programs\/[^/]+\/Cargo\.toml$)/i;

export function isTestOnlyPath(relPath) {
  const norm = normalizeRepoRelPath(relPath);
  return Boolean(norm) && TEST_ONLY_PATH_RE.test(norm);
}

function loadPatternMatchers(patterns) {
  const seen = new Set();
  const matchers = [];
  for (const raw of patterns) {
    const trimmed = String(raw ?? "").trim();
    if (!trimmed || trimmed.startsWith("#") || seen.has(trimmed)) continue;
    seen.add(trimmed);
    const m = globSpecToMatcher(trimmed);
    if (m) matchers.push(m);
  }
  return matchers;
}

function readPackageName(cargoTomlPath) {
  if (!existsSync(cargoTomlPath)) return undefined;
  try {
    const parsed = parseSimpleToml(readFileSync(cargoTomlPath, "utf8"));
    return typeof parsed?.package?.name === "string" ? parsed.package.name : undefined;
  } catch {
    return undefined;
  }
}

export function discoverTouchedCrates(changedFiles, cwd = process.cwd()) {
  const crates = new Set();
  for (const raw of changedFiles) {
    const norm = normalizeRepoRelPath(raw);
    const match = norm.match(/^(crates|programs)\/([^/]+)\//i);
    if (!match) continue;
    const pkg = readPackageName(resolve(cwd, match[1], match[2], "Cargo.toml"));
    if (pkg) crates.add(pkg);
  }
  if (changedFiles.some((f) => /^(?:Cargo\.toml|Cargo\.lock)$/i.test(normalizeRepoRelPath(f)))) {
    for (const parent of ["crates", "programs"]) {
      const parentAbs = resolve(cwd, parent);
      if (!existsSync(parentAbs)) continue;
      for (const entry of readdirSync(parentAbs, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue;
        const pkg = readPackageName(resolve(parentAbs, entry.name, "Cargo.toml"));
        if (pkg) crates.add(pkg);
      }
    }
  }
  return [...crates].sort();
}

export function classifyLane(changedFiles = [], { cwd = process.cwd(), diffLines = 0 } = {}) {
  const root = resolve(cwd);
  const tiersPath = resolve(root, ".claude/risk-tiers.toml");
  const tiers = existsSync(tiersPath) ? parseSimpleToml(readFileSync(tiersPath, "utf8")) : {};
  const batchCfg = tiers?.batch_audit || {};

  const tcPathRel = tiers?.trust_core?.paths_file || "security/trust-core.paths";
  const tcAbs = resolve(root, tcPathRel);
  const tcLines = existsSync(tcAbs) ? readFileSync(tcAbs, "utf8").split(/\r?\n/) : [];

  const tcMatchers = loadPatternMatchers(tcLines);
  const highMatchers = loadPatternMatchers(tiers?.high?.paths || []);
  const fastMatchers = loadPatternMatchers(tiers?.fast_track?.paths || []);
  const normFiles = [...new Set(changedFiles.map((f) => normalizeRepoRelPath(f, root)).filter(Boolean))].sort();

  const codeFiles = normFiles.filter((f) => !MARKDOWN_RE.test(f));
  const trustCoreFiles = normFiles.filter((f) => tcMatchers.some((m) => m.test(f)));
  const highFiles = normFiles.filter((f) => highMatchers.some((m) => m.test(f)));
  const nonUiFiles = normFiles.filter(
    (f) => (!IGNORED_NON_UI_RE.test(f) && NON_UI_SECURITY_RE.test(f)) || trustCoreFiles.includes(f),
  );
  const nonTestNonUiFiles = nonUiFiles.filter((f) => !isTestOnlyPath(f) || trustCoreFiles.includes(f));
  const uiFiles = normFiles.filter((f) => UI_AUDIT_RE.test(f) && !/\.md$/i.test(f));

  const allMatchFast = normFiles.length > 0 && normFiles.every((f) => fastMatchers.some((m) => m.test(f)));
  const allTestsOnly = normFiles.length > 0 && normFiles.every((f) => isTestOnlyPath(f));
  const smallNonSecDiff =
    Number.isFinite(diffLines) && diffLines > 0 && diffLines <= 50 && nonTestNonUiFiles.length === 0 && uiFiles.length === 0;

  let lane = "medium";
  let batchAuditBucket = uiFiles.length > 0 && nonTestNonUiFiles.length === 0 ? "ui-visual-sweep" : "architecture-review";

  if (trustCoreFiles.length > 0) {
    lane = "trust_core";
    batchAuditBucket = "trust-core-security";
  } else if (highFiles.length > 0) {
    lane = "high";
    batchAuditBucket = "trust-core-security";
  } else if (normFiles.length === 0 || allMatchFast || (allTestsOnly && trustCoreFiles.length === 0) || smallNonSecDiff) {
    lane = "fast_track";
    batchAuditBucket = "none";
  }

  const perMrEvaluators = Array.isArray(batchCfg.per_mr_evaluators) ? [...batchCfg.per_mr_evaluators] : [];
  return {
    lane,
    batchAuditBucket,
    perMrEvaluators,
    requiresPerMrJudge: perMrEvaluators.length > 0,
    batchSizeCommits: Number(batchCfg.batch_size_commits || 20),
    trustCoreBatchMaxCommits: Number(batchCfg.trust_core_batch_max_commits || 10),
    changedFiles: normFiles,
    trustCoreFiles,
    highFiles,
    uiFiles,
    nonUiFiles,
    touchedCrates: discoverTouchedCrates(codeFiles, root),
    changedRustFiles: normFiles.filter(
      (f) => /\.rs$/i.test(f) && !GENERATED_RUST_RE.test(f) && existsSync(resolve(root, f)),
    ),
    needsCargoDeny: normFiles.some((f) => DENY_RE.test(f)),
    needsArchCheck: codeFiles.some((f) => ARCH_RE.test(f)),
  };
}

export function discoverRepoChanges(cwd = process.cwd(), base = "origin/latest-main") {
  const root = resolve(cwd);
  const git = (args) =>
    execFileSync("git", ["--no-replace-objects", "-c", "core.fsmonitor=false", ...args], {
      cwd: root,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
  let baseRef = base;
  const hasRef = (ref) => {
    try {
      git(["rev-parse", "--verify", ref]);
      return true;
    } catch {
      return false;
    }
  };
  const isAncestor = (older, newer) => {
    try {
      git(["merge-base", "--is-ancestor", older, newer]);
      return true;
    } catch {
      return false;
    }
  };
  if (baseRef === "origin/latest-main" && hasRef("origin/main")) {
    if (!hasRef(baseRef) || isAncestor(baseRef, "origin/main")) {
      baseRef = "origin/main";
    }
  } else if (!hasRef(baseRef)) {
    baseRef = hasRef("origin/main") ? "origin/main" : "main";
  }
  const files = new Set();
  for (const args of [
    ["diff", "--name-only", "--no-renames", `${baseRef}...HEAD`],
    ["diff", "--name-only", "--no-renames", "--cached"],
    ["diff", "--name-only", "--no-renames"],
    ["ls-files", "--others", "--exclude-standard"],
  ]) {
    try {
      for (const line of git(args).split(/\r?\n/)) {
        const clean = posix.normalize(line.replace(/\\/g, "/").trim());
        if (clean && clean !== ".") files.add(clean);
      }
    } catch {}
  }
  let diffLines = 0;
  try {
    const numstat = git(["diff", "--numstat", baseRef]);
    for (const row of numstat.split(/\r?\n/)) {
      const parts = row.split("\t");
      const added = Number.parseInt(parts[0], 10);
      const removed = Number.parseInt(parts[1], 10);
      if (Number.isFinite(added)) diffLines += added;
      if (Number.isFinite(removed)) diffLines += removed;
    }
  } catch {}
  return { files: [...files].sort(), diffLines, baseRef };
}

function getFlag(argv, flag, fallback) {
  const idx = argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < argv.length) return argv[idx + 1];
  const pref = argv.find((a) => a.startsWith(`${flag}=`));
  return pref ? pref.slice(flag.length + 1) : fallback;
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const argv = process.argv.slice(2);
  const cwd = getFlag(argv, "--cwd", process.cwd());
  const base = getFlag(argv, "--base", "origin/latest-main");
  const explicitFiles = getFlag(argv, "--files", "");
  let result;
  if (explicitFiles) {
    result = classifyLane(explicitFiles.split(",").map((s) => s.trim()).filter(Boolean), { cwd });
  } else {
    const { files, diffLines, baseRef } = discoverRepoChanges(cwd, base);
    result = { ...classifyLane(files, { cwd, diffLines }), baseRef, diffLines };
  }
  if (argv.includes("--json")) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(
      `lane=${result.lane} bucket=${result.batchAuditBucket} perMr=${result.perMrEvaluators.join(",") || "none"} files=${result.changedFiles.length} crates=${result.touchedCrates.join(",") || "none"}`,
    );
  }
}
