// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Enforces the three review rules from review-rules.json across PreToolUse, git commit, and review scripts.
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { resolveCommandPlan } from "./command-cwd.mjs";
import { parseDirChangeArgs } from "./security-audit-env.mjs";
import { commandBaseName, isDynamicPath, parseCommandEnvelope, parseGhPrCommandArgs } from "./security-audit-flags.mjs";
import { DEFAULT_BASE_REFS, gitContextArgs, gitOptionalLine, gitRequiredLinesZ, printableText } from "./security-audit-git.mjs";
import { extractShellSegments, tokenizeDialect } from "./security-audit-shell.mjs";

const RULES_URL = new URL("./review-rules.json", import.meta.url);
const DIR_CHANGE_BASES = new Set(["cd", "chdir", "pushd", "push-location", "set-location", "sl"]);
const VALID_VERDICTS = new Set(["pass", "fail"]);
const COMMIT_OID_RE = /^[0-9a-f]{7,64}$/i;

export function loadReviewRules(text = readFileSync(RULES_URL, "utf8")) {
  const raw = JSON.parse(text);
  const maxFailedRounds = raw?.maxFailedRounds;
  if (!Number.isSafeInteger(maxFailedRounds) || maxFailedRounds <= 0) {
    throw new Error("GRDR-HOOK-0002 review-rules.json maxFailedRounds must be a positive integer");
  }
  const stateFileName = typeof raw?.stateFileName === "string" ? raw.stateFileName.trim() : "";
  if (!stateFileName || stateFileName.includes("/") || stateFileName.includes("\\") || stateFileName === "..") {
    throw new Error("GRDR-HOOK-0002 review-rules.json stateFileName must be a plain file name");
  }
  return {
    maxFailedRounds,
    subsequentReviewsDeltaOnly: Boolean(raw?.subsequentReviewsDeltaOnly),
    groupSimilarBugs: Boolean(raw?.groupSimilarBugs),
    stateFileName,
    rules: typeof raw?.rules === "object" && raw.rules !== null ? raw.rules : {},
  };
}

function readBranchFromGitDir(gitDir, repoRoot, stateFileName) {
  const headPath = join(gitDir, "HEAD");
  if (!existsSync(headPath)) return undefined;
  const headText = readFileSync(headPath, "utf8").trim();
  const match = headText.match(/^ref:\s*refs\/heads\/(.+)$/);
  const branch = match ? match[1].trim() : null;
  return {
    gitDir,
    repoRoot: repoRoot ?? dirname(gitDir),
    branch,
    statePath: join(gitDir, stateFileName),
  };
}

// Zero-subprocess gitdir + branch resolver so fast edit/commit checks avoid spawning git on every tool call.
export function resolveGitContext(startDir = process.cwd(), explicitGitDir, rules = loadReviewRules()) {
  try {
    if (explicitGitDir) {
      return readBranchFromGitDir(resolve(explicitGitDir), resolve(startDir), rules.stateFileName);
    }
    let dir = resolve(startDir);
    while (true) {
      const dotGit = join(dir, ".git");
      if (existsSync(dotGit)) {
        const st = lstatSync(dotGit);
        let gitDir;
        if (st.isDirectory()) gitDir = dotGit;
        else if (st.isFile()) {
          const match = readFileSync(dotGit, "utf8").match(/^\s*gitdir:\s*(.+?)\s*$/im);
          if (match) gitDir = resolve(dir, match[1]);
        }
        return gitDir ? readBranchFromGitDir(gitDir, dir, rules.stateFileName) : undefined;
      }
      const parent = dirname(dir);
      if (parent === dir) return undefined;
      dir = parent;
    }
  } catch {
    return undefined;
  }
}

function emptyBranchState(branch) {
  return {
    branch,
    approachEpoch: 1,
    failedRounds: 0,
    lastReviewedSha: null,
    lastVerdict: null,
    rounds: [],
    reconsiderations: [],
  };
}

function readStateJson(statePath) {
  if (!existsSync(statePath)) return undefined;
  const st = lstatSync(statePath);
  if (st.isSymbolicLink() || !st.isFile()) return undefined;
  const parsed = JSON.parse(readFileSync(statePath, "utf8"));
  return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : undefined;
}

function readBranchState(statePath, branch) {
  const raw = readStateJson(statePath);
  if (!raw || raw.branch !== branch) return emptyBranchState(branch);
  return {
    branch,
    approachEpoch: Number.isSafeInteger(raw.approachEpoch) && raw.approachEpoch > 0 ? raw.approachEpoch : 1,
    failedRounds: Number.isSafeInteger(raw.failedRounds) && raw.failedRounds >= 0 ? raw.failedRounds : 0,
    lastReviewedSha: typeof raw.lastReviewedSha === "string" && raw.lastReviewedSha ? raw.lastReviewedSha : null,
    lastVerdict: raw.lastVerdict === "pass" || raw.lastVerdict === "fail" ? raw.lastVerdict : null,
    rounds: Array.isArray(raw.rounds) ? raw.rounds : [],
    reconsiderations: Array.isArray(raw.reconsiderations) ? raw.reconsiderations : [],
  };
}

function writeStateAtomic(statePath, state) {
  mkdirSync(dirname(statePath), { recursive: true });
  try {
    if (lstatSync(statePath).isSymbolicLink()) {
      throw new Error("GRDR-HOOK-0002 refusing to overwrite symlinked review state");
    }
  } catch (error) {
    if (error?.code !== "ENOENT") throw error;
  }
  const tmpPath = `${statePath}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`;
  try {
    writeFileSync(tmpPath, `${JSON.stringify(state, null, 2)}\n`, { encoding: "utf8", flag: "wx" });
    renameSync(tmpPath, statePath);
  } catch (error) {
    if (existsSync(tmpPath)) unlinkSync(tmpPath);
    throw error;
  }
}

export function evaluateReviewReconsiderGate(startDir = process.cwd(), rules = loadReviewRules(), explicitGitDir) {
  try {
    const ctx = resolveGitContext(startDir, explicitGitDir, rules);
    if (!ctx || !ctx.branch || !existsSync(ctx.statePath)) return [];
    const state = readStateJson(ctx.statePath);
    if (!state || state.branch !== ctx.branch) return [];
    const failed = Number(state.failedRounds ?? 0);
    if (!Number.isFinite(failed) || failed < rules.maxFailedRounds) return [];
    const epoch = Number.isSafeInteger(state.approachEpoch) ? state.approachEpoch : 1;
    const shaShort = typeof state.lastReviewedSha === "string" && state.lastReviewedSha ? state.lastReviewedSha.slice(0, 7) : "unknown";
    return [
      `review-rules: branch "${ctx.branch}" hit ${failed}/${rules.maxFailedRounds} failed review rounds (approach #${epoch}, last reviewed ${shaShort}). Stop incremental patching, reconsider the design/approach from first principles, and run: node .claude/hooks/review-check.mjs --reconsider --reason "your new approach"`,
    ];
  } catch {
    return [];
  }
}

function extractEditTargetFile(payload) {
  const agyName = payload?.toolCall?.name;
  if (agyName === "write_file" || agyName === "edit_file") {
    const args = payload?.toolCall?.args ?? {};
    return String(args.Path ?? args.TargetFile ?? args.AbsolutePath ?? args.file_path ?? "");
  }
  if (typeof agyName === "string" && agyName) return undefined;
  const claudeName = payload?.tool_name;
  if (claudeName === "Write" || claudeName === "Edit" || claudeName === "MultiEdit") {
    return String(payload?.tool_input?.file_path ?? "");
  }
  if (typeof claudeName === "string" && claudeName) return undefined;
  if (typeof payload?.tool_input?.file_path === "string") return payload.tool_input.file_path;
  return undefined;
}

export function evaluateReviewEditPayload(payload, cwd = process.cwd(), rules = loadReviewRules()) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return [];
  const filePath = extractEditTargetFile(payload);
  if (filePath === undefined) return [];
  const targetDir = filePath ? dirname(resolve(cwd, filePath)) : resolve(cwd);
  return evaluateReviewReconsiderGate(targetDir, rules);
}

function findGhPrReadyDirs(command, cwd) {
  const dirs = [];
  for (const dialect of ["bash", "powershell"]) {
    try {
      let curDir = resolve(cwd);
      for (const seg of extractShellSegments(command, dialect, 0)) {
        const tokens = tokenizeDialect(seg.segment, dialect);
        if (tokens.length === 0) continue;
        const env = parseCommandEnvelope(tokens, curDir, dialect);
        const cmdTok = tokens[env.cmdIndex];
        if (!cmdTok) continue;
        const base = commandBaseName(cmdTok);
        const effDir = env.wrapperCwd ?? curDir;
        if (DIR_CHANGE_BASES.has(base)) {
          const parsedDir = parseDirChangeArgs(tokens, env.cmdIndex, dialect);
          if (parsedDir.dest && parsedDir.dest !== "-" && !isDynamicPath(parsedDir.dest)) {
            curDir = resolve(effDir, parsedDir.dest);
          }
          continue;
        }
        if (base === "gh" && parseGhPrCommandArgs(tokens, env.cmdIndex, new Set(["ready"]))) {
          dirs.push(effDir);
        }
      }
    } catch {
      // Lexer errors are handled fail-closed by resolveCommandPlan; fail open here.
    }
  }
  return dirs;
}

export function evaluateReviewCommand(command, cwd = process.cwd(), { commandPlan, rules = loadReviewRules() } = {}) {
  if (typeof command !== "string" || !command.trim()) return [];
  const plan = commandPlan ?? resolveCommandPlan(command, cwd);
  const targets = [];
  for (const act of plan.actions ?? []) {
    if (act.type === "commit" || act.type === "push") {
      targets.push({ dir: act.targetCwd ?? cwd, gitDir: act.gitDir });
    }
  }
  for (const dir of findGhPrReadyDirs(command, cwd)) {
    targets.push({ dir, gitDir: undefined });
  }
  const seen = new Set();
  const findings = [];
  for (const target of targets) {
    const key = resolve(target.gitDir ?? target.dir);
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push(...evaluateReviewReconsiderGate(target.dir, rules, target.gitDir));
  }
  return [...new Set(findings)];
}

function requireBranchContext(cwd, rules) {
  const ctx = resolveGitContext(cwd, undefined, rules);
  if (!ctx) throw new Error("GRDR-HOOK-0002 not inside a git repository");
  if (!ctx.branch) throw new Error("GRDR-HOOK-0002 cannot track review rounds on detached HEAD");
  return ctx;
}

function parseNonNegInt(raw, label) {
  const val = Number(typeof raw === "string" ? raw.trim() : raw);
  if (!Number.isSafeInteger(val) || val < 0) {
    throw new Error(`GRDR-HOOK-0002 invalid ${label}: expected non-negative integer`);
  }
  return val;
}

function isAncestorCommit(ancestorSha, headSha, ctx) {
  try {
    execFileSync("git", [...gitContextArgs(ctx.gitDir, ctx.repoRoot), "merge-base", "--is-ancestor", ancestorSha, headSha], {
      cwd: ctx.repoRoot,
      stdio: ["ignore", "ignore", "ignore"],
    });
    return true;
  } catch {
    return false;
  }
}

function listChangedFiles(range, ctx) {
  const res = gitRequiredLinesZ(["diff", "--no-ext-diff", "--name-only", "-z", range], ctx.repoRoot, {
    gitDir: ctx.gitDir,
    workTree: ctx.repoRoot,
  });
  return res.ok ? res.lines : [];
}

function resolveBaseRef(base, ctx) {
  const candidates = base ? [base, ...DEFAULT_BASE_REFS] : DEFAULT_BASE_REFS;
  for (const candidate of candidates) {
    const resolved = gitOptionalLine(["rev-parse", "--verify", "--quiet", `${candidate}^{commit}`], ctx.repoRoot, {
      gitDir: ctx.gitDir,
      workTree: ctx.repoRoot,
    });
    if (resolved) return candidate;
  }
  return undefined;
}

export function recordReviewRound({ cwd = process.cwd(), verdict, sha, blocking = 0, hardening = 0, summary = "", rules = loadReviewRules() }) {
  const cleanVerdict = typeof verdict === "string" ? verdict.trim() : "";
  if (!VALID_VERDICTS.has(cleanVerdict)) throw new Error('GRDR-HOOK-0002 --verdict must be "pass" or "fail"');
  const ctx = requireBranchContext(cwd, rules);
  const gitCtx = { gitDir: ctx.gitDir, workTree: ctx.repoRoot };
  const candidateSha = typeof sha === "string" && sha.trim() ? sha.trim() : gitOptionalLine(["rev-parse", "HEAD"], ctx.repoRoot, gitCtx);
  if (!COMMIT_OID_RE.test(candidateSha)) throw new Error("GRDR-HOOK-0002 unable to resolve commit SHA");
  const fullSha = gitOptionalLine(["rev-parse", "--verify", "--quiet", `${candidateSha}^{commit}`], ctx.repoRoot, gitCtx);
  if (!fullSha) throw new Error(`GRDR-HOOK-0002 invalid commit SHA "${printableText(candidateSha, 40)}"`);

  const state = readBranchState(ctx.statePath, ctx.branch);
  const epochRounds = state.rounds.filter((r) => r.approachEpoch === state.approachEpoch);
  const round = epochRounds.length + 1;
  state.rounds.push({
    round,
    approachEpoch: state.approachEpoch,
    sha: fullSha,
    verdict: cleanVerdict,
    blocking: parseNonNegInt(blocking, "blocking"),
    hardening: parseNonNegInt(hardening, "hardening"),
    summary: String(summary ?? ""),
    recordedAt: new Date().toISOString(),
  });
  state.lastReviewedSha = fullSha;
  state.lastVerdict = cleanVerdict;
  state.failedRounds = cleanVerdict === "pass" ? 0 : state.failedRounds + 1;
  writeStateAtomic(ctx.statePath, state);

  const reconsiderRequired = state.failedRounds >= rules.maxFailedRounds;
  return {
    ...state,
    maxFailedRounds: rules.maxFailedRounds,
    reconsiderRequired,
    nextDiffScope: reconsiderRequired ? "reconsider-required" : cleanVerdict === "fail" ? `${fullSha}..HEAD` : "clean",
    rules: rules.rules,
  };
}

export function reconsiderReviewApproach({ cwd = process.cwd(), reason, rules = loadReviewRules() }) {
  const cleanReason = typeof reason === "string" ? reason.trim() : "";
  if (!cleanReason) throw new Error("GRDR-HOOK-0002 --reconsider requires a non-empty --reason explaining the new approach");
  const ctx = requireBranchContext(cwd, rules);
  const state = readBranchState(ctx.statePath, ctx.branch);
  state.reconsiderations.push({
    approachEpoch: state.approachEpoch,
    priorFailedRounds: state.failedRounds,
    reason: cleanReason,
    recordedAt: new Date().toISOString(),
  });
  state.approachEpoch += 1;
  state.failedRounds = 0;
  state.lastReviewedSha = null;
  state.lastVerdict = null;
  writeStateAtomic(ctx.statePath, state);
  return { ...state, maxFailedRounds: rules.maxFailedRounds, reconsiderRequired: false, nextDiffScope: "full", rules: rules.rules };
}

export function resolveReviewScope({ cwd = process.cwd(), base = "origin/main", rules = loadReviewRules() }) {
  const ctx = resolveGitContext(cwd, undefined, rules);
  if (!ctx) throw new Error("GRDR-HOOK-0002 not inside a git repository");
  const gitCtx = { gitDir: ctx.gitDir, workTree: ctx.repoRoot };
  const headSha = gitOptionalLine(["rev-parse", "HEAD"], ctx.repoRoot, gitCtx);
  const state = ctx.branch ? readBranchState(ctx.statePath, ctx.branch) : emptyBranchState(null);

  if (ctx.branch && state.failedRounds >= rules.maxFailedRounds) {
    return {
      exitCode: 2,
      mode: "reconsider-required",
      branch: ctx.branch,
      approachEpoch: state.approachEpoch,
      failedRounds: state.failedRounds,
      maxFailedRounds: rules.maxFailedRounds,
      lastReviewedSha: state.lastReviewedSha,
      headSha,
      action: 'node .claude/hooks/review-check.mjs --reconsider --reason "your new approach"',
      rules: rules.rules,
    };
  }
  if (rules.subsequentReviewsDeltaOnly && state.lastReviewedSha && headSha && isAncestorCommit(state.lastReviewedSha, headSha, ctx)) {
    const diffRange = `${state.lastReviewedSha}..HEAD`;
    const round = state.rounds.filter((r) => r.approachEpoch === state.approachEpoch).length + 1;
    return {
      exitCode: 0,
      mode: "delta",
      branch: ctx.branch,
      round,
      approachEpoch: state.approachEpoch,
      failedRounds: state.failedRounds,
      maxFailedRounds: rules.maxFailedRounds,
      lastReviewedSha: state.lastReviewedSha,
      headSha,
      diffRange,
      changedFiles: listChangedFiles(diffRange, ctx),
      rules: rules.rules,
    };
  }
  const baseRef = resolveBaseRef(base, ctx);
  const diffRange = baseRef ? `${baseRef}...HEAD` : "HEAD";
  return {
    exitCode: 0,
    mode: "full",
    branch: ctx.branch,
    round: 1,
    approachEpoch: state.approachEpoch,
    failedRounds: state.failedRounds,
    maxFailedRounds: rules.maxFailedRounds,
    headSha,
    baseRef: baseRef ?? null,
    diffRange,
    changedFiles: baseRef ? listChangedFiles(diffRange, ctx) : [],
    rules: rules.rules,
  };
}

export function getReviewStatus({ cwd = process.cwd(), rules = loadReviewRules() }) {
  const ctx = resolveGitContext(cwd, undefined, rules);
  if (!ctx) throw new Error("GRDR-HOOK-0002 not inside a git repository");
  const state = ctx.branch ? readBranchState(ctx.statePath, ctx.branch) : emptyBranchState(null);
  return {
    branch: ctx.branch,
    statePath: ctx.statePath,
    maxFailedRounds: rules.maxFailedRounds,
    reconsiderRequired: Boolean(ctx.branch && state.failedRounds >= rules.maxFailedRounds),
    ...state,
    rules: rules.rules,
  };
}

function cliFlag(argv, flag, fallback) {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === flag) {
      if (i + 1 >= argv.length) throw new Error(`GRDR-HOOK-0002 missing value for ${flag}`);
      return argv[i + 1];
    }
    if (argv[i].startsWith(`${flag}=`)) return argv[i].slice(flag.length + 1);
  }
  return fallback;
}

function isMainModule() {
  if (!process.argv[1]) return false;
  const canon = (p) => { try { return realpathSync(p); } catch { return resolve(p); } };
  const a = canon(process.argv[1]);
  const b = canon(fileURLToPath(import.meta.url));
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

if (isMainModule()) {
  const argv = process.argv.slice(2);
  const cwd = resolve(cliFlag(argv, "--cwd", process.cwd()));
  if (argv.length > 0 && ["--record", "--scope", "--reconsider", "--status"].some((f) => argv.includes(f))) {
    try {
      if (argv.includes("--record")) {
        const out = recordReviewRound({ cwd, verdict: cliFlag(argv, "--verdict"), sha: cliFlag(argv, "--sha"), blocking: cliFlag(argv, "--blocking", "0"), hardening: cliFlag(argv, "--hardening", "0"), summary: cliFlag(argv, "--summary", "") });
        console.log(JSON.stringify(out, null, 2));
      } else if (argv.includes("--reconsider")) {
        const out = reconsiderReviewApproach({ cwd, reason: cliFlag(argv, "--reason", "") });
        console.log(JSON.stringify(out, null, 2));
      } else if (argv.includes("--scope")) {
        const out = resolveReviewScope({ cwd, base: cliFlag(argv, "--base", "origin/main") });
        console.log(JSON.stringify(out, null, 2));
        process.exit(out.exitCode);
      } else {
        console.log(JSON.stringify(getReviewStatus({ cwd }), null, 2));
      }
    } catch (error) {
      process.stderr.write(`review-check: ${printableText(error?.message ?? error, 200)}\n`);
      process.exit(2);
    }
  } else {
    try {
      const payload = JSON.parse(readFileSync(0, "utf8"));
      const payloadCwd = typeof payload?.cwd === "string" && payload.cwd.trim() ? payload.cwd.trim() : cwd;
      const findings = evaluateReviewEditPayload(payload, payloadCwd);
      if (findings.length > 0) {
        process.stderr.write(`${findings.join("\n")}\n`);
        process.exit(2);
      }
    } catch {
      // Fail open when stdin PreToolUse payload is unreadable, matching structure-check and skill-gate.
      process.exit(0);
    }
  }
}
