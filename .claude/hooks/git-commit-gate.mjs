// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Shared git hook entry point enforcing commit rules across pre-commit, pre-merge-commit,
// prepare-commit-msg (revert/cherry-pick), commit-msg, applypatch-msg, pre-applypatch, and post-rewrite.
import { existsSync, readFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { AI_TRAILER_RE, evaluateCommitMessages } from "./commit-commands.mjs";
import { evaluateUiFilesForScope } from "./design-check.mjs";
import { evaluateEngineeringScope } from "./docs-check.mjs";
import { scopeStagedToMerge } from "./merge-scope.mjs";
import { evaluateReviewReconsiderGate } from "./review-check.mjs";
import { findCommittedScreenshots, formatCommittedScreenshotsError } from "./screenshot-ban.mjs";
import { evaluateSecurityAuditFiles } from "./security-audit-check.mjs";
import { gitOptionalBuffer, gitOptionalLine, parseRequiredNameStatusZ, printableText, resolveRepoRoot } from "./security-audit-git.mjs";
import { evaluateVisualAuditFiles } from "./visual-audit-check.mjs";
import { isFolderClaudeFile, isImportOnly } from "../../scripts/dev/agent-context.mjs";
import { BRAND_ALLOW_FILE, BRAND_LITERALS_FILE, isScanCandidate, isScannedSource, loadBrandScan, validateBrandLiterals } from "../../scripts/brand-literals.mjs";
import { parseSimpleToml } from "../../scripts/toml-parse.mjs";

const ZERO_OID_RE = /^0+$/;
const CHERRY_PICK_TRAILER_RE = /\n?\(cherry picked from commit [0-9a-f]{7,64}\)\s*$/i;
const REVERT_TEMPLATE_RE = /^Revert ".*\n\nThis reverts commit [0-9a-f]{7,64}[,.]?/s;

export function shouldEnforcePerMrAuditStamps(rootDir, env = process.env) {
  if (env?.GRDR_SKIP_AUDIT_STAMPS === "1") return false;
  if (env?.GRDR_REQUIRE_AUDIT_STAMPS === "1") return true;
  const tiersPath = resolve(rootDir, ".claude/risk-tiers.toml");
  if (!existsSync(tiersPath)) return true;
  try {
    const raw = readFileSync(tiersPath, "utf8").replace(/#[^\n]*/g, "");
    const match = raw.match(/\bper_mr_evaluators\s*=\s*\[([^\]]*)\]/);
    if (!match) return true;
    return match[1].trim().length > 0;
  } catch {
    return true;
  }
}

function hasGitSentinelRef(refName, cwd) {
  return Boolean(gitOptionalLine(["rev-parse", "--verify", "--quiet", "--end-of-options", refName], cwd));
}

function stripCommitMessageComments(msgPath, rootDir) {
  const raw = readFileSync(msgPath);
  const stripped = gitOptionalBuffer(["stripspace", "--strip-comments"], rootDir, { inputBuf: raw });
  return (stripped ?? raw).toString("utf8").replace(/\r?\n$/, "");
}

// The committed blob of `path`: the index for a staged commit, else the commit's tree.
function committedSpec(scope, path) {
  return scope.source === "staged" ? `:${path}` : `${scope.treeOrHeadRef ?? "HEAD"}:${path}`;
}

// A folder CLAUDE.md lands on the dev-meta lane only because it can hold nothing but its import.
function folderClaudeFindings(scope, nonDeleted) {
  const spec = (path) => committedSpec(scope, path);
  return nonDeleted
    .filter(isFolderClaudeFile)
    .filter((path) => !isImportOnly(gitOptionalBuffer(["cat-file", "blob", spec(path)], scope.rootDir) ?? ""))
    .map((path) => `agent-context: ${path} must hold only "@AGENTS.md": write the rules in the AGENTS.md beside it.`);
}

function evaluateCommitScopeGate(scope, env = process.env) {
  if (!scope.ok) return [`git-commit-gate: ${scope.error}`];
  const findings = [...evaluateReviewReconsiderGate(scope.rootDir)];
  if (scope.files.length === 0) return findings;
  const nonDeleted = scope.files.filter((f) => !scope.deleted.has(f));
  const shots = findCommittedScreenshots(nonDeleted);
  if (shots.length > 0) findings.push(formatCommittedScreenshotsError(shots));
  findings.push(...evaluateEngineeringScope(scope));
  findings.push(...evaluateUiFilesForScope(scope));
  findings.push(...folderClaudeFindings(scope, nonDeleted));
  findings.push(...brandLiteralFindings(scope, nonDeleted));
  if (shouldEnforcePerMrAuditStamps(scope.rootDir, env)) {
    findings.push(...evaluateVisualAuditFiles(nonDeleted, scope.rootDir));
    findings.push(
      ...evaluateSecurityAuditFiles(scope.files, scope.rootDir, {
        source: scope.source,
        headRef: scope.treeOrHeadRef ?? "HEAD",
        deletedFiles: scope.deleted,
        canonicalClean: Boolean(scope.canonicalClean),
      }),
    );
  }
  return findings;
}

// ARCH-009 on the committed blobs of the committed source files, with the committed literal list
// and allow-list; scripts/check-architecture.mjs also finds stale allow-list entries, which needs
// the whole tree. A commit with source to scan fails when the literal list is missing or unreadable.
function brandLiteralFindings(scope, files) {
  const candidates = files.filter(isScanCandidate);
  if (candidates.length === 0) return [];
  const read = (path) => gitOptionalBuffer(["cat-file", "blob", committedSpec(scope, path)], scope.rootDir)?.toString("utf8");
  let scan;
  try {
    const literals = read(BRAND_LITERALS_FILE);
    const allow = read(BRAND_ALLOW_FILE);
    scan = loadBrandScan(literals === undefined ? undefined : JSON.parse(literals), allow === undefined ? {} : parseSimpleToml(allow));
  } catch (err) {
    return [err instanceof Error ? err.message : String(err)];
  }
  const sources = candidates
    .filter((file) => isScannedSource(file, scan))
    .map((file) => ({ file, content: read(file) ?? "" }));
  if (sources.length === 0) return [];
  return validateBrandLiterals(sources, scan, { stale: false });
}

function collectStagedGateScope(rootDir, subcommand) {
  const stagedAll = parseRequiredNameStatusZ(["diff", "--no-ext-diff", "--cached", "--name-status", "-z"], rootDir);
  const staged = scopeStagedToMerge(stagedAll, rootDir);
  if (!staged.ok) return { ok: false, subcommand, error: staged.error };
  return {
    ok: true,
    subcommand,
    rootDir,
    files: [...new Set(staged.files)].sort(),
    deleted: staged.deleted,
    source: "staged",
    canonicalClean: false,
  };
}

function checkMessageFile(msgPath, rootDir, mode) {
  if (!msgPath) return ["git-commit-gate: missing commit message file path."];
  let msg = stripCommitMessageComments(resolve(rootDir, msgPath), rootDir);
  if (mode === "cherry-pick") {
    msg = msg.replace(CHERRY_PICK_TRAILER_RE, "").trimEnd();
    const out = [];
    if (!msg.trim()) out.push("commit rule: commit message must not be empty.");
    if (AI_TRAILER_RE.test(msg)) {
      out.push("commit rule: AI trailers (Co-Authored-By, Generated with, robot emoji) are forbidden.");
    }
    return out;
  }
  return evaluateCommitMessages([msg], {
    allowGitMergeSubject: mode === "merge" || hasGitSentinelRef("MERGE_HEAD", rootDir),
    allowGitRevertSubject: mode === "revert" || hasGitSentinelRef("REVERT_HEAD", rootDir),
  });
}

function parsePostRewritePairs(stdinText) {
  const rewritten = [];
  for (const line of String(stdinText ?? "").split(/\r?\n/)) {
    const parts = line.trim().split(/\s+/);
    const newOid = parts[1];
    if (newOid && !ZERO_OID_RE.test(newOid)) rewritten.push(newOid);
  }
  return rewritten;
}

function evaluatePostRewrite(rootDir, rewriteType, stdinText, env) {
  const oids = parsePostRewritePairs(stdinText);
  if (oids.length === 0) return [];
  const firstOid = oids[0];
  const lastOid = oids[oids.length - 1];
  const hasParent = hasGitSentinelRef(`${firstOid}~1`, rootDir);
  const baseRev = hasParent ? `${firstOid}~1` : "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
  const diff = parseRequiredNameStatusZ(["diff-tree", "--no-ext-diff", "-r", "--root", "--name-status", "-z", baseRev, lastOid], rootDir);
  if (!diff.ok) return [`git-commit-gate: failed inspecting post-rewrite (${printableText(rewriteType, 24)}): ${diff.error}`];
  return evaluateCommitScopeGate(
    {
      ok: true,
      subcommand: rewriteType === "amend" ? "commit" : "rebase",
      rootDir,
      files: [...new Set(diff.files)].sort(),
      deleted: diff.deleted,
      source: "head",
      treeOrHeadRef: lastOid,
      canonicalClean: false,
    },
    env,
  );
}

function isRevertTemplateFile(msgPath, rootDir) {
  if (!msgPath) return false;
  try {
    return REVERT_TEMPLATE_RE.test(stripCommitMessageComments(resolve(rootDir, msgPath), rootDir));
  } catch {
    return false;
  }
}

export function evaluateGitHook(hookName, args = [], { cwd = process.cwd(), env = process.env, stdinText = "" } = {}) {
  switch (hookName) {
    case "pre-commit":
      return evaluateCommitScopeGate(collectStagedGateScope(resolveRepoRoot(cwd), "commit"), env);
    case "pre-merge-commit":
      return evaluateCommitScopeGate(collectStagedGateScope(resolveRepoRoot(cwd), "merge"), env);
    case "pre-applypatch":
      return evaluateCommitScopeGate(collectStagedGateScope(resolveRepoRoot(cwd), "am"), env);
    case "commit-msg": {
      const rootDir = resolveRepoRoot(cwd);
      return checkMessageFile(args[0], rootDir, hasGitSentinelRef("CHERRY_PICK_HEAD", rootDir) ? "cherry-pick" : "commit");
    }
    case "applypatch-msg":
      return checkMessageFile(args[0], resolveRepoRoot(cwd), "am");
    case "prepare-commit-msg": {
      const rootDir = resolveRepoRoot(cwd);
      const isRevert =
        hasGitSentinelRef("REVERT_HEAD", rootDir) ||
        ((args[1] === "message" || args[1] === "merge") && isRevertTemplateFile(args[0], rootDir));
      const isCherryPick = hasGitSentinelRef("CHERRY_PICK_HEAD", rootDir);
      if (!isRevert && !isCherryPick) return [];
      const mode = isRevert ? "revert" : "cherry-pick";
      return [
        ...evaluateCommitScopeGate(collectStagedGateScope(rootDir, mode), env),
        ...checkMessageFile(args[0], rootDir, mode),
      ];
    }
    case "post-rewrite":
      return evaluatePostRewrite(resolveRepoRoot(cwd), args[0] ?? "rebase", stdinText, env);
    default:
      return [];
  }
}

export function runGitHookEntry(hookName, args = [], { cwd = process.cwd(), env = process.env } = {}) {
  try {
    const stdinText = hookName === "post-rewrite" ? readFileSync(0, "utf8") : "";
    const findings = evaluateGitHook(hookName, args, { cwd, env, stdinText });
    if (findings.length > 0) {
      process.stderr.write(`${findings.join("\n")}\n`);
      return 2;
    }
    return 0;
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    process.stderr.write(`git-commit-gate failed closed: ${printableText(msg, 160)}\n`);
    return 2;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const [hookName, ...rest] = process.argv.slice(2);
  process.exit(runGitHookEntry(basename(hookName ?? ""), rest));
}
