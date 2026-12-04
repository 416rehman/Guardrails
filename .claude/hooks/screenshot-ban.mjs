// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Shared deterministic ban against staging or committing screenshots under web/screenshots/,
// desktop/screenshots/, or **/__screenshots__/.

import { execFileSync } from "node:child_process";
import { readFileSync, realpathSync } from "node:fs";
import { basename, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { printableText } from "./security-audit-git.mjs";
import { splitShellSegments, tokenizeSegment } from "./structure-scan.mjs";

export const COMMITTED_SCREENSHOT_RE = /^(?:(?:web|desktop)\/screenshots\/|(?:.*\/)?__screenshots__\/)/i;

const DIR_CHANGE_CMDS = new Set(["cd", "chdir", "pushd", "set-location", "sl", "push-location"]);
const SHELL_PREFIX_CMDS = new Set(["&", "env", "command", "sudo", "time"]);
const GIT_VALUE_FLAGS = new Set(["-c", "--namespace", "--super-prefix", "--config-env"]);
const GIT_ADD_VALUE_FLAGS = new Set(["--pathspec-from-file", "--chmod"]);

function normalizePath(filePath) {
  return String(filePath ?? "")
    .replace(/\\/g, "/")
    .replace(/^\.\//, "");
}

export function findCommittedScreenshots(paths) {
  const out = [];
  for (const raw of Array.isArray(paths) ? paths : []) {
    const norm = normalizePath(raw);
    if (norm && COMMITTED_SCREENSHOT_RE.test(norm)) {
      out.push(norm);
    }
  }
  return out;
}

export function formatCommittedScreenshotsError(badPaths) {
  return `visual-audit: screenshots must not be committed to the repository (${badPaths.join(", ")}). Keep them gitignored and attach them to PRs instead.`;
}

function resolveCommandHead(tokens) {
  const inlineEnv = {};
  let idx = 0;
  while (idx < tokens.length) {
    const tok = tokens[idx];
    const envMatch = tok.match(/^([A-Za-z_]\w*)=(.*)$/);
    if (envMatch) {
      inlineEnv[envMatch[1]] = envMatch[2];
      idx += 1;
      continue;
    }
    if (SHELL_PREFIX_CMDS.has(tok.toLowerCase())) {
      idx += 1;
      continue;
    }
    break;
  }
  return { idx, inlineEnv };
}

function parseGitInvocation(tokens, startIdx, baseCwd) {
  let gitCwd = baseCwd;
  let gitDir;
  let workTree;
  let i = startIdx + 1;

  while (i < tokens.length && tokens[i].startsWith("-")) {
    const tok = tokens[i];
    if (tok === "-C" && i + 1 < tokens.length) {
      gitCwd = resolve(gitCwd, tokens[i + 1]);
      i += 2;
    } else if (tok.startsWith("-C") && tok.length > 2) {
      gitCwd = resolve(gitCwd, tok.slice(2));
      i += 1;
    } else if (tok === "--git-dir" && i + 1 < tokens.length) {
      gitDir = resolve(gitCwd, tokens[i + 1]);
      i += 2;
    } else if (tok.startsWith("--git-dir=")) {
      gitDir = resolve(gitCwd, tok.slice("--git-dir=".length));
      i += 1;
    } else if (tok === "--work-tree" && i + 1 < tokens.length) {
      workTree = resolve(gitCwd, tokens[i + 1]);
      i += 2;
    } else if (tok.startsWith("--work-tree=")) {
      workTree = resolve(gitCwd, tok.slice("--work-tree=".length));
      i += 1;
    } else if (GIT_VALUE_FLAGS.has(tok) && i + 1 < tokens.length) {
      i += 2;
    } else {
      i += 1;
    }
  }
  return { subcommand: tokens[i], argStart: i + 1, gitCwd, gitDir, workTree };
}

function runGit(gitDir, workTree, subArgs, cwd, inlineEnv) {
  const args = [];
  if (gitDir) args.push("--git-dir", gitDir);
  if (workTree) args.push("--work-tree", workTree);
  args.push(...subArgs);
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
    env: Object.keys(inlineEnv).length > 0 ? { ...process.env, ...inlineEnv } : process.env,
  });
}

function resolveRepoRootForGit(gitCwd, gitDir, workTree, inlineEnv) {
  if (workTree) return workTree;
  try {
    return runGit(gitDir, undefined, ["rev-parse", "--show-toplevel"], gitCwd, inlineEnv).trim() || gitCwd;
  } catch {
    return gitCwd;
  }
}

function extractGitAddPaths(tokens, startIdx, gitCwd, repoRoot) {
  const paths = [];
  let sawDoubleDash = false;
  for (let i = startIdx; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (!sawDoubleDash) {
      if (tok === "--") {
        sawDoubleDash = true;
        continue;
      }
      if (GIT_ADD_VALUE_FLAGS.has(tok) && i + 1 < tokens.length) {
        i += 1;
        continue;
      }
      if (tok.startsWith("-")) continue;
    }
    const resolved = resolve(gitCwd, tok);
    const rel = relative(repoRoot, resolved);
    const candidate = rel && !rel.startsWith("..") ? rel : tok;
    paths.push(normalizePath(candidate));
  }
  return paths;
}

function listStagedFiles(gitCwd, gitDir, workTree, inlineEnv) {
  try {
    return runGit(
      gitDir,
      workTree,
      ["diff", "--cached", "--name-only", "--diff-filter=d", "-z"],
      gitCwd,
      inlineEnv,
    )
      .split("\0")
      .filter(Boolean);
  } catch {
    return [];
  }
}

export function checkNoCommittedScreenshots(command, cwd = process.cwd()) {
  if (typeof command !== "string" || !command) return [];

  let effectiveCwd = cwd;
  const chainedAddsByRoot = new Map();
  const findings = [];

  for (const segment of splitShellSegments(command)) {
    const tokens = tokenizeSegment(segment);
    const { idx, inlineEnv } = resolveCommandHead(tokens);
    if (idx >= tokens.length) continue;

    const cmdBase = basename(tokens[idx])
      .toLowerCase()
      .replace(/\.(?:exe|cmd|bat|ps1)$/, "");

    if (DIR_CHANGE_CMDS.has(cmdBase)) {
      const dest = tokens.slice(idx + 1).find((t) => t && !t.startsWith("-") && t.toLowerCase() !== "/d");
      if (dest && !dest.startsWith("$")) {
        effectiveCwd = resolve(effectiveCwd, dest);
      }
      continue;
    }

    if (cmdBase !== "git") continue;
    const { subcommand, argStart, gitCwd, gitDir, workTree } = parseGitInvocation(tokens, idx, effectiveCwd);

    if (subcommand === "add" || subcommand === "stage") {
      const repoRoot = resolveRepoRootForGit(gitCwd, gitDir, workTree, inlineEnv);
      const existing = chainedAddsByRoot.get(repoRoot) ?? [];
      existing.push(...extractGitAddPaths(tokens, argStart, gitCwd, repoRoot));
      chainedAddsByRoot.set(repoRoot, existing);
      continue;
    }

    if (subcommand === "commit") {
      const repoRoot = resolveRepoRootForGit(gitCwd, gitDir, workTree, inlineEnv);
      const staged = listStagedFiles(gitCwd, gitDir, workTree, inlineEnv);
      const added = chainedAddsByRoot.get(repoRoot) ?? [];
      const candidates = [...new Set([...staged, ...added])];
      const bad = findCommittedScreenshots(candidates);
      if (bad.length > 0) {
        findings.push(formatCommittedScreenshotsError(bad));
      }
    }
  }
  return findings;
}

export function evaluateScreenshotBanPayload(payload, cwd = process.cwd()) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return ["visual-audit: malformed PreToolUse payload; expected JSON object."];
  }
  const rawName = payload.tool_name ?? payload.toolCall?.name;
  const toolName = typeof rawName === "string" ? rawName.trim() : "";
  const command = payload?.tool_input?.command ?? payload?.toolCall?.args?.CommandLine;
  if (command === undefined) {
    if (!toolName || toolName === "Bash" || toolName === "PowerShell" || toolName === "run_command") {
      return ["visual-audit: missing command field in command-execution PreToolUse payload."];
    }
    return [];
  }
  if (typeof command !== "string") {
    return ["visual-audit: malformed command field in PreToolUse payload."];
  }
  if (!command) return [];
  return checkNoCommittedScreenshots(command, cwd);
}

function realModulePath(targetPath) {
  let out;
  try {
    out = realpathSync(targetPath);
  } catch {
    out = resolve(targetPath);
  }
  return process.platform === "win32" ? out.toLowerCase() : out;
}

function isMainModule() {
  return Boolean(process.argv[1]) && realModulePath(process.argv[1]) === realModulePath(fileURLToPath(import.meta.url));
}

if (isMainModule()) {
  try {
    const payload = JSON.parse(readFileSync(0, "utf8"));
    const payloadCwd = typeof payload?.cwd === "string" && payload.cwd.trim() ? payload.cwd.trim() : process.cwd();
    const findings = evaluateScreenshotBanPayload(payload, payloadCwd);
    if (findings.length > 0) {
      process.stderr.write(`${findings.join("\n")}\n`);
      process.exit(2);
    }
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    process.stderr.write(`visual-audit failed closed: ${printableText(msg, 160)}\n`);
    process.exit(2);
  }
}
