// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// At the end of a turn that changed files, asks the agent to propose AGENTS.md updates while the
// context is fresh. It asks again only after enough new files changed, up to a per-session cap, so
// a long session is asked near its end too. Registered for Claude Code (Stop), Codex (Stop),
// Gemini CLI (AfterAgent) and Antigravity (Stop); context-suggest.json holds each dialect and the
// limits. Fails open.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const CONFIG_PATH = join(dirname(fileURLToPath(import.meta.url)), "context-suggest.json");
const NO_REPLY = "{}";

export function loadConfig(text = readFileSync(CONFIG_PATH, "utf8")) {
  return JSON.parse(text);
}

function git(args, cwd) {
  try {
    return execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 5000 });
  } catch {
    return "";
  }
}

function modifiedSince(root, path, sinceMs) {
  try {
    return statSync(resolve(root, path)).mtimeMs >= sinceMs;
  } catch {
    return false;
  }
}

// Files this session changed: uncommitted edits plus commits. With a session start time, files
// already dirty before the session and older commits on the branch do not count.
export function changedFiles(root, baseRef, sinceMs) {
  const files = new Set();
  for (const line of git(["status", "--porcelain", "--untracked-files=all"], root).split(/\r?\n/)) {
    const path = line.slice(3).split(" -> ").pop()?.trim().replace(/^"|"$/g, "");
    if (path && (!sinceMs || modifiedSince(root, path, sinceMs))) files.add(path);
  }
  const range = sinceMs
    ? ["log", `--since=@${Math.floor(sinceMs / 1000)}`, "--name-only", "--format=", "HEAD"]
    : ["diff", "--name-only", `${git(["merge-base", baseRef, "HEAD"], root).trim() || "HEAD"}..HEAD`];
  for (const line of git(range, root).split(/\r?\n/)) {
    if (line.trim()) files.add(line.trim());
  }
  return [...files].sort();
}

export function sessionStartMs(input) {
  try {
    return typeof input?.transcript_path === "string" ? statSync(input.transcript_path).birthtimeMs || undefined : undefined;
  } catch {
    return undefined;
  }
}

export function nearestAgentsFiles(files, root) {
  const found = new Set();
  for (const file of files) {
    let dir = posix.dirname(file);
    while (dir !== "." && !existsSync(resolve(root, dir, "AGENTS.md"))) dir = posix.dirname(dir);
    found.add(dir === "." ? "AGENTS.md" : `${dir}/AGENTS.md`);
  }
  return [...found].sort();
}

function markerPath(dialectName, sessionId) {
  return join(tmpdir(), "grdr-context-suggest", `${dialectName}-${String(sessionId).replace(/[^A-Za-z0-9_-]/g, "_")}`);
}

function readAsked(marker) {
  try {
    const state = JSON.parse(readFileSync(marker, "utf8"));
    return { asks: Number(state.asks) || 0, files: Array.isArray(state.files) ? state.files : [] };
  } catch {
    return { asks: 0, files: [] };
  }
}

function isSkipped(config, env) {
  if (env[config.optOutEnv] === "0") return true;
  return Object.entries(config.skipWhenEnv ?? {}).some(([name, pattern]) => typeof env[name] === "string" && new RegExp(pattern).test(env[name]));
}

export function replyFor(dialect, message) {
  switch (dialect.reply) {
    case "additionalContext":
      return { hookSpecificOutput: { hookEventName: "Stop", additionalContext: message } };
    case "block":
      return { decision: "block", reason: message };
    case "deny":
      return { decision: "deny", reason: message };
    case "continue":
      return { decision: "continue", reason: message };
    default:
      return {};
  }
}

export function suggest(input, dialectName, { config = loadConfig(), env = process.env, files } = {}) {
  const dialect = config.dialects[dialectName];
  if (!dialect || input?.[dialect.continuingField] || isSkipped(config, env)) return {};
  const sessionId = input?.[dialect.sessionField];
  if (!sessionId) return {};
  const marker = markerPath(dialectName, sessionId);
  const asked = readAsked(marker);
  if (asked.asks >= config.maxAsksPerSession) return {};
  const cwd = typeof input.cwd === "string" && input.cwd ? input.cwd : process.cwd();
  const root = git(["rev-parse", "--show-toplevel"], cwd).trim();
  if (!root) return {};
  const changed = files ?? changedFiles(root, config.baseRef, sessionStartMs(input));
  const seen = new Set(asked.files);
  const fresh = changed.filter((file) => !seen.has(file));
  const needed = asked.asks === 0 ? config.minChangedFiles : config.rearmAfterNewFiles;
  if (fresh.length < needed) return {};
  mkdirSync(dirname(marker), { recursive: true });
  writeFileSync(marker, JSON.stringify({ asks: asked.asks + 1, files: [...seen, ...fresh] }));
  const targets = nearestAgentsFiles(fresh, root);
  const listed = targets.slice(0, config.maxListedFiles).join(", ");
  const more = targets.length > config.maxListedFiles ? ` and ${targets.length - config.maxListedFiles} more` : "";
  return replyFor(dialect, config.message.replace("{files}", `${listed}${more}`));
}

// Exported so a launcher that finds this file from the git root (Codex) can run it.
export function main(dialectName = "claude") {
  let reply = {};
  try {
    reply = suggest(JSON.parse(readFileSync(0, "utf8") || "{}"), dialectName);
  } catch {
    reply = {};
  }
  process.stdout.write(Object.keys(reply).length > 0 ? JSON.stringify(reply) : NO_REPLY);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const flag = process.argv.indexOf("--dialect");
  main(flag !== -1 ? process.argv[flag + 1] : "claude");
}
