// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Claude Code reads a folder AGENTS.md only through a sibling CLAUDE.md that imports it, and Codex,
// Gemini CLI and Antigravity read skills only from .agents/skills: keep both in step with the tree.

import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join, posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { compileGlob } from "../glob-match.mjs";

export const IMPORT_ONLY = "@AGENTS.md\n";
const SKILLS_SOURCE = ".claude/skills";
const SKILLS_LINK = ".agents/skills";
const SKILL_FILE_RE = /^\.claude\/skills\/[^/]+\/SKILL\.md$/;

// The commit gate and the dev-meta push check hold every folder CLAUDE.md to the single import, so
// none can carry rules of its own.
export function isFolderClaudeFile(relPath) {
  return posix.basename(relPath) === "CLAUDE.md" && posix.dirname(relPath) !== ".";
}

export function isImportOnly(text) {
  return String(text).replace(/\r\n/g, "\n") === IMPORT_ONLY;
}

export function listRepoFiles(root) {
  const out = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
    cwd: root,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  return out.split("\0").filter((f) => f && existsSync(resolve(root, f)));
}

export function skillPaths(skillText) {
  const front = /^---\r?\n([\s\S]*?)\r?\n---/.exec(skillText)?.[1];
  if (!front) return [];
  const lines = front.split(/\r?\n/);
  const start = lines.findIndex((line) => /^paths\s*:/.test(line));
  if (start === -1) return [];
  const unquote = (s) => s.trim().replace(/^["']|["']$/g, "");
  const inline = lines[start].replace(/^paths\s*:/, "").trim();
  if (inline) return inline.replace(/^\[|\]$/g, "").split(",").map(unquote).filter(Boolean);
  const globs = [];
  for (const line of lines.slice(start + 1)) {
    const item = /^\s+-\s+(.+)$/.exec(line);
    if (!item) break;
    globs.push(unquote(item[1]));
  }
  return globs;
}

export function missingImports(files) {
  const fileSet = new Set(files);
  return files
    .filter((f) => posix.basename(f) === "AGENTS.md" && posix.dirname(f) !== ".")
    .map((f) => `${posix.dirname(f)}/CLAUDE.md`)
    .filter((sibling) => !fileSet.has(sibling));
}

export function contextFindings(files, readText) {
  const fileSet = new Set(files);
  const findings = missingImports(files).map((rel) => `${rel} is missing: Claude Code reads the AGENTS.md beside it only through it`);
  for (const file of files.filter(isFolderClaudeFile)) {
    const dir = posix.dirname(file);
    if (!isImportOnly(readText(file))) {
      findings.push(`${file} must hold only "@AGENTS.md": write the rules in ${dir}/AGENTS.md`);
    }
    if (!fileSet.has(`${dir}/AGENTS.md`)) findings.push(`${file} imports ${dir}/AGENTS.md, which does not exist`);
  }
  for (const file of files.filter((f) => SKILL_FILE_RE.test(f))) {
    for (const glob of skillPaths(readText(file))) {
      const matcher = compileGlob(glob);
      if (!files.some((f) => matcher.test(f))) findings.push(`${file}: paths glob "${glob}" matches no file`);
    }
  }
  return findings;
}

function pathExists(path) {
  try {
    lstatSync(path);
    return true;
  } catch {
    return false;
  }
}

export function linkAgentSkills(root) {
  const link = resolve(root, SKILLS_LINK);
  const target = resolve(root, SKILLS_SOURCE);
  if (!existsSync(target)) return "no .claude/skills";
  if (pathExists(link)) {
    return existsSync(link) && realpathSync(link) === realpathSync(target)
      ? "linked"
      : `${SKILLS_LINK} exists and is not a link to ${SKILLS_SOURCE}`;
  }
  mkdirSync(dirname(link), { recursive: true });
  if (process.platform === "win32") symlinkSync(target, link, "junction");
  else symlinkSync(join("..", SKILLS_SOURCE), link, "dir");
  return "created";
}

export function writeContext(root) {
  const created = missingImports(listRepoFiles(root));
  for (const rel of created) writeFileSync(resolve(root, rel), IMPORT_ONLY, "utf8");
  return { created, skills: linkAgentSkills(root) };
}

export function checkContext(root) {
  return contextFindings(listRepoFiles(root), (rel) => readFileSync(resolve(root, rel), "utf8"));
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const [mode = "check", ...rest] = process.argv.slice(2);
  const cwdIdx = rest.indexOf("--cwd");
  const root = resolve(cwdIdx !== -1 && rest[cwdIdx + 1] ? rest[cwdIdx + 1] : process.cwd());
  if (mode === "write") {
    const { created, skills } = writeContext(root);
    for (const rel of created) console.log(`created ${rel}`);
    console.log(`${SKILLS_LINK}: ${skills}`);
  } else if (mode === "check") {
    const findings = checkContext(root);
    for (const finding of findings) console.error(`agent-context: ${finding}`);
    if (findings.length > 0) console.error("Fix with: node scripts/dev/agent-context.mjs write");
    process.exitCode = findings.length > 0 ? 1 : 0;
  } else {
    console.error("Usage: agent-context.mjs <check|write> [--cwd <repo>]");
    process.exitCode = 2;
  }
}
