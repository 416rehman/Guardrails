// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// CLI flag runner and bounded stdin reader for .claude/hooks/structure-check.mjs.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";

const GIT_MAX_BUFFER_BYTES = 16 * 1024 * 1024;
const STDIN_IDLE_TIMEOUT_MS = 2000;

function printUsage(stream = process.stdout) {
  stream.write(
    [
      "Usage:",
      "  node .claude/hooks/structure-check.mjs [--cwd <dir>] [--file <path> | --files <a,b> | --base <ref> | --all]",
      "  node .claude/hooks/structure-check.mjs < hook-payload.json",
      "",
    ].join("\n"),
  );
}

function splitCsv(raw) {
  return raw
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean);
}

function parseCliArgs(argv) {
  const opts = {
    cwd: process.cwd(),
    base: "",
    all: false,
    help: false,
    files: [],
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "--all") {
      opts.all = true;
    } else if (arg === "--cwd" && i + 1 < argv.length) {
      i += 1;
      opts.cwd = resolve(argv[i]);
    } else if (arg.startsWith("--cwd=")) {
      opts.cwd = resolve(arg.slice("--cwd=".length));
    } else if (arg === "--base" && i + 1 < argv.length) {
      i += 1;
      opts.base = argv[i];
    } else if (arg.startsWith("--base=")) {
      opts.base = arg.slice("--base=".length);
    } else if (arg === "--file" && i + 1 < argv.length) {
      i += 1;
      if (argv[i]) opts.files.push(argv[i]);
    } else if (arg.startsWith("--file=")) {
      const val = arg.slice("--file=".length).trim();
      if (val) opts.files.push(val);
    } else if (arg === "--files" && i + 1 < argv.length) {
      i += 1;
      opts.files.push(...splitCsv(argv[i]));
    } else if (arg.startsWith("--files=")) {
      opts.files.push(...splitCsv(arg.slice("--files=".length)));
    } else if (!arg.startsWith("-")) {
      opts.files.push(arg);
    }
  }
  return opts;
}

function gitLsFiles(cwd) {
  const out = execFileSync("git", ["-C", cwd, "ls-files", "-z"], {
    encoding: "utf8",
    maxBuffer: GIT_MAX_BUFFER_BYTES,
  });
  return out.split("\0").filter(Boolean);
}

function gitBaseDiffFiles(cwd, base) {
  const files = [];
  for (const range of [`${base}...HEAD`, base]) {
    try {
      const diffOut = execFileSync("git", ["-C", cwd, "diff", "--name-only", "--diff-filter=ACMRTUXB", "-z", range], {
        encoding: "utf8",
        maxBuffer: GIT_MAX_BUFFER_BYTES,
      });
      files.push(...diffOut.split("\0").filter(Boolean));
      break;
    } catch {
      continue;
    }
  }
  try {
    const statusOut = execFileSync("git", ["-C", cwd, "status", "--porcelain=v1", "-z"], {
      encoding: "utf8",
      maxBuffer: GIT_MAX_BUFFER_BYTES,
    });
    const tokens = statusOut.split("\0");
    for (let i = 0; i < tokens.length; i += 1) {
      const rec = tokens[i];
      if (!rec || rec.length < 4) continue;
      const status = rec.slice(0, 2);
      const path = rec.slice(3);
      if (path) files.push(path);
      if (status[0] === "R" || status[0] === "C") {
        i += 1;
      }
    }
  } catch {
    // Best-effort status inclusion when invoked outside a worktree.
  }
  return files;
}

function collectCliFiles(opts) {
  const candidates = [...opts.files];
  if (opts.all) {
    candidates.push(...gitLsFiles(opts.cwd));
  } else if (opts.base) {
    candidates.push(...gitBaseDiffFiles(opts.cwd, opts.base));
  }

  const seen = new Set();
  const resolved = [];
  for (const entry of candidates) {
    const absPath = resolve(opts.cwd, entry);
    const key = process.platform === "win32" ? absPath.toLowerCase() : absPath;
    if (seen.has(key)) continue;
    seen.add(key);
    if (!existsSync(absPath)) continue;
    try {
      if (!statSync(absPath).isFile()) continue;
    } catch {
      continue;
    }
    resolved.push(absPath);
  }
  return resolved;
}

function runCliMode(argv, { checkStructureContent, normalizeRepoPath }) {
  const opts = parseCliArgs(argv);
  if (opts.help) {
    printUsage(process.stdout);
    process.exit(0);
  }

  let absFiles = [];
  try {
    absFiles = collectCliFiles(opts);
  } catch (error) {
    process.stderr.write(`structure-check skipped: ${error.message}\n`);
    process.exit(0);
  }

  const findings = [];
  for (const absPath of absFiles) {
    const relPath = normalizeRepoPath(absPath, opts.cwd);
    if (!relPath || relPath.startsWith("..")) continue;
    const content = readFileSync(absPath, "utf8");
    findings.push(...checkStructureContent(relPath, content, { isFullWrite: true, cwd: opts.cwd }));
  }

  if (findings.length > 0) {
    process.stderr.write(`${findings.join("\n")}\n`);
    process.exit(2);
  }
  process.stdout.write(`structure-check: ${absFiles.length} file(s) ok\n`);
  process.exit(0);
}

function runStdinMode(evaluateStructurePayload) {
  if (process.stdin.isTTY) {
    printUsage(process.stderr);
    process.exit(0);
  }

  const chunks = [];
  let finished = false;
  const finish = (rawText) => {
    if (finished) return;
    finished = true;
    clearTimeout(idleTimer);
    try {
      const payload = JSON.parse(rawText);
      const cwd = payload?.cwd ?? process.cwd();
      const findings = evaluateStructurePayload(payload, cwd);
      if (findings.length > 0) {
        process.stderr.write(`${findings.join("\n")}\n`);
        process.exit(2);
      }
      process.exit(0);
    } catch (error) {
      process.stderr.write(`structure-check skipped: ${error.message}\n`);
      process.exit(0);
    }
  };

  // Bound empty stdin wait so shell invocations without EOF fail open promptly.
  const idleTimer = setTimeout(() => {
    if (finished || chunks.length > 0) return;
    finished = true;
    try {
      process.stdin.pause();
      process.stdin.destroy();
    } catch {
      // Ignore cleanup errors on already closed streams.
    }
    process.stderr.write(
      "structure-check skipped: no hook JSON received on stdin (use --files, --base <ref>, or --all for CLI mode)\n",
    );
    process.exit(0);
  }, STDIN_IDLE_TIMEOUT_MS);

  process.stdin.on("data", (chunk) => {
    clearTimeout(idleTimer);
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk);
  });
  process.stdin.on("end", () => {
    finish(Buffer.concat(chunks).toString("utf8"));
  });
  process.stdin.on("error", (error) => {
    if (finished) return;
    finished = true;
    clearTimeout(idleTimer);
    process.stderr.write(`structure-check skipped: ${error.message}\n`);
    process.exit(0);
  });
}

export function runStructureCli({ argv, checkStructureContent, evaluateStructurePayload, normalizeRepoPath }) {
  if (argv.length > 0) {
    runCliMode(argv, { checkStructureContent, normalizeRepoPath });
    return;
  }
  runStdinMode(evaluateStructurePayload);
}
