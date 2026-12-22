// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { applyBuffaRedactions } from "./buffa-redact.mjs";

// Switch `kind` to "tag" once the first release tag exists (docs/design/23 line 52).
export const BREAKING_BASE = {
  kind: "branch",
  branch: "main",
  tagPattern: "v*",
};

const CODES = {
  toolInstall: "GRDR-GATE-0016",
  lint: "GRDR-GATE-0017",
  breakingBase: "GRDR-GATE-0018",
  breaking: "GRDR-GATE-0019",
  descriptorBuild: "GRDR-GATE-0020",
  generate: "GRDR-GATE-0021",
  drift: "GRDR-GATE-0022",
};

const PROTO_DIR_REL = "contracts/proto";
const BUF_GEN_REL = "contracts/proto/buf.gen.yaml";
const DESCRIPTOR_OUT_REL = "crates/grdr-proto/descriptors/proto.binpb";
const DESCRIPTOR_DIR_REL = "crates/grdr-proto/descriptors";
const KIT_SUBDIR = "grdr/kit";
const KIT_FILE_CONFIG = JSON.stringify({
  version: "v2",
  modules: [{ path: "." }],
  breaking: { use: ["FILE"] },
});
const INSTALL_TOOL_REL = ".github/actions/install-tool/install_tool.py";
const TOOLS_BIN_REL = "target/tools/bin";

export function runProtoGate(root = process.cwd(), deps = {}) {
  const io = deps.io ?? { stdout: console.log, stderr: console.error };
  const read = deps.readFileSync ?? readFileSync;
  const run = deps.run ?? runSyncDefault;
  const protoDir = resolve(root, PROTO_DIR_REL);
  const bufGenPath = resolve(root, BUF_GEN_REL);

  let genCfg;
  try {
    genCfg = parseBufGenConfig(read(bufGenPath, "utf8"));
  } catch (err) {
    return failGate(io, CODES.generate, `invalid ${BUF_GEN_REL}: ${err.message}`, `fix ${BUF_GEN_REL}`);
  }

  const toolsRes = ensurePinnedTools(root, ["buf", ...genCfg.toolNames], deps);
  if (!toolsRes.ok) {
    return failGate(io, toolsRes.code, toolsRes.message, toolsRes.fix);
  }
  const bufPath = toolsRes.tools.buf;
  const bufHint = isAbsolute(bufPath) ? bufPath : join(TOOLS_BIN_REL, "buf");

  const lintCode = runBufCommand(
    bufPath,
    ["lint"],
    { cwd: protoDir, env: toolsRes.toolEnv },
    CODES.lint,
    "buf lint failed in contracts/proto",
    `cd ${PROTO_DIR_REL} && ${bufHint} lint`,
    run,
    io,
  );
  if (lintCode !== 0) return lintCode;

  const baseTarget = resolveBreakingTarget(root, deps);
  if (!baseTarget.ok) {
    return failGate(io, baseTarget.code, baseTarget.message, baseTarget.fix);
  }
  const breakingCode = runBreakingStep(root, bufPath, baseTarget, deps, io);
  if (breakingCode !== 0) return breakingCode;

  const descriptorOut = resolve(root, DESCRIPTOR_OUT_REL);
  const buildCode = runBufCommand(
    bufPath,
    ["build", "--as-file-descriptor-set", "-o", descriptorOut],
    { cwd: protoDir, env: toolsRes.toolEnv },
    CODES.descriptorBuild,
    `failed to rebuild ${DESCRIPTOR_OUT_REL}`,
    `cd ${PROTO_DIR_REL} && ../../${TOOLS_BIN_REL}/buf build --as-file-descriptor-set -o ../../${DESCRIPTOR_OUT_REL}`,
    run,
    io,
  );
  if (buildCode !== 0) return buildCode;

  const genCode = runBufCommand(
    bufPath,
    ["generate"],
    { cwd: protoDir, env: toolsRes.toolEnv },
    CODES.generate,
    `buf generate failed for ${BUF_GEN_REL}`,
    `cd ${PROTO_DIR_REL} && ../../${TOOLS_BIN_REL}/buf generate`,
    run,
    io,
  );
  if (genCode !== 0) return genCode;

  if (genCfg.toolNames.includes("protoc-gen-buffa")) {
    try {
      applyBuffaRedactions(root, { ...deps, check: false });
    } catch (err) {
      return failGate(
        io,
        CODES.generate,
        `buffa-redact failed after buf generate: ${err.message}`,
        "run `node scripts/dev/buffa-redact.mjs`",
      );
    }
  }

  return checkGeneratedDrift(root, [...genCfg.outDirs, DESCRIPTOR_DIR_REL], deps, io);
}

export function parseBufGenConfig(text) {
  const plugins = [];
  let inPlugins = false;
  let current = null;

  for (const rawLine of text.split(/\r?\n/)) {
    const clean = stripYamlComment(rawLine).trimEnd();
    const trimmed = clean.trim();
    if (!trimmed) continue;

    if (/^[a-zA-Z0-9_-]+\s*:/.test(clean)) {
      if (current) {
        plugins.push(current);
        current = null;
      }
      inPlugins = clean.startsWith("plugins:");
      continue;
    }
    if (!inPlugins) continue;

    const itemMatch = trimmed.match(/^-\s+([a-zA-Z0-9_-]+)\s*:\s*(.*)$/);
    if (itemMatch) {
      if (current) plugins.push(current);
      current = {};
      current[itemMatch[1]] = unquoteYaml(itemMatch[2]);
      continue;
    }
    const propMatch = trimmed.match(/^([a-zA-Z0-9_-]+)\s*:\s*(.*)$/);
    if (propMatch && current) {
      current[propMatch[1]] = unquoteYaml(propMatch[2]);
    }
  }
  if (current) plugins.push(current);

  const toolNames = [];
  const outDirs = [];
  for (const entry of plugins) {
    if (entry.remote) {
      throw new Error(`remote plugins are forbidden in buf.gen.yaml (${entry.remote})`);
    }
    if (!entry.local) {
      throw new Error("every buf.gen.yaml plugin must specify a local binary");
    }
    if (!toolNames.includes(entry.local)) toolNames.push(entry.local);
    if (entry.out) {
      const normalized = posix.normalize(`${PROTO_DIR_REL}/${entry.out.replace(/^\/+|\/+$/g, "")}`);
      if (normalized === ".." || normalized.startsWith("../") || normalized.startsWith("/")) {
        throw new Error(`buf.gen.yaml output directory escapes repository root (${entry.out})`);
      }
      if (!outDirs.includes(normalized)) outDirs.push(normalized);
    }
  }
  return { plugins, toolNames, outDirs };
}

export function ensurePinnedTools(root, toolNames, deps = {}) {
  const exists = deps.existsSync ?? existsSync;
  const run = deps.run ?? runSyncDefault;
  const env = deps.env ?? process.env;
  const platform = deps.platform ?? process.platform;
  const toolEnv = buildToolEnv(root, env, platform);
  const toolsDir = resolve(root, TOOLS_BIN_REL);
  const resolved = {};
  let pythonBin = null;

  for (const name of toolNames) {
    const suffix = platform === "win32" && !name.toLowerCase().endsWith(".exe") ? ".exe" : "";
    const binPath = join(toolsDir, `${name}${suffix}`);
    if (exists(binPath)) {
      resolved[name] = binPath;
      continue;
    }
    pythonBin ??= findPython(run, toolEnv);
    if (!pythonBin) {
      return {
        ok: false,
        code: CODES.toolInstall,
        message: `missing pinned tool '${name}' in ${TOOLS_BIN_REL} and no Python 3.11+ interpreter with tomllib was found to run ${INSTALL_TOOL_REL}`,
        fix: `python -I ${INSTALL_TOOL_REL} ${name} --dest ${TOOLS_BIN_REL}`,
      };
    }
    const installRes = run(
      pythonBin,
      ["-I", INSTALL_TOOL_REL, name, "--dest", TOOLS_BIN_REL],
      { cwd: root, env: toolEnv },
    );
    if (installRes.status !== 0 || !exists(binPath)) {
      const detail = (installRes.stderr || installRes.stdout || installRes.error?.message || "").trim();
      return {
        ok: false,
        code: CODES.toolInstall,
        message: `failed to install pinned tool '${name}' via ${INSTALL_TOOL_REL}: ${detail}`,
        fix: `${pythonBin} -I ${INSTALL_TOOL_REL} ${name} --dest ${TOOLS_BIN_REL}`,
      };
    }
    resolved[name] = binPath;
  }
  return { ok: true, tools: resolved, toolEnv };
}

export function resolveBreakingTarget(root, deps = {}) {
  const run = deps.run ?? runSyncDefault;
  const env = deps.env ?? process.env;
  const baseCfg = deps.breakingBase ?? BREAKING_BASE;

  if (baseCfg.kind === "tag") {
    const tagRes = run(
      "git",
      ["describe", "--tags", "--abbrev=0", "--match", baseCfg.tagPattern],
      { cwd: root },
    );
    if (tagRes.status === 0 && tagRes.stdout.trim()) {
      const tag = tagRes.stdout.trim();
      return { ok: true, label: tag, commit: gitRefCommit(run, root, tag) };
    }
    return {
      ok: false,
      code: CODES.breakingBase,
      message: `no release tag matching '${baseCfg.tagPattern}' found for breaking comparison`,
      fix: "git fetch --tags",
    };
  }

  const eventName = env.GITHUB_EVENT_NAME || "";
  const gitRef = env.GITHUB_REF || "";
  const isPushMain = eventName === "push" && (gitRef === `refs/heads/${baseCfg.branch}` || env.GITHUB_REF_NAME === baseCfg.branch);
  if (isPushMain) {
    const parent = gitRefCommit(run, root, "HEAD^1");
    if (!parent) return { ok: true, label: null, commit: null };
    return { ok: true, label: "HEAD^1", commit: parent };
  }

  const branchName = env.GITHUB_BASE_REF || env.BASE_REF || baseCfg.branch;
  const candidates = [`refs/remotes/origin/${branchName}`, `refs/heads/${branchName}`, branchName];
  for (const ref of candidates) {
    const targetCommit = gitRefCommit(run, root, ref);
    if (!targetCommit) continue;
    const mb = run("git", ["merge-base", "HEAD", targetCommit], { cwd: root });
    if (mb.status === 0 && mb.stdout.trim()) {
      return { ok: true, label: `${ref} (${mb.stdout.trim().slice(0, 12)})`, commit: mb.stdout.trim() };
    }
  }
  return {
    ok: false,
    code: CODES.breakingBase,
    message: `cannot resolve breaking comparison base branch '${branchName}'`,
    fix: `git fetch --no-tags origin ${branchName}`,
  };
}

export function checkGeneratedDrift(root, watchedPaths, deps = {}, io = { stdout: console.log, stderr: console.error }) {
  const run = deps.run ?? runSyncDefault;
  const diffRes = run("git", ["diff", "--exit-code", "--name-only", "--", ...watchedPaths], { cwd: root });
  const untrackedRes = run(
    "git",
    ["ls-files", "--others", "--exclude-standard", "--", ...watchedPaths],
    { cwd: root },
  );
  if (untrackedRes.status !== 0) {
    return failGate(io, CODES.drift, `git ls-files failed: ${(untrackedRes.stderr || "").trim()}`, "git status");
  }
  const changed = diffRes.status === 0 ? [] : collectLines(diffRes);
  const untracked = collectLines(untrackedRes);
  const dirty = [...new Set([...changed, ...untracked])].sort();
  if (dirty.length === 0 && diffRes.status === 0) return 0;

  for (const file of dirty) io.stderr(`  drifted: ${file}`);
  const summary = dirty.length > 0 ? dirty.join(", ") : `git diff exited ${diffRes.status}`;
  return failGate(
    io,
    CODES.drift,
    `generated protobuf artifacts drifted from sources (${summary})`,
    "run `node scripts/dev/proto-gate.mjs` and commit the updated files under contracts/proto/gen/, crates/grdr-proto/src/gen/, and crates/grdr-proto/descriptors/",
  );
}

function failGate(io, code, message, fix) {
  io.stderr(`${code}: ${message}`);
  if (fix) io.stderr(`fix: ${fix}`);
  return 1;
}

function runBufCommand(bufPath, args, opts, code, message, fix, run, io) {
  const res = run(bufPath, args, opts);
  if (res.status === 0) return 0;
  for (const line of collectLines(res)) io.stderr(`  ${line}`);
  return failGate(io, code, message, fix);
}

function unquoteYaml(raw) {
  const s = raw.trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

function stripYamlComment(line) {
  let quote = "";
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (ch === quote && line[i - 1] !== "\\") quote = "";
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === "#" && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function buildToolEnv(root, env, platform = process.platform) {
  const next = { ...env };
  const toolsBin = resolve(root, TOOLS_BIN_REL);
  const sep = platform === "win32" ? ";" : ":";
  const pathParts = [toolsBin];
  if (platform === "win32") {
    const gitUsrBin = "C:\\Program Files\\Git\\usr\\bin";
    if (existsSync(gitUsrBin)) pathParts.push(gitUsrBin);
  }
  if (next.PATH) pathParts.push(next.PATH);
  next.PATH = pathParts.join(sep);
  return next;
}

function findPython(execSyncFn, env) {
  for (const bin of ["python3", "python"]) {
    const res = execSyncFn(bin, ["-I", "-c", "import tomllib"], { env, encoding: "utf8" });
    if (res.status === 0) return bin;
  }
  return null;
}

function runSyncDefault(cmd, args, opts = {}) {
  return spawnSync(cmd, args, {
    cwd: opts.cwd,
    env: opts.env,
    input: opts.input,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
}

function gitRefCommit(run, root, ref) {
  const res = run("git", ["rev-parse", "--verify", "--quiet", `${ref}^{commit}`], { cwd: root });
  if (res.status !== 0) return null;
  return res.stdout.trim() || null;
}

function isBreakingLabelActive(env) {
  return (
    env.CI === "true" &&
    (env.GITHUB_EVENT_NAME === "pull_request" || env.GITHUB_EVENT_NAME === "push") &&
    env.GRDR_PROTO_BREAKING_LABEL === "true"
  );
}

function buildBaseDescriptor(root, bufPath, commit, tmpDir, deps) {
  const execFn = deps.execFileSync ?? execFileSync;
  const run = deps.run ?? runSyncDefault;
  const lsTree = run("git", ["ls-tree", "-r", "--name-only", commit, "--", PROTO_DIR_REL], { cwd: root });
  if (lsTree.status !== 0 || !lsTree.stdout.trim()) {
    return { empty: true };
  }
  const hasKit = run(
    "git",
    ["ls-tree", "-r", "--name-only", commit, "--", `${PROTO_DIR_REL}/${KIT_SUBDIR}`],
    { cwd: root },
  );
  const paths = lsTree.stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((p) => p.endsWith(".proto") || p.endsWith("buf.yaml") || p.endsWith("buf.lock"));
  if (!paths.some((p) => p.endsWith(".proto"))) {
    return { empty: true };
  }

  // Extract via git archive pipe to keep the base tree completely outside the workspace.
  const tarBuf = execFn("git", ["archive", "--format=tar", commit, "--", ...paths], {
    cwd: root,
    maxBuffer: 32 * 1024 * 1024,
  });
  const tarRes = run("tar", ["-xf", "-"], {
    cwd: tmpDir,
    input: tarBuf,
  });
  if (tarRes.status !== 0) {
    throw new Error(`tar extract failed: ${(tarRes.stderr || "").trim()}`);
  }
  const binPath = join(tmpDir, "base.binpb");
  const baseProtoDir = join(tmpDir, PROTO_DIR_REL);
  const buildRes = run(bufPath, ["build", "--as-file-descriptor-set", "-o", binPath], { cwd: baseProtoDir });
  if (buildRes.status !== 0) {
    throw new Error(`buf build on base ${commit} failed: ${(buildRes.stderr || buildRes.stdout || "").trim()}`);
  }
  return {
    empty: false,
    binPath,
    hasKit: hasKit.status === 0 && Boolean(hasKit.stdout.trim()),
  };
}

function collectLines(res) {
  return `${res.stdout || ""}\n${res.stderr || ""}`
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
}

function runBreakingStep(root, bufPath, baseTarget, deps, io) {
  if (!baseTarget.commit) return 0;
  const run = deps.run ?? runSyncDefault;
  const env = deps.env ?? process.env;
  const protoDir = resolve(root, PROTO_DIR_REL);
  const tmpDir = (deps.mkdtempSync ?? mkdtempSync)(join((deps.tmpdir ?? tmpdir)(), "grdr-proto-base-"));
  const lines = [];
  try {
    let baseInfo;
    try {
      baseInfo = buildBaseDescriptor(root, bufPath, baseTarget.commit, tmpDir, deps);
    } catch (err) {
      return failGate(io, CODES.breakingBase, err.message, "ensure git and tar are installed and fetch base commit history");
    }
    if (!baseInfo.empty) {
      const wireRes = run(bufPath, ["breaking", "--against", baseInfo.binPath], { cwd: protoDir });
      if (wireRes.status !== 0) lines.push(...collectLines(wireRes));

      if (baseInfo.hasKit && existsSync(join(protoDir, KIT_SUBDIR))) {
        const kitRes = run(
          bufPath,
          ["breaking", "--config", KIT_FILE_CONFIG, "--against", baseInfo.binPath, "--path", KIT_SUBDIR],
          { cwd: protoDir },
        );
        if (kitRes.status !== 0) lines.push(...collectLines(kitRes));
      }
    }
  } finally {
    (deps.rmSync ?? rmSync)(tmpDir, { recursive: true, force: true });
  }

  if (lines.length === 0) return 0;
  if (isBreakingLabelActive(env)) {
    for (const line of lines) {
      io.stderr(`::warning::contract:breaking label active (against ${baseTarget.label}): ${line}`);
    }
    return 0;
  }
  for (const line of lines) io.stderr(`  ${line}`);
  return failGate(
    io,
    CODES.breaking,
    `breaking protobuf contract change(s) against ${baseTarget.label}. Before the first release, deliberate breaking changes require the \`contract:breaking\` PR label in CI; locally this gate fails on any break.`,
    "restore compatibility or add the `contract:breaking` label to the PR when intentionally breaking pre-release contracts",
  );
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  process.exitCode = runProtoGate(process.cwd());
}
