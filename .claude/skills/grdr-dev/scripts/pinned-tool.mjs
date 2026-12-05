#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Starts a language or MCP server from the plugin's own package.json and pnpm-lock.yaml, so every
// transitive dependency is pinned by integrity hash. The first start installs them with
// `pnpm install --frozen-lockfile` into a folder named after the lockfile's hash; later starts
// reuse it with no network. Stdout belongs to the server's protocol, so install output goes to
// stderr. The hoisted layout has no links, so the finished folder can be moved into place.
// Usage: pinned-tool.mjs <package> [server arguments...]
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const PLUGIN_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const MANIFESTS = ["package.json", "pnpm-lock.yaml"];

// On Windows pnpm is usually a .cmd shim, and cmd.exe stops searching PATH at a malformed entry,
// so run the shim's own pnpm.cjs with this node, or pnpm.exe, before falling back to cmd.exe.
function pnpmCommand() {
  if (process.platform !== "win32") return ["pnpm"];
  for (const entry of (process.env.PATH ?? "").split(";")) {
    const dir = entry.replace(/"/g, "").trim();
    if (!dir) continue;
    if (existsSync(join(dir, "pnpm.exe"))) return [join(dir, "pnpm.exe")];
    const script = join(dir, "node_modules", "pnpm", "bin", "pnpm.cjs");
    if (existsSync(join(dir, "pnpm.cmd")) && existsSync(script)) return [process.execPath, script];
  }
  return [process.env.ComSpec ?? "cmd.exe", "/d", "/c", "pnpm"];
}

function fail(message) {
  process.stderr.write(`grdr-dev: ${message}\n`);
  process.exit(1);
}

function installDir() {
  const lock = readFileSync(join(PLUGIN_ROOT, "pnpm-lock.yaml"));
  const key = createHash("sha256").update(lock).digest("hex").slice(0, 16);
  const cache = process.env.CLAUDE_PLUGIN_DATA || join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "grdr-dev");
  const target = join(cache, `tools-${key}`);
  if (existsSync(join(target, "node_modules"))) return target;
  const staging = `${target}.${process.pid}`;
  rmSync(staging, { recursive: true, force: true });
  mkdirSync(staging, { recursive: true });
  for (const file of MANIFESTS) copyFileSync(join(PLUGIN_ROOT, file), join(staging, file));
  const [command, ...prefix] = pnpmCommand();
  const args = [...prefix, "install", "--frozen-lockfile", "--ignore-scripts", "--prod", "--node-linker=hoisted", "--reporter=append-only"];
  const result = spawnSync(command, args, { cwd: staging, stdio: ["ignore", 2, 2] });
  if (result.status !== 0) {
    rmSync(staging, { recursive: true, force: true });
    fail(`pnpm install --frozen-lockfile failed in ${staging}${result.error ? ` (${result.error.message})` : ""}; install pnpm and retry.`);
  }
  try {
    renameSync(staging, target);
  } catch {
    rmSync(staging, { recursive: true, force: true });
    if (!existsSync(join(target, "node_modules"))) fail(`cannot move the tool install into ${target}`);
  }
  return target;
}

function binScript(root, pkg) {
  const manifestPath = join(root, "node_modules", ...pkg.split("/"), "package.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const bins = typeof manifest.bin === "string" ? { [pkg.split("/").pop()]: manifest.bin } : (manifest.bin ?? {});
  const entries = Object.entries(bins);
  const chosen = entries.length === 1 ? entries[0] : entries.find(([name]) => name === pkg.split("/").pop());
  if (!chosen) fail(`${pkg} has no single command to start`);
  return join(dirname(manifestPath), chosen[1]);
}

const [pkg, ...serverArgs] = process.argv.slice(2);
if (!pkg) fail("usage: pinned-tool.mjs <package> [arguments...]");
const declared = JSON.parse(readFileSync(join(PLUGIN_ROOT, "package.json"), "utf8")).dependencies ?? {};
if (!(pkg in declared)) fail(`${pkg} is not pinned in ${join(PLUGIN_ROOT, "package.json")}`);

const child = spawn(process.execPath, [binScript(installDir(), pkg), ...serverArgs], { stdio: "inherit" });
child.on("error", (error) => fail(`cannot start ${pkg} (${error.message})`));
child.on("exit", (code, signal) => {
  process.exitCode = code ?? (signal ? 1 : 0);
});
