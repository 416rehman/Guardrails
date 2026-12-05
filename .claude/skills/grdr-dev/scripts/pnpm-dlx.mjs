#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Starts a pinned npm tool through `pnpm dlx` with stdio passed through, for the plugin's language
// and MCP servers.
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";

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

const [command, ...prefix] = pnpmCommand();
const child = spawn(command, [...prefix, "--reporter=silent", "dlx", ...process.argv.slice(2)], { stdio: "inherit" });

child.on("error", (error) => {
  process.stderr.write(`grdr-dev: cannot start pnpm (${error.message}); install pnpm and retry.\n`);
  process.exitCode = 1;
});
child.on("exit", (code, signal) => {
  process.exitCode = code ?? (signal ? 1 : 0);
});
