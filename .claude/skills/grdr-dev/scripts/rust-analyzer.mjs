#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Starts rust-analyzer for the toolchain rust-toolchain.toml pins, adding the rustup component
// first when that toolchain lacks it, so the LSP works on a fresh checkout. Stdout belongs to the
// language server protocol, so rustup output goes to stderr.
import { spawn, spawnSync } from "node:child_process";

const cwd = process.env.CLAUDE_PROJECT_DIR || process.cwd();

function rustup(args, stdio) {
  return spawnSync("rustup", args, { cwd, stdio, encoding: "utf8" });
}

function analyzerPath() {
  const found = rustup(["which", "rust-analyzer"], ["ignore", "pipe", "pipe"]);
  return found.status === 0 ? found.stdout.trim() : "";
}

let path = analyzerPath();
if (!path) {
  process.stderr.write("grdr-dev: adding the rust-analyzer component to the pinned toolchain\n");
  rustup(["component", "add", "rust-analyzer"], ["ignore", 2, 2]);
  path = analyzerPath();
}
if (!path) {
  process.stderr.write("grdr-dev: rust-analyzer is unavailable; run `rustup component add rust-analyzer` in the repository root.\n");
  process.exit(1);
}

const child = spawn(path, process.argv.slice(2), { cwd, stdio: "inherit" });
child.on("error", (error) => {
  process.stderr.write(`grdr-dev: cannot start rust-analyzer (${error.message})\n`);
  process.exitCode = 1;
});
child.on("exit", (code, signal) => {
  process.exitCode = code ?? (signal ? 1 : 0);
});
