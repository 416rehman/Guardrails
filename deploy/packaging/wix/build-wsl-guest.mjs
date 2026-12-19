#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Build the Linux WSL2 guest helper for each target in grdr-services.json and stage it as
// <out-dir>/<target>/<package>, the layout Package.wxs reads.

import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..", "..", "..");
const DEFAULT_SERVICES = join(ROOT, "deploy", "packaging", "windows", "grdr-services.json");
const MAX_CARGO_OUTPUT_BYTES = 256 * 1024 * 1024;

function readGuestDeclaration(servicesPath) {
  const guest = JSON.parse(readFileSync(servicesPath, "utf8")).wsl_guest;
  const targets = guest?.targets;
  if (!guest?.package || !targets || Object.keys(targets).length === 0) {
    throw new Error("grdr-services.json must define wsl_guest.package and wsl_guest.targets");
  }
  return { packageName: guest.package, targets };
}

function selectTargets(declared, platforms) {
  if (platforms.length === 0) {
    return Object.values(declared);
  }
  return platforms.map((platform) => {
    if (!Object.hasOwn(declared, platform)) {
      throw new Error(`wsl_guest.targets has no entry for platform \`${platform}\``);
    }
    return declared[platform];
  });
}

function linkerEnvName(target) {
  return `CARGO_TARGET_${target.toUpperCase().replace(/-/g, "_")}_LINKER`;
}

function cargoEnv(target) {
  const env = { ...process.env };
  const linkerVar = linkerEnvName(target);
  if (process.platform !== "linux" && !env[linkerVar]) {
    env[linkerVar] = "rust-lld";
  }
  return env;
}

function builtExecutable(cargoStdout, packageName) {
  for (const line of cargoStdout.split(/\r?\n/)) {
    if (!line.startsWith("{")) continue;
    const message = JSON.parse(line);
    if (
      message.reason === "compiler-artifact" &&
      message.target?.name === packageName &&
      message.executable
    ) {
      return message.executable;
    }
  }
  throw new Error(`cargo did not report an executable for ${packageName}`);
}

function buildTarget(packageName, target) {
  const run = spawnSync(
    "cargo",
    ["build", "--release", "--locked", "-p", packageName, "--target", target, "--message-format=json"],
    {
      cwd: ROOT,
      env: cargoEnv(target),
      encoding: "utf8",
      maxBuffer: MAX_CARGO_OUTPUT_BYTES,
      stdio: ["ignore", "pipe", "inherit"],
    }
  );
  if (run.error) throw run.error;
  if (run.status !== 0) {
    throw new Error(`cargo build of ${packageName} for ${target} failed (exit ${run.status})`);
  }
  return builtExecutable(run.stdout, packageName);
}

export function buildWslGuests(servicesPath, outDir, platforms) {
  const { packageName, targets } = readGuestDeclaration(servicesPath);
  const staged = [];
  for (const target of selectTargets(targets, platforms)) {
    const executable = buildTarget(packageName, target);
    const destDir = join(outDir, target);
    mkdirSync(destDir, { recursive: true });
    const dest = join(destDir, packageName);
    copyFileSync(executable, dest);
    staged.push(dest);
  }
  return staged;
}

function parseCliArgs(argv) {
  let services = DEFAULT_SERVICES;
  let outDir = null;
  const platforms = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const value = argv[i + 1];
    if (!["--services", "--out-dir", "--platform"].includes(arg)) {
      throw new Error(`unknown argument: ${arg}`);
    }
    if (value === undefined) {
      throw new Error(`missing value for ${arg}`);
    }
    i += 1;
    if (arg === "--services") services = resolve(value);
    else if (arg === "--out-dir") outDir = resolve(value);
    else platforms.push(value);
  }
  if (!outDir) {
    throw new Error("--out-dir is required");
  }
  return { services, outDir, platforms };
}

if (resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1] ?? "")) {
  try {
    const { services, outDir, platforms } = parseCliArgs(process.argv.slice(2));
    for (const file of buildWslGuests(services, outDir, platforms)) {
      console.log(file);
    }
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  }
}
