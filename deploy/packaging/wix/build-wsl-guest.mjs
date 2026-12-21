#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Build or verify the Linux WSL2 guest helper for targets in grdr-services.json, staged as
// <out-dir>/<target>/<package> with a matching <package>.sha256 digest file.

import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  isInsideDir,
  selectWslGuestTarget,
  validateWslGuestDecl,
} from "./validate-wix-decl.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..", "..", "..");
const DEFAULT_SERVICES = join(ROOT, "deploy", "packaging", "windows", "grdr-services.json.in");
const MAX_CARGO_OUTPUT_BYTES = 256 * 1024 * 1024;
const ELF_HEADER_BYTES = 64;
const ELF_CLASS_64 = 2;
const ELF_DATA_LSB = 1;
const ELF_MACHINE_BY_ARCH = new Map([
  ["x86_64", 62],
  ["aarch64", 183],
]);
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

function readGuestDeclaration(servicesPath) {
  const decl = JSON.parse(readFileSync(servicesPath, "utf8"));
  return validateWslGuestDecl(decl);
}

function selectTargets(guestDecl, platforms) {
  if (platforms.length === 0) {
    return Object.values(guestDecl.targets);
  }
  return platforms.map((platform) => selectWslGuestTarget(guestDecl, platform));
}

function expectedElfMachine(target) {
  const arch = target.split("-", 1)[0];
  const machine = ELF_MACHINE_BY_ARCH.get(arch);
  if (machine === undefined) {
    throw new Error(`no ELF e_machine mapping for target \`${target}\``);
  }
  return machine;
}

export function validateElf64ForTarget(filePath, target) {
  const expectedMachine = expectedElfMachine(target);
  const header = Buffer.alloc(ELF_HEADER_BYTES);
  const fd = openSync(filePath, "r");
  let bytesRead = 0;
  try {
    bytesRead = readSync(fd, header, 0, ELF_HEADER_BYTES, 0);
  } finally {
    closeSync(fd);
  }
  if (
    bytesRead < ELF_HEADER_BYTES ||
    header[0] !== 0x7f ||
    header[1] !== 0x45 ||
    header[2] !== 0x4c ||
    header[3] !== 0x46
  ) {
    throw new Error(`${filePath} is not a valid ELF64 binary`);
  }
  if (header[4] !== ELF_CLASS_64 || header[5] !== ELF_DATA_LSB) {
    throw new Error(`${filePath} must be little-endian ELF64 for ${target}`);
  }
  const actualMachine = header.readUInt16LE(18);
  if (actualMachine !== expectedMachine) {
    throw new Error(
      `${filePath} has ELF e_machine ${actualMachine}, expected ${expectedMachine} for ${target}`
    );
  }
}

function sha256File(filePath) {
  return createHash("sha256").update(readFileSync(filePath)).digest("hex");
}

function writeFileAtomically(dest, content, mode) {
  const tmp = join(dirname(dest), `.${process.pid}.${randomBytes(6).toString("hex")}.tmp`);
  try {
    writeFileSync(tmp, content);
    if (mode !== undefined) chmodSync(tmp, mode);
    renameSync(tmp, dest);
  } catch (err) {
    try {
      unlinkSync(tmp);
    } catch {}
    throw err;
  }
}

function assertRegularFile(filePath, label) {
  const stat = lstatSync(filePath);
  if (!stat.isFile()) {
    throw new Error(`${label} must be a regular file: ${filePath}`);
  }
}

function stagePaths(outDir, target, packageName) {
  const destDir = join(outDir, target);
  const dest = join(destDir, packageName);
  const digestPath = `${dest}.sha256`;
  if (!isInsideDir(outDir, destDir) || !isInsideDir(destDir, dest) || !isInsideDir(destDir, digestPath)) {
    throw new Error(`staged path escapes output directory for ${target}/${packageName}`);
  }
  return { destDir, dest, digestPath };
}

function parseDigestFile(digestPath, expectedName) {
  const raw = readFileSync(digestPath, "utf8").trim();
  const match = raw.match(/^([0-9a-f]{64})  (\S+)$/);
  if (!match || !SHA256_HEX_RE.test(match[1]) || match[2] !== expectedName) {
    throw new Error(`invalid SHA-256 manifest ${digestPath}`);
  }
  return match[1];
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

export function builtExecutable(cargoStdout, packageName) {
  const matches = [];
  for (const line of cargoStdout.split(/\r?\n/)) {
    if (!line.startsWith("{")) continue;
    const message = JSON.parse(line);
    if (
      message.reason === "compiler-artifact" &&
      message.target?.name === packageName &&
      Array.isArray(message.target?.kind) &&
      message.target.kind.includes("bin") &&
      message.profile?.test === false &&
      typeof message.executable === "string" &&
      message.executable.length > 0
    ) {
      matches.push(message.executable);
    }
  }
  if (matches.length !== 1) {
    throw new Error(
      `expected exactly one non-test bin executable for ${packageName}, got ${matches.length}`
    );
  }
  return matches[0];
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
  const guestDecl = readGuestDeclaration(servicesPath);
  const { packageName } = guestDecl;
  const staged = [];
  for (const target of selectTargets(guestDecl, platforms)) {
    const executable = buildTarget(packageName, target);
    validateElf64ForTarget(executable, target);
    const { destDir, dest, digestPath } = stagePaths(outDir, target, packageName);
    mkdirSync(destDir, { recursive: true });
    const bytes = readFileSync(executable);
    writeFileAtomically(dest, bytes, 0o755);
    const digest = createHash("sha256").update(bytes).digest("hex");
    writeFileAtomically(digestPath, `${digest}  ${packageName}\n`, 0o644);
    staged.push(dest);
  }
  return staged;
}

export function verifyStagedWslGuests(servicesPath, stageDir, platforms) {
  const guestDecl = readGuestDeclaration(servicesPath);
  const { packageName } = guestDecl;
  const verified = [];
  for (const target of selectTargets(guestDecl, platforms)) {
    const { destDir, dest, digestPath } = stagePaths(stageDir, target, packageName);
    if (!lstatSync(destDir).isDirectory()) {
      throw new Error(`staged WSL2 guest parent directory must be a regular directory: ${destDir}`);
    }
    assertRegularFile(dest, "staged WSL2 guest binary");
    assertRegularFile(digestPath, "staged WSL2 guest digest");
    validateElf64ForTarget(dest, target);
    const expected = parseDigestFile(digestPath, packageName);
    const actual = sha256File(dest);
    if (actual !== expected) {
      throw new Error(
        `SHA-256 mismatch for ${dest}: expected ${expected}, got ${actual}`
      );
    }
    verified.push(dest);
  }
  return verified;
}

function parseCliArgs(argv) {
  let services = DEFAULT_SERVICES;
  let outDir = null;
  let verifyStage = null;
  const platforms = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const value = argv[i + 1];
    if (!["--services", "--out-dir", "--verify-stage", "--platform"].includes(arg)) {
      throw new Error(`unknown argument: ${arg}`);
    }
    if (value === undefined) {
      throw new Error(`missing value for ${arg}`);
    }
    i += 1;
    if (arg === "--services") services = resolve(value);
    else if (arg === "--out-dir") outDir = resolve(value);
    else if (arg === "--verify-stage") verifyStage = resolve(value);
    else platforms.push(value);
  }
  if (outDir && verifyStage) {
    throw new Error("--out-dir and --verify-stage are mutually exclusive");
  }
  if (!outDir && !verifyStage) {
    throw new Error("--out-dir is required");
  }
  return { services, outDir, verifyStage, platforms };
}

if (resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1] ?? "")) {
  try {
    const { services, outDir, verifyStage, platforms } = parseCliArgs(process.argv.slice(2));
    const files = verifyStage
      ? verifyStagedWslGuests(services, verifyStage, platforms)
      : buildWslGuests(services, outDir, platforms);
    for (const file of files) {
      console.log(file);
    }
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  }
}
