// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Allowlist validation shared by WiX include generation and WSL2 guest staging.

import { isAbsolute, relative, resolve } from "node:path";

const DLL_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*\.dll$/i;
const IDENT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]*$/;
const FILE_OR_DIR_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const REG_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._ -]*$/;
const ASCII_GRAPHIC_RE = /^[!-~]+$/;
const CLSID_RE = /^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$/;
const HKLM_PREFIX_RE = /^HKLM\\/i;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

export function validateRegistryKeySegment(value, label) {
  if (
    typeof value !== "string" ||
    !value.trim() ||
    value === "." ||
    value.includes("\\") ||
    value.includes("/") ||
    value.includes("..") ||
    value.includes("[") ||
    value.includes("]") ||
    value.includes('"') ||
    value.includes("'") ||
    value.includes("$") ||
    CONTROL_CHAR_RE.test(value)
  ) {
    throw new Error(`invalid ${label}: ${String(value)}`);
  }
  return value;
}

function assertSafeToken(value, label, pattern) {
  if (
    typeof value !== "string" ||
    !value ||
    value.startsWith("-") ||
    value.includes("..") ||
    value.includes("/") ||
    value.includes("\\") ||
    !pattern.test(value)
  ) {
    throw new Error(`invalid ${label}: ${String(value)}`);
  }
  return value;
}

export function validateDllName(value, label) {
  return assertSafeToken(value, label, DLL_NAME_RE);
}

export function validatePackageName(value, label) {
  return assertSafeToken(value, label, IDENT_RE);
}

export function validateTargetTriple(value, label) {
  return assertSafeToken(value, label, IDENT_RE);
}

export function validateDirSegment(value, label) {
  return assertSafeToken(value, label, FILE_OR_DIR_RE);
}

export function validatePluginName(value, label) {
  return assertSafeToken(value, label, FILE_OR_DIR_RE);
}

export function validateHklmRegistryKey(value, label) {
  if (typeof value !== "string" || !HKLM_PREFIX_RE.test(value)) {
    throw new Error(`${label} must start with HKLM\\`);
  }
  const subkey = value.replace(HKLM_PREFIX_RE, "");
  if (
    !subkey ||
    subkey.includes("..") ||
    subkey.includes("/") ||
    subkey.includes("[") ||
    subkey.includes("]") ||
    subkey.includes('"') ||
    subkey.includes("'") ||
    subkey.includes("$")
  ) {
    throw new Error(`invalid ${label}: ${value}`);
  }
  const segments = subkey.split("\\");
  if (segments.some((seg) => !seg || !REG_SEGMENT_RE.test(seg))) {
    throw new Error(`invalid ${label}: ${value}`);
  }
  return subkey;
}

export function validateWslGuestPath(guestPath) {
  if (
    typeof guestPath !== "string" ||
    !guestPath.startsWith("/") ||
    guestPath.includes("..") ||
    !ASCII_GRAPHIC_RE.test(guestPath)
  ) {
    throw new Error(
      "brand.toml os_identity.windows_wsl_guest_path must be an absolute path of a mount folder and a file"
    );
  }
  const lastSlash = guestPath.lastIndexOf("/");
  if (lastSlash <= 0) {
    throw new Error(
      "brand.toml os_identity.windows_wsl_guest_path must be an absolute path of a mount folder and a file"
    );
  }
  const mountDir = guestPath.slice(0, lastSlash);
  const fileName = guestPath.slice(lastSlash + 1);
  const mountSlash = mountDir.lastIndexOf("/");
  const mountName = mountSlash >= 0 ? mountDir.slice(mountSlash + 1) : "";
  if (!mountName || !fileName) {
    throw new Error(
      "brand.toml os_identity.windows_wsl_guest_path must be an absolute path of a mount folder and a file"
    );
  }
  return validateDirSegment(fileName, "os_identity.windows_wsl_guest_path file name");
}

export function validateClsid(value, label) {
  if (typeof value !== "string" || !CLSID_RE.test(value)) {
    throw new Error(`invalid ${label}: ${String(value)}`);
  }
  return value.toUpperCase();
}

export function validateWslGuestDecl(decl) {
  const guest = decl?.wsl_guest;
  const targets = guest?.targets;
  if (
    !guest ||
    !targets ||
    typeof targets !== "object" ||
    Array.isArray(targets) ||
    Object.keys(targets).length === 0
  ) {
    throw new Error("grdr-services.json must define wsl_guest.package and wsl_guest.targets");
  }
  const packageName = validatePackageName(guest.package, "wsl_guest.package");
  const validatedTargets = Object.create(null);
  for (const [platform, target] of Object.entries(targets)) {
    const safePlatform = assertSafeToken(platform, "wsl_guest.targets key", IDENT_RE);
    validatedTargets[safePlatform] = validateTargetTriple(target, `wsl_guest.targets.${safePlatform}`);
  }
  return { packageName, targets: validatedTargets };
}

export function selectWslGuestTarget(guestDecl, platform) {
  if (typeof platform !== "string" || !Object.hasOwn(guestDecl.targets, platform)) {
    throw new Error(`wsl_guest.targets has no entry for platform \`${String(platform)}\``);
  }
  return guestDecl.targets[platform];
}

export function isInsideDir(rootDir, candidatePath) {
  const rel = relative(resolve(rootDir), resolve(candidatePath));
  return rel !== "" && !rel.startsWith("..") && !isAbsolute(rel);
}
