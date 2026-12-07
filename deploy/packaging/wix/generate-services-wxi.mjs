#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Generate WiX include files from brand.toml and grdr-services.json.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..", "..", "..");
const DEFAULT_BRAND = join(ROOT, "contracts", "interface", "brand", "brand.toml");
const DEFAULT_SERVICES = join(ROOT, "deploy", "packaging", "windows", "grdr-services.json");

const WIX_NS = "http://wixtoolset.org/schemas/v4/wxs";
const UTIL_NS = "http://wixtoolset.org/schemas/v4/wxs/util";

const VALID_ACCOUNT_KINDS = new Set([
  "local_system",
  "local_service",
  "network_service",
  "virtual_service",
]);
const VALID_SID_TYPES = new Set(["none", "unrestricted", "restricted"]);
const VALID_START_TYPES = new Set(["auto", "demand", "disabled"]);
const VALID_DIR_ACLS = new Set(["generic_all", "read"]);

function xmlAttr(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function wixDefineValue(value) {
  const escapedDollar = String(value).replace(/\$/g, "$$");
  if (escapedDollar.includes('"')) {
    if (escapedDollar.includes("'")) {
      throw new Error(`WiX define value cannot contain both single and double quotes: ${value}`);
    }
    return `'${escapedDollar}'`;
  }
  return `"${escapedDollar}"`;
}

function stripTomlComment(line) {
  let quote = null;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && quote === '"') {
      escaped = true;
      continue;
    }
    if (quote !== null) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "#") return line.slice(0, i);
  }
  return line;
}

function parseOsIdentityToml(raw) {
  const result = {};
  let section = "";
  for (const rawLine of raw.split(/\r?\n/)) {
    const trimmed = stripTomlComment(rawLine).trim();
    if (!trimmed) continue;
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      section = trimmed.slice(1, -1).trim();
      continue;
    }
    if (section !== "os_identity") continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    const rhs = trimmed.slice(eq + 1).trim();
    if (rhs.startsWith('"') && rhs.endsWith('"')) {
      result[key] = JSON.parse(rhs);
    } else if (rhs.startsWith("'") && rhs.endsWith("'")) {
      result[key] = rhs.slice(1, -1);
    }
  }
  return result;
}

function resolveAccount(accountKind, serviceName) {
  switch (accountKind) {
    case "local_system":
      return "LocalSystem";
    case "local_service":
      return "NT AUTHORITY\\LocalService";
    case "network_service":
      return "NT AUTHORITY\\NetworkService";
    case "virtual_service":
      return `NT SERVICE\\${serviceName}`;
    default:
      throw new Error(`unsupported account_kind \`${accountKind}\` for \`${serviceName}\``);
  }
}

function permissionExForDir(serviceName, accountKind, access) {
  const userAttr =
    accountKind === "local_system" || accountKind === "virtual_service"
      ? `Domain="NT SERVICE" User="${xmlAttr(serviceName)}"`
      : `User="${xmlAttr(resolveAccount(accountKind, serviceName))}"`;
  if (access === "generic_all") {
    return `      <util:PermissionEx ${userAttr} GenericAll="yes" />`;
  }
  if (access === "read") {
    return (
      `      <util:PermissionEx ${userAttr} ` +
      'Read="yes" ReadAttributes="yes" ReadExtendedAttributes="yes" ' +
      'ReadPermission="yes" Synchronize="yes" />'
    );
  }
  throw new Error(`unsupported dir ACL \`${access}\` for \`${serviceName}\``);
}

export function generateIncludes(brandPath, servicesPath, outDir) {
  const osId = parseOsIdentityToml(readFileSync(brandPath, "utf8"));
  const decl = JSON.parse(readFileSync(servicesPath, "utf8"));
  const windowsDataDir = osId.windows_data_dir;
  if (!windowsDataDir) {
    throw new Error("brand.toml missing os_identity.windows_data_dir");
  }
  const services = decl.services;
  if (!Array.isArray(services) || services.length === 0) {
    throw new Error("grdr-services.json must define a non-empty services list");
  }

  const defines = [
    `  <?define WindowsDataDir = ${wixDefineValue(windowsDataDir)} ?>`,
  ];
  const coreDataDirAces = [];
  const coreStateDirAces = [];
  const proxyDataDirAces = [];
  const daemonServiceAces = [];
  const workerServiceAces = [];
  let daemonServiceName = null;
  const resolvedRoles = new Set();

  for (const svc of services) {
    const {
      role,
      var_prefix: prefix,
      brand_key: brandKey,
      account_kind: accountKind,
      start_type: startType,
      sid_type: sidType,
      feature,
    } = svc;
    const serviceName = osId[brandKey];
    if (resolvedRoles.has(role)) {
      throw new Error(`duplicate role \`${role}\` in grdr-services.json`);
    }
    resolvedRoles.add(role);
    if (!serviceName) {
      throw new Error(`brand.toml missing os_identity.${brandKey}`);
    }
    if (!VALID_ACCOUNT_KINDS.has(accountKind)) {
      throw new Error(`invalid account_kind \`${accountKind}\``);
    }
    if (!VALID_START_TYPES.has(startType)) {
      throw new Error(`invalid start_type \`${startType}\``);
    }
    if (!VALID_SID_TYPES.has(sidType)) {
      throw new Error(`invalid sid_type \`${sidType}\``);
    }

    const account = resolveAccount(accountKind, serviceName);
    const msiArgs = (svc.msi_args ?? svc.args ?? []).join(" ");
    if (role === "daemon") {
      daemonServiceName = serviceName;
    }

    defines.push(
      `  <?define ${prefix}ServiceName = ${wixDefineValue(serviceName)} ?>`,
      `  <?define ${prefix}DisplayName = ${wixDefineValue(svc.display_name)} ?>`,
      `  <?define ${prefix}Description = ${wixDefineValue(svc.description)} ?>`,
      `  <?define ${prefix}Account = ${wixDefineValue(account)} ?>`,
      `  <?define ${prefix}StartType = ${wixDefineValue(startType)} ?>`,
      `  <?define ${prefix}SidType = ${wixDefineValue(sidType)} ?>`,
      `  <?define ${prefix}MsiArgs = ${wixDefineValue(msiArgs)} ?>`
    );

    for (const [dirId, access] of Object.entries(svc.dir_acls ?? {})) {
      if (!VALID_DIR_ACLS.has(access)) {
        throw new Error(`invalid dir ACL \`${access}\` on \`${role}.${dirId}\``);
      }
      const ace = permissionExForDir(serviceName, accountKind, access);
      if (feature === "Core" && dirId === "DataDir") {
        coreDataDirAces.push(ace);
      } else if (feature === "Core" && dirId === "StateDir") {
        coreStateDirAces.push(ace);
      } else if (feature === "Proxy" && dirId === "DataDir") {
        proxyDataDirAces.push(ace);
      } else {
        throw new Error(`unmapped dir ACL target ${feature}/${dirId}`);
      }
    }

    const dacl = svc.service_dacl ?? {};
    if (role === "daemon") {
      if (dacl.allow_system) {
        daemonServiceAces.push('      <util:PermissionEx User="SYSTEM" GenericAll="yes" />');
      }
      if (dacl.allow_administrators) {
        daemonServiceAces.push('      <util:PermissionEx User="Administrators" GenericAll="yes" />');
      }
      if (dacl.allow_service_sid_query) {
        daemonServiceAces.push(
          `      <util:PermissionEx Domain="NT SERVICE" User="${xmlAttr(serviceName)}" ` +
            'ServiceQueryConfig="yes" ServiceQueryStatus="yes" ServiceInterrogate="yes" ' +
            'ServiceEnumerateDependents="yes" ReadPermission="yes" />'
        );
      }
    } else if (workerServiceAces.length === 0) {
      if (dacl.allow_system) {
        workerServiceAces.push('      <util:PermissionEx User="SYSTEM" GenericAll="yes" />');
      }
      if (dacl.allow_administrators) {
        workerServiceAces.push('      <util:PermissionEx User="Administrators" GenericAll="yes" />');
      }
      if (dacl.allow_daemon_service_sid) {
        if (!daemonServiceName) {
          throw new Error("daemon must appear before workers in grdr-services.json");
        }
        workerServiceAces.push(
          `      <util:PermissionEx Domain="NT SERVICE" User="${xmlAttr(daemonServiceName)}" ` +
            'GenericAll="yes" />'
        );
      }
    }
  }

  mkdirSync(outDir, { recursive: true });
  const filesAndBodies = {
    "grdr-services.wxi": defines,
    "core-datadir-aces.wxi": coreDataDirAces,
    "core-statedir-aces.wxi": coreStateDirAces,
    "proxy-datadir-aces.wxi": proxyDataDirAces,
    "daemon-service-aces.wxi": daemonServiceAces,
    "worker-service-aces.wxi": workerServiceAces,
  };
  const written = [];
  for (const [filename, lines] of Object.entries(filesAndBodies)) {
    const content = [
      '<?xml version="1.0" encoding="utf-8"?>',
      `<Include xmlns="${WIX_NS}" xmlns:util="${UTIL_NS}">`,
      ...lines,
      "</Include>",
      "",
    ].join("\n");
    const target = join(outDir, filename);
    writeFileSync(target, content, "utf8");
    written.push(target);
  }
  return written;
}

function parseCliArgs(argv) {
  let brand = DEFAULT_BRAND;
  let services = DEFAULT_SERVICES;
  let outDir = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--brand") {
      brand = resolve(argv[++i]);
    } else if (arg === "--services") {
      services = resolve(argv[++i]);
    } else if (arg === "--out-dir") {
      outDir = resolve(argv[++i]);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  if (!outDir) {
    throw new Error("--out-dir is required");
  }
  return { brand, services, outDir };
}

if (resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1] ?? "")) {
  const { brand, services, outDir } = parseCliArgs(process.argv.slice(2));
  generateIncludes(brand, services, outDir);
}
