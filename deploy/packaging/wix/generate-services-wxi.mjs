#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Generate WiX include files from brand.toml and grdr-services.json.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  selectWslGuestTarget,
  validateClsid,
  validateDirSegment,
  validateDllName,
  validateHklmRegistryKey,
  validatePluginName,
  validateRegistryKeySegment,
  validateWslGuestDecl,
  validateWslGuestPath,
} from "./validate-wix-decl.mjs";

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
const REGISTRY_HKLM_PREFIX = /^HKLM\\/i;
const BRAND_KEY_RE = /^[A-Za-z0-9_-]+$/;

function xmlAttr(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function xmlAttrs(attrs) {
  return Object.entries(attrs)
    .filter(([, value]) => value !== undefined && value !== null)
    .map(([name, value]) => " " + name + '="' + xmlAttr(value) + '"')
    .join("");
}

function xmlElement(tag, attrs, indent = "      ") {
  return indent + "<" + tag + xmlAttrs(attrs) + " />";
}

function xmlInclude(lines) {
  return [
    '<?xml version="1.0" encoding="utf-8"?>',
    "<Include" + xmlAttrs({ xmlns: WIX_NS, "xmlns:util": UTIL_NS }) + ">",
    ...lines,
    "</Include>",
    "",
  ].join("\n");
}

function wixDefineValue(value) {
  // WiX preprocessor expands $(...) unless '$' is doubled as '$$'.
  const escapedDollar = String(value).replace(/\$/g, () => "$$");
  if (escapedDollar.includes('"')) {
    if (escapedDollar.includes("'")) {
      throw new Error(`WiX define value cannot contain both single and double quotes: ${value}`);
    }
    return "'" + escapedDollar + "'";
  }
  return '"' + escapedDollar + '"';
}

function wixDefine(name, value) {
  return "  <?define " + name + " = " + wixDefineValue(value) + " ?>";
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

function parseBrandToml(raw) {
  const sections = new Map([
    ["identity", new Map()],
    ["display", new Map()],
    ["os_identity", new Map()],
    ["windows_display", new Map()],
  ]);
  let section = "";
  for (const rawLine of raw.split(/\r?\n/)) {
    const trimmed = stripTomlComment(rawLine).trim();
    if (!trimmed) continue;
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      section = trimmed.slice(1, -1).trim();
      continue;
    }
    const target = sections.get(section);
    if (!target) continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    if (!BRAND_KEY_RE.test(key)) continue;
    const rhs = trimmed.slice(eq + 1).trim();
    if (rhs.startsWith('"') && rhs.endsWith('"')) {
      target.set(key, JSON.parse(rhs));
    } else if (rhs.startsWith("'") && rhs.endsWith("'")) {
      target.set(key, rhs.slice(1, -1));
    }
  }
  return sections;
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
      return "NT SERVICE\\" + serviceName;
    default:
      throw new Error(`unsupported account_kind \`${accountKind}\` for \`${serviceName}\``);
  }
}

function dirPrincipalAttrs(serviceName, accountKind, sidType) {
  if (accountKind === "virtual_service" || sidType !== "none") {
    return { Domain: "NT SERVICE", User: serviceName };
  }
  if (accountKind === "local_system") {
    return { User: "SYSTEM" };
  }
  return { User: resolveAccount(accountKind, serviceName) };
}

function permissionExForDir(serviceName, accountKind, sidType, access) {
  const principal = dirPrincipalAttrs(serviceName, accountKind, sidType);
  if (access === "generic_all") {
    return xmlElement("util:PermissionEx", { ...principal, GenericAll: "yes" });
  }
  if (access === "read") {
    return xmlElement("util:PermissionEx", {
      ...principal,
      Read: "yes",
      ReadAttributes: "yes",
      ReadExtendedAttributes: "yes",
      ReadPermission: "yes",
      Synchronize: "yes",
      Traverse: "yes",
    });
  }
  throw new Error(`unsupported dir ACL \`${access}\` for \`${serviceName}\``);
}

function installDirReadExecuteAce(principalAttrs) {
  return xmlElement("util:PermissionEx", {
    ...principalAttrs,
    Read: "yes",
    GenericExecute: "yes",
    ReadAttributes: "yes",
    ReadExtendedAttributes: "yes",
    ReadPermission: "yes",
    Synchronize: "yes",
    Traverse: "yes",
  });
}

function serviceAcesFor(serviceName, daemonServiceName, dacl) {
  const aces = [];
  if (dacl.allow_system) {
    aces.push(xmlElement("util:PermissionEx", { User: "SYSTEM", GenericAll: "yes" }));
  }
  if (dacl.allow_administrators) {
    aces.push(xmlElement("util:PermissionEx", { User: "Administrators", GenericAll: "yes" }));
  }
  if (dacl.allow_service_sid_query) {
    aces.push(
      xmlElement("util:PermissionEx", {
        Domain: "NT SERVICE",
        User: serviceName,
        ServiceQueryConfig: "yes",
        ServiceQueryStatus: "yes",
        ServiceInterrogate: "yes",
        ServiceEnumerateDependents: "yes",
        ReadPermission: "yes",
      })
    );
  }
  if (dacl.allow_daemon_service_sid) {
    if (!daemonServiceName) {
      throw new Error("grdr-services.json must define a daemon service before allow_daemon_service_sid");
    }
    aces.push(
      xmlElement("util:PermissionEx", {
        Domain: "NT SERVICE",
        User: daemonServiceName,
        GenericAll: "yes",
      })
    );
  }
  return aces;
}

function stripHklmRoot(registryKey) {
  return String(registryKey).replace(REGISTRY_HKLM_PREFIX, "");
}

function requireBrandField(sectionMap, sectionName, key) {
  const value = sectionMap?.get(key);
  if (!value) {
    throw new Error(`brand.toml missing ${sectionName}.${key}`);
  }
  return value;
}

export function generateIncludes(brandPath, servicesPath, outDir, platform) {
  const brand = parseBrandToml(readFileSync(brandPath, "utf8"));
  const identity = brand.get("identity");
  const display = brand.get("display");
  const osId = brand.get("os_identity");
  const winDisplay = brand.get("windows_display");
  const decl = JSON.parse(readFileSync(servicesPath, "utf8"));

  const productName = identity?.get("product_name") || display?.get("name");
  if (!productName) {
    throw new Error("brand.toml missing identity.product_name");
  }
  const productShortName = requireBrandField(identity, "identity", "short_name");
  const manufacturer = identity?.get("publisher") || display?.get("vendor");
  if (!manufacturer) {
    throw new Error("brand.toml missing identity.publisher");
  }
  const windowsProgramDir = requireBrandField(osId, "os_identity", "windows_program_dir");
  const windowsDataDir = requireBrandField(osId, "os_identity", "windows_data_dir");
  const windowsMsiUpgradeCode = requireBrandField(osId, "os_identity", "windows_msi_upgrade_code");

  const compactProductId = productName.replace(/[^A-Za-z0-9]/g, "");
  const rawProductRegistryKey = osId?.get("windows_product_registry_key");
  const windowsProductRegistryKey = rawProductRegistryKey
    ? stripHklmRoot(rawProductRegistryKey)
    : "SOFTWARE\\" + compactProductId;
  const windowsTrayRunName = osId?.get("windows_tray_run_name") || compactProductId + "Tray";
  const wslPlugin = decl.wsl_plugin ?? {};
  const windowsWslPluginDll = validateDllName(wslPlugin.dll_name, "wsl_plugin.dll_name");
  const windowsWslPluginName = validatePluginName(wslPlugin.name, "wsl_plugin.name");
  const windowsWslPluginRegistryKey = validateHklmRegistryKey(
    wslPlugin.registry_key,
    "wsl_plugin.registry_key"
  );
  const amsiProvider = decl.amsi_provider ?? {};
  const windowsAmsiProviderDll = validateDllName(amsiProvider.dll_name, "amsi_provider.dll_name");
  const windowsAmsiProviderClsid = validateClsid(amsiProvider.clsid, "amsi_provider.clsid");
  const windowsAmsiDisplayName = requireBrandField(
    winDisplay,
    "windows_display",
    "amsi_display_name"
  );
  const windowsAmsiStateRegistryKey =
    "SOFTWARE\\" + validateRegistryKeySegment(productName, "identity.product_name") + "\\Amsi";
  const windowsWslGuestInstallDir = validateDirSegment(
    requireBrandField(osId, "os_identity", "windows_wsl_guest_install_dir"),
    "os_identity.windows_wsl_guest_install_dir"
  );
  const windowsWslGuestFile = validateWslGuestPath(
    requireBrandField(osId, "os_identity", "windows_wsl_guest_path")
  );
  const wslGuestDecl = validateWslGuestDecl(decl);
  const wslGuestPackage = wslGuestDecl.packageName;
  const wslGuestTarget = selectWslGuestTarget(wslGuestDecl, platform);

  const services = decl.services;
  if (!Array.isArray(services) || services.length === 0) {
    throw new Error("grdr-services.json must define a non-empty services list");
  }

  const daemonSvc = services.find((svc) => svc.role === "daemon");
  if (!daemonSvc) {
    throw new Error("grdr-services.json must define a daemon service");
  }
  const daemonServiceName = requireBrandField(osId, "os_identity", daemonSvc.brand_key);

  const defines = [
    wixDefine("ProductName", productName),
    wixDefine("ProductShortName", productShortName),
    wixDefine("Manufacturer", manufacturer),
    wixDefine("WindowsMsiUpgradeCode", windowsMsiUpgradeCode),
    wixDefine("WindowsProgramDir", windowsProgramDir),
    wixDefine("WindowsDataDir", windowsDataDir),
    wixDefine("WindowsProductRegistryKey", windowsProductRegistryKey),
    wixDefine("WindowsWslPluginRegistryKey", windowsWslPluginRegistryKey),
    wixDefine("WindowsWslPluginDll", windowsWslPluginDll),
    wixDefine("WindowsWslPluginName", windowsWslPluginName),
    wixDefine("WindowsWslGuestInstallDir", windowsWslGuestInstallDir),
    wixDefine("WindowsWslGuestFile", windowsWslGuestFile),
    wixDefine("WslGuestPackage", wslGuestPackage),
    wixDefine("WslGuestTarget", wslGuestTarget),
    wixDefine("WindowsAmsiProviderDll", windowsAmsiProviderDll),
    wixDefine("WindowsAmsiProviderClsid", windowsAmsiProviderClsid),
    wixDefine("WindowsAmsiDisplayName", windowsAmsiDisplayName),
    wixDefine("WindowsAmsiStateRegistryKey", windowsAmsiStateRegistryKey),
    wixDefine("WindowsTrayRunName", windowsTrayRunName),
  ];
  const coreInstallDirAces = [];
  const coreDataDirAces = [];
  const coreStateDirAces = [];
  const filesAndBodies = new Map([
    ["grdr-services.wxi", defines],
    ["core-installdir-aces.wxi", coreInstallDirAces],
    ["core-datadir-aces.wxi", coreDataDirAces],
    ["core-statedir-aces.wxi", coreStateDirAces],
  ]);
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
    if (!role || !/^[a-z0-9-]+$/.test(role)) {
      throw new Error(`invalid role \`${role}\` in grdr-services.json`);
    }
    if (resolvedRoles.has(role)) {
      throw new Error(`duplicate role \`${role}\` in grdr-services.json`);
    }
    resolvedRoles.add(role);

    const serviceName = requireBrandField(osId, "os_identity", brandKey);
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

    defines.push(
      wixDefine(prefix + "ServiceName", serviceName),
      wixDefine(prefix + "DisplayName", svc.display_name),
      wixDefine(prefix + "Description", svc.description),
      wixDefine(prefix + "Account", account),
      wixDefine(prefix + "StartType", startType),
      wixDefine(prefix + "SidType", sidType),
      wixDefine(prefix + "MsiArgs", msiArgs)
    );

    for (const [dirId, access] of Object.entries(svc.dir_acls ?? {})) {
      if (!VALID_DIR_ACLS.has(access)) {
        throw new Error(`invalid dir ACL \`${access}\` on \`${role}.${dirId}\``);
      }
      const ace = permissionExForDir(serviceName, accountKind, sidType, access);
      if (feature === "Core" && dirId === "DataDir") {
        coreDataDirAces.push(ace);
      } else if (feature === "Core" && dirId === "StateDir") {
        coreStateDirAces.push(ace);
      } else {
        throw new Error(`unmapped dir ACL target ${feature}/${dirId}`);
      }
    }

    filesAndBodies.set(
      role + "-service-aces.wxi",
      serviceAcesFor(serviceName, daemonServiceName, svc.service_dacl ?? {})
    );
    if (accountKind === "virtual_service" || sidType !== "none") {
      coreInstallDirAces.push(
        installDirReadExecuteAce({ Domain: "NT SERVICE", User: serviceName })
      );
    }
  }
  coreInstallDirAces.push(
    installDirReadExecuteAce({ User: "ALL APPLICATION PACKAGES" })
  );

  mkdirSync(outDir, { recursive: true });
  const written = [];
  for (const [filename, lines] of filesAndBodies.entries()) {
    const target = join(outDir, filename);
    writeFileSync(target, xmlInclude(lines), "utf8");
    written.push(target);
  }
  return written;
}

function nextRawArg(argv, index, flag) {
  if (index >= argv.length) {
    throw new Error(`missing value for ${flag}`);
  }
  return argv[index];
}

function nextCliArg(argv, index, flag) {
  return resolve(nextRawArg(argv, index, flag));
}

function parseCliArgs(argv) {
  let brand = DEFAULT_BRAND;
  let services = DEFAULT_SERVICES;
  let outDir = null;
  let platform = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--brand") {
      brand = nextCliArg(argv, ++i, arg);
    } else if (arg === "--services") {
      services = nextCliArg(argv, ++i, arg);
    } else if (arg === "--out-dir") {
      outDir = nextCliArg(argv, ++i, arg);
    } else if (arg === "--platform") {
      platform = nextRawArg(argv, ++i, arg);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  if (!outDir) {
    throw new Error("--out-dir is required");
  }
  if (!platform) {
    throw new Error("--platform is required");
  }
  return { brand, services, outDir, platform };
}

if (resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1] ?? "")) {
  const { brand, services, outDir, platform } = parseCliArgs(process.argv.slice(2));
  generateIncludes(brand, services, outDir, platform);
}
