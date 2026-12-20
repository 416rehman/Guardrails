// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(SCRIPT_DIR, "..");
export const DECLARATION_PATH = resolve(REPO_ROOT, "contracts/browser/native-messaging-host.json");
export const PACKAGING_OUT_ROOT = resolve(REPO_ROOT, "deploy/packaging/browser-native-hosts");

const OS_KEYS = ["windows", "macos", "linux"];
const BROWSER_KEYS = ["chrome", "edge", "firefox"];
const CHROMIUM_ID_RE = /^[a-p]{32}$/;

function validateBrowserIds(format, browserKey, ids) {
  if (!Array.isArray(ids) || ids.length === 0) {
    throw new Error(`No allowed extension IDs declared for ${browserKey}`);
  }
  if (format !== "firefox") {
    for (const id of ids) {
      if (typeof id !== "string" || !CHROMIUM_ID_RE.test(id)) {
        throw new Error(`Invalid Chromium extension ID for ${browserKey}: ${id}`);
      }
    }
  }
}

export function loadNativeHostDeclaration(root = REPO_ROOT) {
  const path = resolve(root, "contracts/browser/native-messaging-host.json");
  return JSON.parse(readFileSync(path, "utf8"));
}

export function renderHostManifestObject(decl, osKey, browserKey, binaryOverride) {
  const osTarget = decl.install_targets[osKey];
  if (!osTarget) {
    throw new Error(`Unknown OS key: ${osKey}`);
  }
  const browserTarget = osTarget.browsers[browserKey];
  if (!browserTarget) {
    throw new Error(`Unknown browser key: ${browserKey} for ${osKey}`);
  }
  const ids = decl.allowed_extensions[browserKey];
  validateBrowserIds(browserTarget.format, browserKey, ids);
  const base = {
    name: decl.host_name,
    description: decl.description,
    path: binaryOverride || osTarget.binary_path,
    type: "stdio",
  };
  if (browserTarget.format === "firefox") {
    return { ...base, allowed_extensions: [...ids] };
  }
  return {
    ...base,
    allowed_origins: ids.map((id) => `chrome-extension://${id}/`),
  };
}

export function expectedPackagedManifests(decl) {
  const entries = [];
  for (const osKey of OS_KEYS) {
    for (const browserKey of BROWSER_KEYS) {
      const ids = decl.allowed_extensions[browserKey];
      if (!Array.isArray(ids) || ids.length === 0) {
        continue;
      }
      const content = `${JSON.stringify(renderHostManifestObject(decl, osKey, browserKey), null, 2)}\n`;
      entries.push({
        os: osKey,
        browser: browserKey,
        relPath: `deploy/packaging/browser-native-hosts/${osKey}/${decl.host_name}.${browserKey}.json`,
        content,
      });
    }
  }
  return entries;
}

export function syncPackagedManifests({ root = REPO_ROOT, write = false } = {}) {
  const decl = loadNativeHostDeclaration(root);
  const expected = expectedPackagedManifests(decl);
  const expectedPaths = new Set(expected.map((item) => item.relPath));
  const drifted = [];
  for (const item of expected) {
    const abs = resolve(root, item.relPath);
    const current = existsSync(abs) ? readFileSync(abs, "utf8") : null;
    if (current !== item.content) {
      drifted.push(item.relPath);
      if (write) {
        mkdirSync(dirname(abs), { recursive: true });
        writeFileSync(abs, item.content, "utf8");
      }
    }
  }
  for (const osKey of OS_KEYS) {
    for (const browserKey of BROWSER_KEYS) {
      const relPath = `deploy/packaging/browser-native-hosts/${osKey}/${decl.host_name}.${browserKey}.json`;
      if (expectedPaths.has(relPath)) continue;
      const abs = resolve(root, relPath);
      if (existsSync(abs)) {
        drifted.push(relPath);
        if (write) {
          unlinkSync(abs);
        }
      }
    }
  }
  return { drifted, total: expected.length };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const write = process.argv.includes("--write");
  const { drifted, total } = syncPackagedManifests({ write });
  if (!write && drifted.length > 0) {
    console.error(
      `generate-browser-native-manifests FAIL: ${drifted.length} drifted manifest(s):\n${drifted
        .map((p) => `  - ${p}`)
        .join("\n")}`,
    );
    process.exit(1);
  }
  console.log(
    write
      ? `generate-browser-native-manifests WROTE ${total} manifest(s) (${drifted.length} updated).`
      : `generate-browser-native-manifests PASS: ${total} manifest(s) match contracts/browser/native-messaging-host.json.`,
  );
}
