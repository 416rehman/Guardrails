// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { chromium } from "playwright";

const EXT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CHROME_DIST = resolve(EXT_ROOT, "dist/chrome");
const SERVICE_WORKER_TIMEOUT_MS = 30_000;

function fail(code, message) {
  throw new Error(`${code} ${message}`);
}

async function main() {
  if (!existsSync(resolve(CHROME_DIST, "manifest.json"))) {
    fail("GRDR-EXT-0907", `${CHROME_DIST} is missing; run the build script first`);
  }
  const expectedVersion = JSON.parse(readFileSync(resolve(EXT_ROOT, "package.json"), "utf8")).version;
  const profileDir = mkdtempSync(join(tmpdir(), "grdr-browser-ext-"));
  const context = await chromium.launchPersistentContext(profileDir, {
    channel: "chromium",
    headless: true,
    args: [`--disable-extensions-except=${CHROME_DIST}`, `--load-extension=${CHROME_DIST}`],
  });
  try {
    const worker =
      context.serviceWorkers().find((sw) => sw.url().startsWith("chrome-extension://")) ??
      (await context.waitForEvent("serviceworker", { timeout: SERVICE_WORKER_TIMEOUT_MS }));
    const workerUrl = new URL(worker.url());
    if (workerUrl.protocol !== "chrome-extension:" || workerUrl.pathname !== "/background/service-worker.js") {
      fail("GRDR-EXT-0908", `unexpected service worker ${worker.url()}`);
    }
    const loaded = await worker.evaluate(() => {
      const manifest = chrome.runtime.getManifest();
      return { version: manifest.version, manifestVersion: manifest.manifest_version };
    });
    if (loaded.manifestVersion !== 3 || loaded.version !== expectedVersion) {
      fail(
        "GRDR-EXT-0909",
        `loaded manifest v${loaded.manifestVersion} version ${loaded.version}, expected v3 version ${expectedVersion}`,
      );
    }
    console.log(`browser-ext load check passed: ${workerUrl.host} version ${loaded.version}`);
  } finally {
    await context.close();
    rmSync(profileDir, { recursive: true, force: true });
  }
}

await main();
