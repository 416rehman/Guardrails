// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import assert from "node:assert/strict";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { chromium } from "playwright";

const EXT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CHROME_DIST = resolve(EXT_ROOT, "dist/chrome");
const SERVICE_WORKER_TIMEOUT_MS = 30_000;
const GITHUB_COPILOT = "https://github.com/copilot";
const GITHUB_COMMENT = "https://github.com/owner/project/pull/1/comments";
const GEMINI = "https://gemini.google.com/";
const PERSONAL_GMAIL = "https://mail.google.com/";
const WORK_DOMAIN = "work.example";

async function readSnapshot(page) {
  const snapshot = await page.waitForFunction(() => chrome.runtime.sendMessage({ type: "ext:get_snapshot" }));
  return snapshot.jsonValue();
}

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
    for (const [path, statusSelector] of [
      ["ui/options.html", ".ext-options-header .ext-badge"],
      ["ui/popup.html", ".ext-header .ext-badge"],
    ]) {
      const page = await context.newPage();
      const failedRequests = [];
      const pageErrors = [];
      page.on("requestfailed", (request) => failedRequests.push(request.url()));
      page.on("pageerror", (error) => pageErrors.push(error.message));
      await page.goto(`chrome-extension://${workerUrl.host}/${path}`);
      await page.locator(statusSelector).waitFor({ state: "visible" });
      const snapshot = await readSnapshot(page);
      assert.equal(snapshot.coverage, "active");
      assert.equal(snapshot.managedConfig.kind, "unconfigured");
      assert.ok(!Object.hasOwn(snapshot.managedConfig, "organizationId"));
      assert.ok(!Object.hasOwn(snapshot.managedConfig, "serverOrigin"));
      assert.equal(snapshot.dnrSummary.ruleCount, 0);
      await page.getByRole("heading", { name: "Not managed by an organisation" }).waitFor({ state: "visible" });
      await page
        .getByText(
          "For a managed installation, ask your administrator to set the organisation ID and server origin in browser policy.",
          { exact: true },
        )
        .waitFor({ state: "visible" });
      if (path === "ui/options.html") {
        await page.getByText(`v${expectedVersion}`, { exact: true }).waitFor({ state: "visible" });
        assert.equal(await page.locator(".ext-table tbody tr").count(), snapshot.destinations.length);
      }
      await page.evaluate(() => document.fonts.ready);
      assert.deepEqual(failedRequests, [], path);
      assert.deepEqual(pageErrors, [], path);
      await page.close();
    }
    console.log(`browser-ext load check passed: ${workerUrl.host} version ${loaded.version}`);
  } finally {
    await context.close();
    rmSync(profileDir, { recursive: true, force: true });
  }
}

async function checkProfile(email, expectedCoverage) {
  const directory = mkdtempSync(join(tmpdir(), "grdr-browser-ext-scope-"));
  const extension = join(directory, "extension");
  cpSync(CHROME_DIST, extension, { recursive: true });
  const manifestFile = join(extension, "manifest.json");
  const manifest = JSON.parse(readFileSync(manifestFile, "utf8"));
  const expectedMatches = [...new Set(manifest.content_scripts.flatMap(({ matches }) => matches))].sort();

  // Supply managed policy and the account returned by the browser identity provider. Chromium
  // still runs the built worker, extension pages, scripting API and DNR engine in each profile.
  const managed = {
    profileScope: "work-only",
    organizationDomain: WORK_DOMAIN,
    tenantRestrictions: { google_workspace: [WORK_DOMAIN], github_enterprise: ["test-enterprise"] },
  };
  cpSync(resolve(CHROME_DIST, "../lib/service-worker.mjs"), join(extension, "background/controller.js"));
  writeFileSync(join(extension, "background/profile-worker.js"), `
    import { startExtension } from "./controller.js";

    let email = ${JSON.stringify(email)};
    let onSignInChanged;
    globalThis.setTestProfileEmail = (nextEmail) => {
      email = nextEmail;
      onSignInChanged();
    };
    startExtension({
      runtime: chrome.runtime,
      scripting: chrome.scripting,
      action: chrome.action,
      declarativeNetRequest: chrome.declarativeNetRequest,
      storage: {
        managed: { get: async () => (${JSON.stringify(managed)}) },
        local: chrome.storage.local,
        session: chrome.storage.session,
        onChanged: chrome.storage.onChanged,
      },
      identity: {
        getProfileUserInfo: async () => ({ email, id: "profile-id" }),
        onSignInChanged: { addListener: (listener) => { onSignInChanged = listener; } },
      },
    });
  `);
  manifest.background.service_worker = "background/profile-worker.js";
  writeFileSync(manifestFile, JSON.stringify(manifest));

  const context = await chromium.launchPersistentContext(join(directory, "profile"), {
    channel: "chromium",
    headless: true,
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
  });
  try {
    const worker = context.serviceWorkers().find((sw) => sw.url().startsWith("chrome-extension://")) ??
      await context.waitForEvent("serviceworker", { timeout: SERVICE_WORKER_TIMEOUT_MS });
    const url = new URL(worker.url());
    const snapshotPage = await context.newPage();
    await snapshotPage.goto(`chrome-extension://${url.host}/ui/options.html`);
    const getSnapshot = () => readSnapshot(snapshotPage);
    const snapshot = await getSnapshot();
    assert.equal(snapshot.coverage, expectedCoverage);

    const localized = JSON.parse(readFileSync(join(extension, "_locales/en/messages.json"), "utf8"));
    for (const name of ["options", "popup"]) {
      await snapshotPage.goto(`chrome-extension://${url.host}/ui/${name}.html`);
      await snapshotPage.getByRole("heading", { name: localized.privacyHeading.message }).waitFor();
      const disclosure = snapshotPage.locator(".ext-disclosure");
      for (const key of ["privacyInspectedContent", "privacySentActivity", "privacyNeverBrowserData"]) {
        assert.equal(await disclosure.getByText(localized[key].message, { exact: true }).count(), 1);
      }
      await disclosure.getByText(localized.privacyWatchedPages.message, { exact: true }).click();
      assert.deepEqual((await disclosure.locator("li").allTextContents()).sort(), expectedMatches);
    }

    const work = expectedCoverage === "active";
    if (!work) assert.deepEqual(snapshot, { coverage: "excluded" });
    assert.deepEqual(await worker.evaluate(() => chrome.declarativeNetRequest.getDynamicRules()), []);
    const rules = await worker.evaluate(() => chrome.declarativeNetRequest.getSessionRules());
    const lookUpRule = (id) => rules.find((rule) => rule.id === id);
    const headersFor = async (url) => {
      const { matchedRules } = await worker.evaluate((url) =>
        chrome.declarativeNetRequest.testMatchOutcome({ url, type: "main_frame" }), url);
      return matchedRules.flatMap(({ ruleId }) => lookUpRule(ruleId)?.action.requestHeaders ?? []);
    };
    assert.deepEqual(await headersFor(GEMINI), work
      ? [{ header: "X-GoogApps-Allowed-Domains", operation: "set", value: WORK_DOMAIN }]
      : []);
    assert.equal((await headersFor(GITHUB_COPILOT)).length, work ? 1 : 0);
    assert.deepEqual(await headersFor(GITHUB_COMMENT), []);
    assert.deepEqual(await headersFor(PERSONAL_GMAIL), []);
    if (!work) assert.deepEqual(rules, []);

    await context.route(/^https:\/\/(github|gemini\.google|mail\.google)\.com\//, (route) =>
      route.fulfill({ contentType: "text/html", body: "<!doctype html><title>Local test page</title>" }));
    const page = await context.newPage();
    await page.goto(GITHUB_COPILOT);
    if (work) {
      await page.waitForFunction(() => Object.getOwnPropertyDescriptor(window, "fetch")?.writable === false);
    } else {
      assert.equal(await page.evaluate(() => Object.getOwnPropertyDescriptor(window, "fetch")?.writable), true);
      assert.equal(await page.locator("html").getAttribute("data-grdr-dir"), null);
    }
    const post = (path) => page.evaluate(async (path) => (await fetch(path, {
      method: "POST",
      body: "test prompt",
    })).ok, path);
    assert.equal(await post(GITHUB_COMMENT), true);
    if (work) assert.equal((await getSnapshot()).counters.inspectedSession, 0);
    assert.equal(await post("/github/chat/threads/1"), true);
    if (work) {
      assert.equal((await getSnapshot()).counters.inspectedSession, 1);
      await worker.evaluate(() => globalThis.setTestProfileEmail(""));
      assert.deepEqual(await getSnapshot(), { coverage: "excluded" });
      assert.deepEqual(await worker.evaluate(() => chrome.declarativeNetRequest.getSessionRules()), []);
      assert.equal(await post("/github/chat/threads/1"), true);
      await page.reload();
      assert.equal(await page.evaluate(() => Object.getOwnPropertyDescriptor(window, "fetch")?.writable), true);
    }
    console.log(`browser-ext profile check passed: ${expectedCoverage}`);
  } finally {
    await context.close();
    rmSync(directory, { recursive: true, force: true });
  }
}

await main();
await checkProfile(`employee@${WORK_DOMAIN.toUpperCase()}`, "active");
await checkProfile(`personal@${WORK_DOMAIN}.other.example`, "excluded");
