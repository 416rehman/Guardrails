// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { existsSync, mkdirSync, readFileSync, statSync } from "node:fs";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";

const docsRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const distRoot = resolve(docsRoot, "dist");

const MIME_BY_EXT: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".png": "image/png",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".svg": "image/svg+xml",
};

function startStaticDocsServer(): Promise<{ baseUrl: string; close: () => Promise<void> }> {
  return new Promise((resolveServer, reject) => {
    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
      let rel = decodeURIComponent(reqUrl.pathname);
      if (rel === "/docs" || rel === "/docs/") {
        res.statusCode = 302;
        res.setHeader("Location", "/docs/next/");
        res.end();
        return;
      }
      if (!rel.startsWith("/docs/")) {
        res.statusCode = 404;
        res.end("Not found");
        return;
      }
      rel = rel.slice("/docs/".length);
      let candidate = resolve(distRoot, rel);
      if (!candidate.startsWith(distRoot)) {
        res.statusCode = 403;
        res.end("Forbidden");
        return;
      }
      if (existsSync(candidate) && statSync(candidate).isDirectory()) {
        candidate = join(candidate, "index.html");
      }
      if (!existsSync(candidate)) {
        const idx = join(candidate, "index.html");
        if (existsSync(idx)) candidate = idx;
      }
      if (!existsSync(candidate) || statSync(candidate).isDirectory()) {
        res.statusCode = 404;
        res.end(`Not found: ${reqUrl.pathname}`);
        return;
      }
      const ext = extname(candidate).toLowerCase();
      res.setHeader("Content-Type", MIME_BY_EXT[ext] ?? "application/octet-stream");
      res.end(readFileSync(candidate));
    });

    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("Unexpected server address"));
        return;
      }
      resolveServer({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise<void>((done) => server.close(() => done())),
      });
    });
  });
}

test("serves static multi-version docs with RTL Arabic, offline search, zero external requests, and zero storage writes", async ({
  browser,
}) => {
  const srv = await startStaticDocsServer();
  const shotDir = process.env.GRDR_DOCS_CAPTURE_SCREENSHOTS;
  if (shotDir) mkdirSync(shotDir, { recursive: true });

  const externalOrigins: string[] = [];
  const consoleErrors: string[] = [];

  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    await context.addInitScript(() => {
      (window as unknown as { __storageWrites: string[] }).__storageWrites = [];
      const origSet = Storage.prototype.setItem;
      Storage.prototype.setItem = function (k: string, v: string) {
        (window as unknown as { __storageWrites: string[] }).__storageWrites.push(k);
        return origSet.call(this, k, v);
      };
    });

    const page = await context.newPage();
    page.on("request", (req) => {
      const origin = new URL(req.url()).origin;
      if (origin !== srv.baseUrl && !req.url().startsWith("data:")) {
        externalOrigins.push(req.url());
      }
    });
    page.on("pageerror", (err) => consoleErrors.push(err.message));

    // 1. Desktop EN Light home
    await page.goto(`${srv.baseUrl}/docs/next/`, { waitUntil: "networkidle" });
    await expect(page.locator("html")).toHaveAttribute("dir", "ltr");
    await expect(page.locator("html")).toHaveAttribute("lang", "en-US");
    await expect(page.getByRole("heading", { level: 1 })).toContainText("Guardrails ADR");
    if (shotDir) {
      await page.screenshot({ path: join(shotDir, "desktop-en-light.png"), fullPage: true });
    }

    // 2. Navigate to EN doc page + toggle Dark
    await page.goto(`${srv.baseUrl}/docs/next/getting-started`, { waitUntil: "networkidle" });
    await page.getByTestId("docs-theme-toggle").click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await expect(page.locator("#nd-sidebar")).toHaveCSS("background-color", "rgb(15, 18, 22)");
    await expect(page.locator("#nd-sidebar a[data-active='true']")).toHaveCSS(
      "color",
      "rgb(59, 130, 246)",
    );
    if (shotDir) {
      await page.screenshot({ path: join(shotDir, "desktop-en-dark.png"), fullPage: true });
    }
    await page.getByTestId("docs-theme-toggle").click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");

    // 3. Switch version from next -> 0.1, then switch locale via docs-locale-select
    await expect(page.getByTestId("docs-version-select")).toContainText("0.1");
    await Promise.all([
      page.waitForURL("**/docs/0.1/getting-started"),
      page.getByTestId("docs-version-select").selectOption("0.1"),
    ]);
    await expect(page.getByTestId("docs-version-select")).toHaveValue("0.1");

    await Promise.all([
      page.waitForURL("**/docs/0.1/ar/getting-started"),
      page.getByTestId("docs-locale-select").selectOption("ar"),
    ]);
    await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
    await expect(page.locator("html")).toHaveAttribute("lang", "ar");

    // 4. Arabic RTL home & article (Desktop Light & Dark)
    await page.goto(`${srv.baseUrl}/docs/next/ar`, { waitUntil: "networkidle" });
    await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
    await expect(page.locator("html")).toHaveAttribute("lang", "ar");
    await expect(page.locator("html")).toHaveAttribute("data-script", "arab");
    if (shotDir) {
      await page.screenshot({ path: join(shotDir, "desktop-ar-light.png"), fullPage: true });
    }

    await page.goto(`${srv.baseUrl}/docs/next/ar/getting-started`, { waitUntil: "networkidle" });
    const preDir = await page
      .locator("article pre")
      .first()
      .evaluate((el) => getComputedStyle(el).direction);
    expect(preDir).toBe("ltr");

    // 5. Arabic offline search query finds and navigates to Arabic page
    const searchBtn = page.getByRole("button", { name: /البحث في الوثائق/i }).first();
    await searchBtn.click();
    const searchInput = page.locator("input[role='combobox']");
    await searchInput.fill("الضمان");
    const searchList = page.locator("[role='listbox'], #fd-search-list");
    await expect(searchList).toContainText("الأوضاع والأحكام ومستويات الضمان");
    await searchList.getByText("الأوضاع والأحكام ومستويات الضمان").first().click();
    await page.waitForURL("**/docs/next/ar/concepts/modes-and-verdicts");

    await page.getByTestId("docs-theme-toggle").click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await expect(page.locator("#nd-sidebar")).toHaveCSS("background-color", "rgb(15, 18, 22)");
    await expect(page.locator("#nd-sidebar a[data-active='true']")).toHaveCSS(
      "color",
      "rgb(59, 130, 246)",
    );
    if (shotDir) {
      await page.screenshot({ path: join(shotDir, "desktop-ar-dark.png"), fullPage: true });
    }
    await page.getByTestId("docs-theme-toggle").click();

    // 6. Arabic fallback notice on untranslated English page
    await page.goto(`${srv.baseUrl}/docs/next/ar/concepts/offline-verification`, {
      waitUntil: "networkidle",
    });
    await expect(page.getByTestId("docs-fallback-banner")).toBeVisible();

    // 7. Markdown twin over plain HTTP
    const mdRes = await page.request.get(`${srv.baseUrl}/docs/next/getting-started.md`);
    expect(mdRes.status()).toBe(200);
    expect(await mdRes.text()).toContain("# Getting started");

    // 8. Mobile drawer + theme toggle + captures (390x844) in en-US and ar, light and dark
    const toggleMobileTheme = async () => {
      await page.locator('button[aria-controls="nd-sidebar-mobile"]').first().click();
      const drawer = page.locator("#nd-sidebar-mobile[data-state='open']");
      await expect(drawer).toBeVisible();
      await drawer.getByTestId("docs-theme-toggle").click();
      await drawer.locator('button[aria-controls="nd-sidebar-mobile"]').click();
      await expect(page.locator("#nd-sidebar-mobile[data-state='open']")).toHaveCount(0);
      await expect(page.locator("#nd-sidebar-mobile")).not.toBeVisible();
    };

    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(`${srv.baseUrl}/docs/next/getting-started`, { waitUntil: "networkidle" });
    if (shotDir) {
      await page.screenshot({ path: join(shotDir, "mobile-en-light.png"), fullPage: false });
    }
    await toggleMobileTheme();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    if (shotDir) {
      await page.screenshot({ path: join(shotDir, "mobile-en-dark.png"), fullPage: false });
    }
    await toggleMobileTheme();

    await page.goto(`${srv.baseUrl}/docs/next/ar/getting-started`, { waitUntil: "networkidle" });
    if (shotDir) {
      await page.screenshot({ path: join(shotDir, "mobile-ar-light.png"), fullPage: false });
    }
    await toggleMobileTheme();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    if (shotDir) {
      await page.screenshot({ path: join(shotDir, "mobile-ar-dark.png"), fullPage: false });
    }

    const storageWrites = await page.evaluate(
      () => (window as unknown as { __storageWrites: string[] }).__storageWrites,
    );
    const cookieValue = await page.evaluate(() => document.cookie);
    expect(storageWrites).toEqual([]);
    expect(cookieValue).toBe("");
    expect(externalOrigins).toEqual([]);
    expect(consoleErrors).toEqual([]);
    await context.close();
  } finally {
    await srv.close();
  }
});
