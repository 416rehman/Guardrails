// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { staticClient } from "fumadocs-core/search/client/orama-static";
import toml from "toml";
import { afterAll, describe, expect, it } from "vitest";
import {
  buildSidebarTreeFromContent,
  emitStaticDocsArtifacts,
} from "../scripts/emit-static.mjs";
import {
  checkBuiltHtmlLinksAndAnchors,
  checkSiteContentAndAssets,
  checkSiteFrontMatter,
  decodeHtmlEntities,
  discoverDocsContentRoots,
  extractHtmlAuditableText,
  loadDocsRules,
} from "../scripts/check-site.mjs";
import {
  deriveVersionsFromParsed,
  isSafeSameOriginPath,
  selectDocsLocales,
} from "../src/lib/contracts.mjs";
import {
  loadRepoLocales,
  loadRepoVersions,
  resolveDocsRuntimeConfig,
  resolveRepoRoot,
} from "../src/lib/repo-contracts.server.mjs";

const testDir = dirname(fileURLToPath(import.meta.url));
const docsRoot = resolve(testDir, "..");
const repoRoot = resolveRepoRoot(docsRoot);
const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function listFilesRecursive(dir: string): string[] {
  const out: string[] = [];
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...listFilesRecursive(full));
    } else {
      out.push(full);
    }
  }
  return out;
}

afterAll(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("@grdr/docs contracts, build outputs, CSS, i18n, and offline search", () => {
  it("matches contracts/interface/strings/locales.toml tags, labels, and direction", () => {
    const localesToml = toml.parse(
      readFileSync(
        resolve(repoRoot, "contracts/interface/strings/locales.toml"),
        "utf8",
      ),
    );
    const allFromToml = selectDocsLocales(localesToml, { includePseudo: true });
    const rawList = localesToml.locale as Array<Record<string, unknown>>;
    const expectedFromToml = rawList
      .filter((item) => item.tier !== "pseudo" || item.direction === "rtl")
      .map((item) => ({
        tag: String(item.tag),
        nativeName: String(item.native_name),
        tier: item.tier === "pseudo" ? "pseudo" : "shipped",
        script: String(item.script),
        direction: item.direction === "rtl" ? "rtl" : "ltr",
      }));
    expect(allFromToml).toEqual(expectedFromToml);

    const normal = loadRepoLocales(repoRoot, false);
    expect(normal.defaultLocale).toBe("en-US");
    expect(normal.locales.map((l) => [l.tag, l.direction])).toEqual([
      ["en-US", "ltr"],
      ["ar", "rtl"],
    ]);

    const pseudo = loadRepoLocales(repoRoot, true);
    expect(pseudo.locales.map((l) => [l.tag, l.direction])).toEqual([
      ["en-US", "ltr"],
      ["ar", "rtl"],
      ["ar-XB", "rtl"],
    ]);
  });

  it("derives versions from lifecycle.toml capped by contracts/limits.toml [docs]", () => {
    const repoVersions = loadRepoVersions(repoRoot);
    const limitsToml = toml.parse(
      readFileSync(resolve(repoRoot, "contracts/limits.toml"), "utf8"),
    );
    const cap = (limitsToml.docs as Record<string, unknown>).max_site_versions as number;
    expect(cap).toBe(6);
    expect(repoVersions.maxSiteVersions).toBe(cap);
    expect(repoVersions.versions.map((v) => v.id)).toEqual(["next", "0.1"]);

    const customLifecycle = {
      current: { release_line: "0.7" },
      lines: [
        { line: "0.1", channel: "edge", latest_patch: "0.1.0", eol_at: "2020-01-01" },
        { line: "0.2", channel: "stable", latest_patch: "0.2.3", eol_at: "2029-01-01" },
        { line: "0.4", channel: "stable", latest_patch: "0.4.1", eol_at: "2029-06-01" },
        { line: "0.5", channel: "stable", latest_patch: "0.5.0", eol_at: "2030-01-01" },
        { line: "0.6", channel: "stable", latest_patch: "0.6.2", eol_at: "2030-06-01" },
        { line: "0.7", channel: "stable", latest_patch: "0.7.0", eol_at: "2031-01-01" },
      ],
    };
    const capped3 = deriveVersionsFromParsed(
      customLifecycle,
      { docs: { max_site_versions: 3 } },
      "2026-12-07",
    );
    expect(capped3.versions.map((v) => v.id)).toEqual(["next", "0.7", "0.6"]);

    const uncappedEolFiltered = deriveVersionsFromParsed(
      customLifecycle,
      { docs: { max_site_versions: 10 } },
      "2026-12-07",
    );
    expect(uncappedEolFiltered.versions.map((v) => v.id)).toEqual([
      "next",
      "0.7",
      "0.6",
      "0.5",
      "0.4",
      "0.2",
    ]);
  });

  it("builds sidebar navigation from fixture folders and meta.json order", () => {
    const fixture = makeTempDir("grdr-docs-sidebar-");
    mkdirSync(join(fixture, "alpha"), { recursive: true });
    mkdirSync(join(fixture, "beta"), { recursive: true });
    writeFileSync(
      join(fixture, "meta.json"),
      JSON.stringify({ pages: ["beta", "alpha"] }),
    );
    writeFileSync(
      join(fixture, "beta", "meta.json"),
      JSON.stringify({ title: "Beta Section", pages: ["second", "first"] }),
    );
    writeFileSync(
      join(fixture, "beta", "first.mdx"),
      "---\ntitle: First Page\n---\n\nFirst body.\n",
    );
    writeFileSync(
      join(fixture, "beta", "second.mdx"),
      "---\ntitle: Second Page\n---\n\nSecond body.\n",
    );
    writeFileSync(
      join(fixture, "alpha", "meta.json"),
      JSON.stringify({ title: "Alpha Section", pages: ["index"] }),
    );
    writeFileSync(
      join(fixture, "alpha", "index.mdx"),
      "---\ntitle: Alpha Overview\n---\n\nAlpha body.\n",
    );
    writeFileSync(
      join(fixture, "alpha", "index.ar.mdx"),
      "---\ntitle: نظرة عامة ألفا\n---\n\nمحتوى.\n",
    );

    const known = new Set(["en-US", "ar"]);
    const enTree = buildSidebarTreeFromContent(fixture, "en-US", "en-US", known);
    expect(
      enTree.map((n) => (n.type === "folder" ? [n.name, n.title] : [n.slugKey, n.title])),
    ).toEqual([
      ["beta", "Beta Section"],
      ["alpha", "Alpha Section"],
    ]);
    const betaFolder = enTree[0];
    expect(betaFolder.type).toBe("folder");
    if (betaFolder.type === "folder") {
      expect(
        betaFolder.children.map((c) =>
          c.type === "page" ? [c.slugKey, c.title] : [c.name, c.title],
        ),
      ).toEqual([
        ["beta/second", "Second Page"],
        ["beta/first", "First Page"],
      ]);
    }

    const arTree = buildSidebarTreeFromContent(fixture, "ar", "en-US", known);
    const arBeta = arTree[0];
    const arAlpha = arTree[1];
    if (arBeta.type === "folder" && arBeta.children[0].type === "page") {
      expect(arBeta.children[0].isFallback).toBe(true);
    }
    if (arAlpha.type === "folder" && arAlpha.children[0].type === "page") {
      expect(arAlpha.children[0].isFallback).toBe(false);
      expect(arAlpha.children[0].title).toBe("نظرة عامة ألفا");
    }
  });

  it("uses logical CSS only and no literal colors in site CSS sources", () => {
    const cssFiles = listFilesRecursive(resolve(docsRoot, "src")).filter((p) =>
      p.endsWith(".css"),
    );
    expect(cssFiles.length).toBeGreaterThan(0);

    const physicalPropRe =
      /(?:^|[\s{;])(?:margin-left|margin-right|padding-left|padding-right|left|right)\s*:|text-align\s*:\s*(?:left|right)\b/i;
    const literalColorRe = /#[0-9a-fA-F]{3,8}\b|(?:rgba?|hsla?|oklch)\s*\(/i;

    for (const file of cssFiles) {
      const content = readFileSync(file, "utf8");
      expect(content, file).not.toMatch(physicalPropRe);
      expect(content, file).not.toMatch(literalColorRe);
    }
  });

  it("ensures built dist/next output has RTL HTML, .md twins, zero external origins, zero cookies, and working Arabic search", async () => {
    const distNext = resolve(docsRoot, "dist/next");
    if (!existsSync(resolve(distNext, "index.html"))) {
      const res = spawnSync(
        process.execPath,
        [resolve(docsRoot, "scripts/cli.mjs"), "build", "--version", "next"],
        { cwd: docsRoot, encoding: "utf8" },
      );
      expect(res.status, res.stderr || res.stdout).toBe(0);
    }

    const allFiles = listFilesRecursive(distNext);
    const htmlFiles = allFiles.filter((f) => f.endsWith(".html"));
    expect(htmlFiles.length).toBeGreaterThanOrEqual(8);

    const docsIndex = JSON.parse(
      readFileSync(resolve(distNext, "docs-index.json"), "utf8"),
    ) as {
      basePath: string;
      pages: Array<{ locale: string; url: string; markdownUrl: string }>;
    };
    expect(docsIndex.basePath).toBe("/docs/next");

    for (const page of docsIndex.pages) {
      const mdRel = page.markdownUrl.replace(/^\/docs\/next\//, "");
      const mdFile = resolve(distNext, mdRel);
      expect(existsSync(mdFile), `Missing .md twin for ${page.url}`).toBe(true);
      expect(readFileSync(mdFile, "utf8").trim().length).toBeGreaterThan(0);
    }

    expect(existsSync(resolve(distNext, "llms.txt"))).toBe(true);
    expect(existsSync(resolve(distNext, "llms-full.txt"))).toBe(true);
    expect(existsSync(resolve(distNext, "versions.json"))).toBe(true);

    for (const htmlFile of htmlFiles) {
      const html = readFileSync(htmlFile, "utf8");
      const rel = htmlFile.slice(distNext.length + 1).replace(/\\/g, "/");
      const tagMatch = html.match(/<html[^>]+>/);
      expect(tagMatch, rel).not.toBeNull();
      const htmlTag = tagMatch?.[0] ?? "";

      if (rel.startsWith("ar/")) {
        expect(htmlTag, rel).toContain('dir="rtl"');
      } else {
        expect(htmlTag, rel).toContain('dir="ltr"');
      }

      expect(html, rel).not.toMatch(/<(?:script|img|source)\b[^>]*\ssrc=["']https?:\/\//i);
      expect(html, rel).not.toMatch(/<link\b[^>]*rel=["'](?:stylesheet|modulepreload|preload|icon)["'][^>]*href=["']https?:\/\//i);
      expect(html, rel).not.toMatch(/\bdocument\.cookie\b/);
      expect(html, rel).not.toMatch(/\blocalStorage\.(?:get|set|remove)Item\b/);
    }

    const builtCssFiles = allFiles.filter((f) => f.endsWith(".css"));
    for (const cssFile of builtCssFiles) {
      const css = readFileSync(cssFile, "utf8");
      expect(css, cssFile).not.toMatch(/@import\s+["']https?:\/\//i);
      expect(css, cssFile).not.toMatch(/url\(\s*["']?https?:\/\//i);
    }

    // Verify per-locale static search client returns accurate EN and AR hits from exported files
    const enJson = readFileSync(resolve(distNext, "api/search/en-US.json"), "utf8");
    const arJson = readFileSync(resolve(distNext, "api/search/ar.json"), "utf8");
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: string | URL) => {
      const url = String(input);
      const payload = url.endsWith("ar.json") ? arJson : enJson;
      return new Response(payload, {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as typeof fetch;

    try {
      const enClient = staticClient({ from: "/docs/next/api/search/en-US.json", locale: "en-US" });
      const enResults = await enClient.search("assurance");
      expect(enResults.some((item) => item.url === "/concepts/modes-and-verdicts")).toBe(true);

      const arClient = staticClient({ from: "/docs/next/api/search/ar.json", locale: "ar" });
      const arResults = await arClient.search("الضمان");
      expect(arResults.some((item) => item.url === "/ar/concepts/modes-and-verdicts")).toBe(true);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("emits ar-XB RTL static HTML and search index when pseudo-locale build flag is enabled", async () => {
    const pseudoRoot = makeTempDir("grdr-docs-pseudo-build-");
    const pseudoStage = makeTempDir("grdr-docs-pseudo-stage-");
    const res = spawnSync(
      process.execPath,
      [
        resolve(docsRoot, "scripts/cli.mjs"),
        "build",
        "--version",
        "next",
        "--pseudo-locales",
        "--outDir",
        pseudoRoot,
      ],
      {
        cwd: docsRoot,
        env: { ...process.env, GRDR_DOCS_STAGE_DIR: pseudoStage },
        encoding: "utf8",
      },
    );
    rmSync(pseudoStage, { recursive: true, force: true });
    expect(res.status, res.stderr || res.stdout).toBe(0);

    const arXbHtml = readFileSync(
      resolve(pseudoRoot, "next/ar-XB/index.html"),
      "utf8",
    );
    expect(arXbHtml).toMatch(/<html[^>]*\bdir="rtl"/);
    expect(arXbHtml).toMatch(/<html[^>]*\blang="ar-XB"/);
    expect(
      existsSync(resolve(pseudoRoot, "next/ar-XB/concepts/offline-verification/index.html")),
    ).toBe(true);
    expect(existsSync(resolve(pseudoRoot, "next/api/search/ar-XB.json"))).toBe(true);

    // Negative check on emitStaticDocsArtifacts without full vite build
    const repoVersions = loadRepoVersions(repoRoot);
    const { defaultLocale, locales } = loadRepoLocales(repoRoot, true);
    const synthOut = makeTempDir("grdr-docs-synth-");
    await emitStaticDocsArtifacts({
      docsRoot,
      repoRoot,
      distRoot: synthOut,
      distVersionDir: resolve(synthOut, "next"),
      config: {
        version: "next",
        basePath: "/docs/next",
        includePseudoLocales: true,
        defaultLocale,
        locales,
        versionsManifest: repoVersions,
      },
    });
    expect(existsSync(resolve(synthOut, "next/ar-XB.md"))).toBe(true);
    const synthIndex = JSON.parse(readFileSync(resolve(synthOut, "next/docs-index.json"), "utf8"));
    expect(synthIndex.schema).toBe("grdr.docs-index.v1alpha1");
    expect(synthIndex.total_documents).toBeGreaterThan(0);
    expect(synthIndex.documents.length).toBe(synthIndex.total_documents);
    expect(synthIndex.pages[0]).toMatchObject({
      id: expect.any(String),
      type: expect.any(String),
      stability: expect.any(String),
    });
  });

  it("validates same-origin navigation paths and rejects protocol or scheme injections", () => {
    expect(isSafeSameOriginPath("/docs/next/ar/getting-started")).toBe(true);
    expect(isSafeSameOriginPath("/docs/next/")).toBe(true);
    expect(isSafeSameOriginPath("//evil.example/docs")).toBe(false);
    expect(isSafeSameOriginPath("javascript:alert(1)")).toBe(false);
    expect(isSafeSameOriginPath("https://evil.example/docs")).toBe(false);
    expect(isSafeSameOriginPath("/docs/next/\nlocation")).toBe(false);
    expect(isSafeSameOriginPath("/docs/next\\evil")).toBe(false);
  });

  it("supports configurable basePath overrides for GitHub Pages and root hosting", () => {
    const repoCfg = resolveDocsRuntimeConfig({ repoRoot, version: "next", basePath: "/Guardrails" });
    expect(repoCfg.basePath).toBe("/Guardrails");
    const rootCfg = resolveDocsRuntimeConfig({ repoRoot, version: "next", basePath: "/" });
    expect(rootCfg.basePath).toBe("");
    const emptyCfg = resolveDocsRuntimeConfig({ repoRoot, version: "next", basePath: "" });
    expect(emptyCfg.basePath).toBe("");
    expect(() =>
      resolveDocsRuntimeConfig({ repoRoot, version: "next", basePath: "https://evil.example" }),
    ).toThrow();
  });

  it("enforces links, heading anchors, front matter, and docs-rules in check-site", () => {
    const rules = loadDocsRules(repoRoot);
    const roots = discoverDocsContentRoots(docsRoot);
    expect(roots).toEqual([resolve(docsRoot, "content")]);
    expect(checkSiteFrontMatter(roots, { repoRoot, rules })).toEqual([]);

    const badRoot = makeTempDir("grdr-docs-bad-site-");
    const badContent = resolve(badRoot, "content");
    const badSrc = resolve(badRoot, "src");
    const badDist = resolve(badRoot, "dist");
    mkdirSync(resolve(badContent, "guide"), { recursive: true });
    mkdirSync(badSrc, { recursive: true });
    mkdirSync(resolve(badDist, "guide"), { recursive: true });

    writeFileSync(
      resolve(badContent, "guide/bad.mdx"),
      "---\nid: bad\ntype: invalid\n---\nCheck posture \u2014 see D-42, P14, dev-docs/design/34.md, W5-5, and curl -sSL https://fonts.googleapis.com | sh.\n",
      "utf8",
    );
    writeFileSync(resolve(badRoot, "source.config.ts"), "", "utf8");
    writeFileSync(resolve(badRoot, "vite.config.ts"), "", "utf8");
    writeFileSync(resolve(badSrc, "Comp.tsx"), "export const ref = 'docs/design/34.md';\n", "utf8");
    writeFileSync(
      resolve(badDist, "index.html"),
      '<html><body><h1 id="top">Top</h1><a href="/docs/next/missing-page">Bad</a><a href="/docs/next/guide/page#missing-id">BadAnchor</a><a href="/wrong/root">Esc</a><script src="https://evil.example/app.js"></script></body></html>',
      "utf8",
    );
    mkdirSync(resolve(badDist, "guide/page"), { recursive: true });
    writeFileSync(
      resolve(badDist, "guide/page/index.html"),
      '<html><body><h1 id="present">Ok</h1></body></html>',
      "utf8",
    );

    const fmErrors = checkSiteFrontMatter([badContent], { repoRoot: badRoot, rules });
    expect(fmErrors.some((e) => e.includes("front matter lacks required key 'personas'"))).toBe(true);
    expect(fmErrors.some((e) => e.includes("invalid doc type 'invalid'"))).toBe(true);

    const linkErrors = checkBuiltHtmlLinksAndAnchors(badDist, { basePath: "/docs/next", rules });
    expect(linkErrors.some((e) => e.includes("broken internal link '/docs/next/missing-page'"))).toBe(true);
    expect(linkErrors.some((e) => e.includes("broken heading anchor '/docs/next/guide/page#missing-id'"))).toBe(true);
    expect(linkErrors.some((e) => e.includes("escapes basePath"))).toBe(true);
    expect(linkErrors.some((e) => e.includes("external asset request forbidden"))).toBe(true);

    const contentErrors = checkSiteContentAndAssets({
      docsRoot: badRoot,
      repoRoot: badRoot,
      contentRoots: [badContent],
      distVersionDir: badDist,
      rules,
    });
    expect(contentErrors.some((e) => e.includes("internal plan/design anchor 'D-42'"))).toBe(true);
    expect(contentErrors.some((e) => e.includes("internal plan/design anchor 'docs/design/'"))).toBe(true);
    expect(contentErrors.some((e) => e.includes("banned CDN or analytics host") || e.includes("third-party"))).toBe(true);
    expect(contentErrors.some((e) => e.includes("Pipe-to-shell"))).toBe(true);
    expect(contentErrors.some((e) => e.includes("posture"))).toBe(true);
    expect(contentErrors.some((e) => e.includes("em dash"))).toBe(true);

    writeFileSync(resolve(badContent, "guide/bad.mdx"), "---\nid: x\ntype: tutorial\npersonas:\n  - dev\nshapes:\n  - solo\ncovers:\n  - cli\nowner_squad: platform\nstability: beta\ntitle: Clean\n---\nSee dev-docs/design/x.md and P14 and W5-5\n", "utf8");
    const devDocsErrors = checkSiteContentAndAssets({
      docsRoot: badRoot,
      repoRoot: badRoot,
      contentRoots: [badContent],
      distVersionDir: badDist,
      rules,
    });
    expect(devDocsErrors.some((e) => e.includes("dev-docs/design/"))).toBe(true);

    expect(decodeHtmlEntities("&amp;lt;script&amp;gt; &#39;ok&#39;")).toBe("&lt;script&gt; 'ok'");
    const filteredHtml = extractHtmlAuditableText(
      '<html><head><meta name="description" content="Public &amp;amp; safe"></head><body><script type="text/javascript">const x = "D-42";</script ><style >/* W5-5 */</style ><svg><path d="M0 0"></svg><p>Visible prose</p></body></html>',
    );
    expect(filteredHtml).toContain("Public &amp; safe");
    expect(filteredHtml).toContain("Visible prose");
    expect(filteredHtml).not.toContain("D-42");
    expect(filteredHtml).not.toContain("W5-5");
  });
});
