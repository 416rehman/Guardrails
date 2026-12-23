// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { frontmatter } from "fumadocs-core/content/md/frontmatter";
import { structure } from "fumadocs-core/mdx-plugins/remark-structure";
import { createI18nSearchAPI, initAdvancedSearch } from "fumadocs-core/search/server";
import toml from "toml";
export { discoverContentLocaleTags } from "../src/lib/repo-contracts.server.mjs";

function parseContentPath(relPath, defaultLocale, knownLocaleTags) {
  const normalized = relPath.replace(/\\/g, "/");
  const isMdx = normalized.endsWith(".mdx") || normalized.endsWith(".md");
  if (!isMdx) return null;

  const withoutExt = normalized.replace(/\.mdx?$/, "");
  const parts = withoutExt.split("/");
  const fileStem = parts[parts.length - 1] ?? "";
  const dotIdx = fileStem.lastIndexOf(".");
  let locale = defaultLocale;
  let cleanStem = fileStem;
  if (dotIdx > 0) {
    const candidate = fileStem.slice(dotIdx + 1);
    if (knownLocaleTags.has(candidate)) {
      locale = candidate;
      cleanStem = fileStem.slice(0, dotIdx);
    }
  }

  const folderParts = parts.slice(0, -1);
  const slugs = cleanStem === "index" ? folderParts : [...folderParts, cleanStem];
  return {
    locale,
    slugs,
    slugKey: slugs.join("/"),
    normalizedPath: normalized,
  };
}

/** Reads `meta.json` and `meta.<locale>.json` files into a folder ordering map. */
export function readContentMetaMap(contentDir, defaultLocale, knownLocaleTags) {
  const metas = new Map();
  if (!existsSync(contentDir)) return metas;

  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      const match = entry.name.match(/^meta(?:\.([A-Za-z0-9-]+))?\.json$/);
      if (!match) continue;
      const candidateLocale = match[1];
      const locale =
        candidateLocale && knownLocaleTags.has(candidateLocale)
          ? candidateLocale
          : defaultLocale;
      const folderRel = relative(contentDir, dir).replace(/\\/g, "/");
      const parsed = JSON.parse(readFileSync(full, "utf8"));
      if (!metas.has(folderRel)) metas.set(folderRel, new Map());
      metas.get(folderRel).set(locale, parsed);
    }
  };
  walk(contentDir);
  return metas;
}

/** Builds a clean folder tree from `content/` directories and per-folder `meta.json` files. */
export function buildSidebarTreeFromContent(contentDir, locale, defaultLocale, knownLocaleTags) {
  const metas = readContentMetaMap(contentDir, defaultLocale, knownLocaleTags);
  const files = [];
  const walk = (dir) => {
    if (!existsSync(dir)) return;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else {
        const rel = relative(contentDir, full);
        const info = parseContentPath(rel, defaultLocale, knownLocaleTags);
        if (!info) continue;
        files.push({ ...info, fullPath: full });
      }
    }
  };
  walk(contentDir);

  const buildFolder = (folderRel) => {
    const folderMetas = metas.get(folderRel);
    const meta =
      folderMetas?.get(locale) ??
      folderMetas?.get(defaultLocale) ??
      {};

    const childNames = new Set();
    const absFolder = folderRel ? join(contentDir, folderRel) : contentDir;
    if (existsSync(absFolder)) {
      for (const entry of readdirSync(absFolder, { withFileTypes: true })) {
        if (entry.isDirectory()) {
          childNames.add(entry.name);
          continue;
        }
        const info = parseContentPath(
          folderRel ? `${folderRel}/${entry.name}` : entry.name,
          defaultLocale,
          knownLocaleTags,
        );
        if (!info) continue;
        const leaf = info.normalizedPath.split("/").pop()?.replace(/(?:\.[A-Za-z0-9-]+)?\.mdx?$/, "");
        if (leaf) childNames.add(leaf);
      }
    }

    const ordered = [];
    const seen = new Set();
    for (const item of Array.isArray(meta.pages) ? meta.pages : []) {
      if (childNames.has(item) && !seen.has(item)) {
        seen.add(item);
        ordered.push(item);
      }
    }
    for (const remaining of Array.from(childNames).sort()) {
      if (!seen.has(remaining)) {
        ordered.push(remaining);
      }
    }

    const children = [];
    for (const name of ordered) {
      const candidateFolder = folderRel ? `${folderRel}/${name}` : name;
      const absCandidateDir = join(contentDir, candidateFolder);
      if (existsSync(absCandidateDir) && readdirSync(absCandidateDir).length > 0) {
        children.push({
          type: "folder",
          name,
          title:
            metas.get(candidateFolder)?.get(locale)?.title ??
            metas.get(candidateFolder)?.get(defaultLocale)?.title ??
            name,
          children: buildFolder(candidateFolder),
        });
      } else {
        const slugKey =
          name === "index" ? folderRel : folderRel ? `${folderRel}/${name}` : name;
        const pageFiles = files.filter((f) => f.slugKey === slugKey);
        const match =
          pageFiles.find((f) => f.locale === locale) ??
          pageFiles.find((f) => f.locale === defaultLocale);
        if (match) {
          const parsed = frontmatter(readFileSync(match.fullPath, "utf8"));
          children.push({
            type: "page",
            slugKey,
            title: String(parsed.data?.title ?? name),
            locale: match.locale,
            isFallback: locale !== defaultLocale && match.locale !== locale,
          });
        }
      }
    }
    return children;
  };

  return buildFolder("");
}

/** Collects resolved docs entries for every active locale. */
export function collectDocsCorpus(contentDir, config) {
  const knownLocaleTags = new Set(config.locales.map((l) => l.tag));
  const rawPages = [];
  const walk = (dir) => {
    if (!existsSync(dir)) return;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      const parsed = parseContentPath(
        relative(contentDir, full),
        config.defaultLocale,
        knownLocaleTags,
      );
      if (!parsed || parsed.slugs.length === 0) continue;
      const raw = readFileSync(full, "utf8");
      const fm = frontmatter(raw);
      rawPages.push({
        ...parsed,
        fullPath: full,
        frontmatter: fm.data ?? {},
        title: String(fm.data?.title ?? parsed.slugs[parsed.slugs.length - 1] ?? ""),
        description:
          typeof fm.data?.description === "string" ? fm.data.description : "",
        body: fm.content.trim(),
        structuredData: structure(fm.content),
      });
    }
  };
  walk(contentDir);

  const bySlug = new Map();
  for (const p of rawPages) {
    if (!bySlug.has(p.slugKey)) bySlug.set(p.slugKey, new Map());
    bySlug.get(p.slugKey).set(p.locale, p);
  }

  const slugKeys = Array.from(bySlug.keys()).sort();
  const entries = [];
  for (const locale of config.locales) {
    const prefix = locale.tag === config.defaultLocale ? "" : `/${locale.tag}`;
    for (const slugKey of slugKeys) {
      const variants = bySlug.get(slugKey);
      const picked = variants.get(locale.tag) ?? variants.get(config.defaultLocale);
      if (!picked) continue;
      const routePath = `${prefix}/${slugKey}`;
      const isFallback = locale.tag !== config.defaultLocale && picked.locale !== locale.tag;
      entries.push({
        locale: locale.tag,
        localeMeta: locale,
        slugKey,
        routePath,
        publicUrl: `${config.basePath}${routePath}`,
        markdownRelPath: `${routePath.replace(/^\//, "")}.md`,
        sourceFullPath: picked.fullPath,
        frontmatter: picked.frontmatter,
        title: picked.title,
        description: picked.description,
        body: picked.body,
        structuredData: picked.structuredData,
        isFallback,
      });
    }
  }
  return { entries, slugKeys };
}

function readDocsFallbackTemplate(repoRoot, locale) {
  const readMsgFile = (filePath) => {
    if (!existsSync(filePath)) return {};
    return toml.parse(readFileSync(filePath, "utf8"));
  };
  const trFile = resolve(repoRoot, "contracts/interface/strings/tr", locale, "messages.mf2.toml");
  const baseFile = resolve(repoRoot, "contracts/interface/strings/src/docs.mf2.toml");
  const trTbl = readMsgFile(trFile);
  const baseTbl = readMsgFile(baseFile);
  const rawMsg = trTbl["docs.fallback.notice"]?.msg ?? baseTbl["docs.fallback.notice"]?.msg;
  return typeof rawMsg === "string" ? rawMsg : "";
}

function renderEntryMarkdown(entry, fallbackTemplate) {
  const lines = [`# ${entry.title}`, ""];
  if (entry.description) {
    lines.push(`> ${entry.description}`, "");
  }
  if (entry.isFallback && fallbackTemplate) {
    const notice = fallbackTemplate.replace(/\{\$locale\}/g, entry.localeMeta.nativeName);
    lines.push(`> ${notice}`, "");
  }
  lines.push(entry.body, "");
  return lines.join("\n");
}

/** Builds serialized ZBSearch static index payloads per locale and merged i18n payload. */
export async function buildSearchIndexes(entries, config) {
  const perLocale = {};
  for (const locale of config.locales) {
    const localeEntries = entries.filter((e) => e.locale === locale.tag);
    const api = initAdvancedSearch({
      language: "multilingual",
      indexes: localeEntries.map((item) => ({
        id: `${item.locale}:${item.routePath}`,
        title: item.title,
        description: item.description,
        url: item.routePath,
        structuredData: item.structuredData,
      })),
    });
    perLocale[locale.tag] = await api.export();
  }

  const i18nApi = createI18nSearchAPI("advanced", {
    i18n: {
      languages: config.locales.map((l) => l.tag),
      defaultLanguage: config.defaultLocale,
    },
    indexes: entries.map((item) => ({
      id: `${item.locale}:${item.routePath}`,
      title: item.title,
      description: item.description,
      url: item.routePath,
      locale: item.locale,
      structuredData: item.structuredData,
    })),
  });
  const combined = await i18nApi.export();
  return { perLocale, combined };
}

/** Writes `.md` twins, `llms.txt`, `llms-full.txt`, `docs-index.json`, `versions.json`, and search indexes. */
export async function emitStaticDocsArtifacts({
  docsRoot,
  repoRoot,
  distRoot,
  distVersionDir,
  config,
}) {
  const contentDir = resolve(docsRoot, "content");
  const { entries } = collectDocsCorpus(contentDir, config);

  const docsStringsPath = resolve(repoRoot, "contracts/interface/strings/src/docs.mf2.toml");
  const docsStrings = toml.parse(readFileSync(docsStringsPath, "utf8"));
  const homeTagline = String(docsStrings["docs.home.hero_subtitle"]?.msg ?? "");

  for (const locale of config.locales) {
    const isDefault = locale.tag === config.defaultLocale;
    const prefix = isDefault ? "" : `${locale.tag}/`;
    const homeMd = `# ${locale.nativeName}\n\n${homeTagline}\n`;
    const homeIndexPath = resolve(distVersionDir, `${prefix}index.md`);
    mkdirSync(dirname(homeIndexPath), { recursive: true });
    writeFileSync(homeIndexPath, homeMd, "utf8");
    if (!isDefault) {
      writeFileSync(resolve(distVersionDir, `${locale.tag}.md`), homeMd, "utf8");
    }
  }

  const fullParts = [];
  const llmsLines = [`# Guardrails Documentation (${config.version})`, ""];
  const generatedDocs = [];

  for (const entry of entries) {
    const fallbackTemplate = entry.isFallback
      ? readDocsFallbackTemplate(repoRoot, entry.locale)
      : "";
    const mdText = renderEntryMarkdown(entry, fallbackTemplate);

    const mdTarget = resolve(distVersionDir, entry.markdownRelPath);
    mkdirSync(dirname(mdTarget), { recursive: true });
    writeFileSync(mdTarget, mdText, "utf8");

    const mdUrl = `${config.basePath}/${entry.markdownRelPath}`;
    const sha256 = createHash("sha256").update(mdText, "utf8").digest("hex");
    const sourcePath = relative(repoRoot, entry.sourceFullPath).replace(/\\/g, "/");
    llmsLines.push(
      `- [${entry.title} (${entry.locale})](${mdUrl})${entry.description ? `: ${entry.description}` : ""}`,
    );
    fullParts.push(`<!-- ${entry.publicUrl} (${entry.locale}) -->\n\n${mdText}`);
    generatedDocs.push({
      entry,
      sourcePath,
      sha256,
      bytes: Buffer.byteLength(mdText, "utf8"),
      mdUrl,
    });
  }

  writeFileSync(resolve(distVersionDir, "llms.txt"), `${llmsLines.join("\n")}\n`, "utf8");
  writeFileSync(resolve(distVersionDir, "llms-full.txt"), `${fullParts.join("\n---\n\n")}\n`, "utf8");

  const docsIndex = {
    schema: "grdr.docs-index.v1alpha1",
    version: config.version,
    basePath: config.basePath,
    locales: config.locales,
    total_documents: generatedDocs.length,
    documents: generatedDocs.map(({ sourcePath, entry, sha256, bytes, mdUrl }) => ({
      path: sourcePath,
      url: entry.publicUrl,
      markdownUrl: mdUrl,
      locale: entry.locale,
      title: entry.title,
      sha256,
      bytes,
    })),
    pages: generatedDocs.map(({ entry, sourcePath, sha256, mdUrl }) => ({
      id: typeof entry.frontmatter?.id === "string" ? entry.frontmatter.id : entry.slugKey,
      type: typeof entry.frontmatter?.type === "string" ? entry.frontmatter.type : "",
      personas: Array.isArray(entry.frontmatter?.personas)
        ? entry.frontmatter.personas.map(String)
        : [],
      shapes: Array.isArray(entry.frontmatter?.shapes)
        ? entry.frontmatter.shapes.map(String)
        : [],
      covers: Array.isArray(entry.frontmatter?.covers)
        ? entry.frontmatter.covers.map(String)
        : [],
      stability:
        typeof entry.frontmatter?.stability === "string" ? entry.frontmatter.stability : "",
      locale: entry.locale,
      url: entry.publicUrl,
      markdownUrl: mdUrl,
      title: entry.title,
      description: entry.description,
      isFallback: entry.isFallback,
      source_path: sourcePath,
      content_sha256: sha256,
      headings: entry.structuredData.headings,
    })),
  };
  writeFileSync(
    resolve(distVersionDir, "docs-index.json"),
    `${JSON.stringify(docsIndex, null, 2)}\n`,
    "utf8",
  );

  const versionsJson = `${JSON.stringify(config.versionsManifest, null, 2)}\n`;
  writeFileSync(resolve(distVersionDir, "versions.json"), versionsJson, "utf8");
  writeFileSync(resolve(distRoot, "versions.json"), versionsJson, "utf8");

  const { perLocale, combined } = await buildSearchIndexes(entries, config);
  const searchDir = resolve(distVersionDir, "api", "search");
  mkdirSync(searchDir, { recursive: true });
  for (const [localeTag, payload] of Object.entries(perLocale)) {
    writeFileSync(resolve(searchDir, `${localeTag}.json`), JSON.stringify(payload), "utf8");
  }
  writeFileSync(resolve(distVersionDir, "api", "search.json"), JSON.stringify(combined), "utf8");
}

/** Verifies every expected HTML route was prerendered and copies static output cleanly. */
export function promoteAndVerifyPrerenderedClient({
  stageClientDir,
  distVersionDir,
  entries,
  config,
}) {
  if (!existsSync(stageClientDir)) {
    throw new Error(`Missing staged client build directory: ${stageClientDir}`);
  }
  rmSync(distVersionDir, { recursive: true, force: true });
  mkdirSync(distVersionDir, { recursive: true });
  cpSync(stageClientDir, distVersionDir, { recursive: true });

  const expectedHtmlRoutes = ["/"];
  for (const locale of config.locales) {
    if (locale.tag !== config.defaultLocale) {
      expectedHtmlRoutes.push(`/${locale.tag}`);
    }
  }
  for (const entry of entries) {
    expectedHtmlRoutes.push(entry.routePath);
  }

  const missing = [];
  for (const routePath of expectedHtmlRoutes) {
    const clean = routePath.replace(/^\/+/, "");
    const folderIndex = clean
      ? resolve(distVersionDir, clean, "index.html")
      : resolve(distVersionDir, "index.html");
    const directHtml = clean ? resolve(distVersionDir, `${clean}.html`) : folderIndex;
    if (!existsSync(folderIndex) && !existsSync(directHtml)) {
      missing.push(routePath);
    }
  }
  if (missing.length > 0) {
    throw new Error(
      `Static prerender missing HTML output for route(s): ${missing.join(", ")}`,
    );
  }
}
