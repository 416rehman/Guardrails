// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, posix, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { frontmatter } from "fumadocs-core/content/md/frontmatter";
import { assertSafeVersionId } from "../src/lib/contracts.mjs";
import { resolveDocsRuntimeConfig, resolveRepoRoot } from "../src/lib/repo-contracts.server.mjs";
import {
  findAllPlanningAnchors,
  findBannedCdnHost,
  findHygieneViolations,
  findInternalIdentifier,
  findThirdPartyViolation,
  loadDocsRulesContract,
} from "../../../scripts/docs-rules.mjs";
import { decodeHtmlEntities, extractHtmlAuditableText, scanHtmlDocument } from "./html-scan.mjs";

export { decodeHtmlEntities, extractHtmlAuditableText };

const defaultDocsRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function walkFiles(rootDir, predicate) {
  const out = [];
  if (!existsSync(rootDir)) return out;
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = resolve(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (!predicate || predicate(full)) out.push(full);
    }
  };
  walk(rootDir);
  return out.sort();
}

function toPosixRel(baseDir, targetPath) {
  return relative(baseDir, targetPath).replace(/\\/g, "/");
}

function safeDecodeUri(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/** Loads the shared documentation rules contract from `contracts/interface/docs-rules.json`. */
export function loadDocsRules(repoRoot = resolveRepoRoot(defaultDocsRoot)) {
  return loadDocsRulesContract(repoRoot);
}

/** Discovers content directories dynamically from `source.config.ts` and `src/lib/` `defineDocs` definitions. */
export function discoverDocsContentRoots(docsRoot = defaultDocsRoot) {
  const candidateFiles = [
    resolve(docsRoot, "source.config.ts"),
    ...walkFiles(resolve(docsRoot, "src", "lib"), (p) => /\.[cm]?[jt]sx?$/.test(p)),
  ];
  const discovered = new Set();
  const defineDocsBlockRe = /defineDocs\s*\(\s*\{([\s\S]*?)\}\s*\)/g;
  const singleDirRe = /\bdir\s*:\s*["']([^"']+)["']/;
  const arrayDirRe = /\bdir\s*:\s*\[([^\]]+)\]/;
  const itemStringRe = /["']([^"']+)["']/g;

  for (const file of candidateFiles) {
    if (!existsSync(file)) continue;
    const raw = readFileSync(file, "utf8");
    for (const block of raw.matchAll(defineDocsBlockRe)) {
      const body = block[1];
      const single = body.match(singleDirRe);
      if (single) discovered.add(resolve(docsRoot, single[1]));
      const listMatch = body.match(arrayDirRe);
      if (listMatch) {
        for (const item of listMatch[1].matchAll(itemStringRe)) {
          discovered.add(resolve(docsRoot, item[1]));
        }
      }
    }
  }
  if (discovered.size === 0) {
    throw new Error(`No defineDocs({ dir }) content configuration found under ${docsRoot}/source.config.ts or src/lib/`);
  }
  return Array.from(discovered).sort();
}

function registerHtmlRouteTarget(knownHtmlTargets, htmlRel) {
  const cleanRel = `/${htmlRel}`.replace(/\/index\.html$/, "/");
  const normalizedRoute = cleanRel === "/" ? "/" : cleanRel.replace(/\/+$/, "");
  knownHtmlTargets.set(normalizedRoute, htmlRel);
  knownHtmlTargets.set(`/${htmlRel}`, htmlRel);
  if (normalizedRoute !== "/") knownHtmlTargets.set(`${normalizedRoute}.html`, htmlRel);
}

function resolveInternalRouteTarget(rawPath, htmlRel, basePath) {
  if (rawPath.startsWith("/")) {
    if (basePath) {
      if (rawPath !== basePath && !rawPath.startsWith(`${basePath}/`)) {
        return { error: `internal path '${rawPath}' escapes basePath '${basePath}'` };
      }
      const mounted = rawPath.slice(basePath.length) || "/";
      return { route: mounted === "/" ? "/" : mounted.replace(/\/+$/, "") };
    }
    return { route: rawPath === "/" ? "/" : rawPath.replace(/\/+$/, "") };
  }
  const baseDir = posix.dirname(`/${htmlRel}`);
  const joined = posix.resolve(baseDir, rawPath);
  return { route: joined === "/" ? "/" : joined.replace(/\/+$/, "") };
}

function checkThirdPartyUrl(urlText, rules, errors, context) {
  const cdnHost = findBannedCdnHost(urlText, rules);
  if (cdnHost) {
    errors.push(`${context}: banned CDN or analytics host (${cdnHost})`);
    return true;
  }
  if (findThirdPartyViolation(urlText, rules)) {
    errors.push(`${context}: third-party request or tracking URL forbidden (${urlText})`);
    return true;
  }
  return false;
}

/** Validates internal links, heading `#anchor` fragments, and zero third-party asset requests over built HTML. */
export function checkBuiltHtmlLinksAndAnchors(distVersionDir, { basePath, rules }) {
  const errors = [];
  if (!existsSync(distVersionDir)) return [`Missing built documentation directory: ${distVersionDir}`];
  const htmlFiles = walkFiles(distVersionDir, (p) => p.endsWith(".html"));
  if (htmlFiles.length === 0) return [`No built HTML files found under ${distVersionDir}`];

  const idsByHtmlRel = new Map();
  const refsByHtmlRel = new Map();
  const knownHtmlTargets = new Map();

  for (const htmlFile of htmlFiles) {
    const htmlRel = toPosixRel(distVersionDir, htmlFile);
    const { ids, refs } = scanHtmlDocument(readFileSync(htmlFile, "utf8"));
    idsByHtmlRel.set(htmlRel, ids);
    refsByHtmlRel.set(htmlRel, refs);
    registerHtmlRouteTarget(knownHtmlTargets, htmlRel);
  }

  for (const [htmlRel, refs] of refsByHtmlRel) {
    for (const ref of refs) {
      const rawUrl = ref.rawUrl;
      if (!rawUrl || /^(?:mailto:|tel:|data:|javascript:)/i.test(rawUrl)) continue;
      if (rawUrl.startsWith("//")) {
        errors.push(`${htmlRel}: protocol-relative external URL forbidden (${rawUrl})`);
        continue;
      }
      if (/^https?:\/\//i.test(rawUrl)) {
        const flagged = checkThirdPartyUrl(rawUrl, rules, errors, htmlRel);
        if (!flagged && ref.tag !== "a") {
          errors.push(`${htmlRel}: external asset request forbidden in <${ref.tag} ${ref.attr}> (${rawUrl})`);
        }
        continue;
      }

      const hashIdx = rawUrl.indexOf("#");
      const rawWithoutHash = hashIdx === -1 ? rawUrl : rawUrl.slice(0, hashIdx);
      const rawFragment = hashIdx === -1 ? "" : safeDecodeUri(rawUrl.slice(hashIdx + 1));
      const queryIdx = rawWithoutHash.indexOf("?");
      const rawPath = queryIdx === -1 ? rawWithoutHash : rawWithoutHash.slice(0, queryIdx);

      if (rawPath === "") {
        if (rawFragment && !idsByHtmlRel.get(htmlRel)?.has(rawFragment)) {
          errors.push(`${htmlRel}: broken heading anchor '${rawUrl}' (missing #${rawFragment})`);
        }
        continue;
      }

      const resolved = resolveInternalRouteTarget(rawPath, htmlRel, basePath);
      if (resolved.error) {
        errors.push(`${htmlRel}: ${resolved.error}`);
        continue;
      }

      const route = resolved.route;
      const decodedRoute = safeDecodeUri(route);
      const targetHtmlRel = knownHtmlTargets.get(route) ?? knownHtmlTargets.get(decodedRoute);
      if (targetHtmlRel) {
        if (rawFragment && !idsByHtmlRel.get(targetHtmlRel)?.has(rawFragment)) {
          errors.push(`${htmlRel}: broken heading anchor '${rawUrl}' (missing #${rawFragment} in ${targetHtmlRel})`);
        }
        continue;
      }

      const cleanDiskRel = decodedRoute.replace(/^\/+/, "");
      const hasNonHtmlExt = /\.[A-Za-z0-9]+$/.test(cleanDiskRel) && !cleanDiskRel.endsWith(".html");
      if (hasNonHtmlExt && existsSync(resolve(distVersionDir, cleanDiskRel))) {
        if (rawFragment) errors.push(`${htmlRel}: anchor fragment '${rawUrl}' targets non-HTML asset '${cleanDiskRel}'`);
        continue;
      }
      errors.push(`${htmlRel}: broken internal link '${rawUrl}' -> missing target '${route}'`);
    }
  }
  return errors;
}

function hasFrontMatterValue(value) {
  if (typeof value === "string") return value.trim().length > 0;
  if (Array.isArray(value)) return value.length > 0;
  return value !== undefined && value !== null;
}

/** Checks that every content page under the configured roots carries all required front-matter keys. */
export function checkSiteFrontMatter(contentRoots, { repoRoot, rules }) {
  const errors = [];
  const requiredKeys = rules.required_front_matter_keys ?? [];
  const validDocTypes = new Set(rules.valid_doc_types ?? []);
  for (const rootDir of contentRoots) {
    if (!existsSync(rootDir)) {
      errors.push(`Configured docs content root does not exist: ${toPosixRel(repoRoot, rootDir)}`);
      continue;
    }
    const pages = walkFiles(rootDir, (p) => /\.mdx?$/.test(p));
    if (pages.length === 0) {
      errors.push(`Configured docs content root contains no pages: ${toPosixRel(repoRoot, rootDir)}`);
      continue;
    }
    for (const pagePath of pages) {
      const rel = toPosixRel(repoRoot, pagePath);
      const raw = readFileSync(pagePath, "utf8");
      if (!/^---\r?\n[\s\S]*?\r?\n---(?:\r?\n|$)/.test(raw)) {
        errors.push(`${rel}: missing YAML front matter`);
        continue;
      }
      const parsed = frontmatter(raw);
      const data = parsed.data ?? {};
      for (const key of requiredKeys) {
        if (!hasFrontMatterValue(data[key])) errors.push(`${rel}: front matter lacks required key '${key}'`);
      }
      if (typeof data.type === "string" && !validDocTypes.has(data.type)) {
        errors.push(`${rel}: invalid doc type '${data.type}'`);
      }
    }
  }
  return errors;
}

function scanTextForAnchorsAndThirdParty(text, rel, rules, errors) {
  for (const anchorHit of findAllPlanningAnchors(text, rules, { includeDesignPaths: true })) {
    errors.push(`${rel}: internal plan/design anchor '${anchorHit}' leaked into docs site`);
  }
  const cdnHost = findBannedCdnHost(text, rules);
  if (cdnHost) {
    errors.push(`${rel}: banned CDN or analytics host (${cdnHost})`);
  } else {
    const tpHit = findThirdPartyViolation(text, rules);
    if (tpHit) errors.push(`${rel}: third-party script, font or analytics reference forbidden (${tpHit})`);
  }
}

function scanContentHygiene(text, rel, rules, errors) {
  for (const msg of findHygieneViolations(text, rules, { includeNonexistentCli: true })) {
    errors.push(`${rel}: ${msg}`);
  }
  const identHit = findInternalIdentifier(text, rules);
  if (identHit) {
    errors.push(`${rel}: internal identifier '${identHit}' leaked into docs page`);
  }
}

/** Checks content pages, site components, and generated outputs for anchor leaks and hygiene rules. */
export function checkSiteContentAndAssets({
  docsRoot = defaultDocsRoot,
  repoRoot = resolveRepoRoot(docsRoot),
  contentRoots,
  distVersionDir,
  rules,
}) {
  const errors = [];
  for (const rootDir of contentRoots) {
    for (const filePath of walkFiles(rootDir, (p) => /\.mdx?$/.test(p))) {
      const rel = toPosixRel(repoRoot, filePath);
      const text = readFileSync(filePath, "utf8");
      scanTextForAnchorsAndThirdParty(text, rel, rules, errors);
      scanContentHygiene(text, rel, rules, errors);
    }
  }

  const componentFiles = [
    resolve(docsRoot, "source.config.ts"),
    resolve(docsRoot, "vite.config.ts"),
    ...walkFiles(resolve(docsRoot, "src"), (p) => /\.(?:[cm]?[jt]sx?|css|mdx?)$/.test(p)),
  ];
  for (const filePath of componentFiles) {
    if (!existsSync(filePath)) continue;
    const rel = toPosixRel(repoRoot, filePath);
    const text = readFileSync(filePath, "utf8");
    scanTextForAnchorsAndThirdParty(text, rel, rules, errors);
    scanContentHygiene(text, rel, rules, errors);
  }

  if (existsSync(distVersionDir)) {
    for (const filePath of walkFiles(distVersionDir, (p) => /\.(?:md|html|txt|json)$/.test(p))) {
      const rel = toPosixRel(repoRoot, filePath);
      const raw = readFileSync(filePath, "utf8");
      const text = filePath.endsWith(".html") ? extractHtmlAuditableText(raw) : raw;
      scanTextForAnchorsAndThirdParty(text, rel, rules, errors);
      if (filePath.endsWith(".md") || filePath.endsWith(".txt") || filePath.endsWith(".html")) {
        scanContentHygiene(text, rel, rules, errors);
      }
    }
  } else {
    errors.push(`Missing built docs output directory for asset scan: ${toPosixRel(repoRoot, distVersionDir)}`);
  }
  return errors;
}

function runNodeScriptOrThrow(cwd, scriptPath, args, label) {
  const res = spawnSync(process.execPath, [scriptPath, ...args], { cwd, env: process.env, stdio: "inherit" });
  if (res.status !== 0) throw new Error(`${label} failed with exit code ${res.status ?? 1}`);
}

function parseCheckArgs(argv) {
  let version = "next";
  let basePath;
  let outDir;
  let checkOnly = false;
  const assign = { version: (v) => { version = v; }, "base-path": (v) => { basePath = v; }, outDir: (v) => { outDir = v; } };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === "--check-only") {
      checkOnly = true;
      continue;
    }
    const eqIdx = token.indexOf("=");
    const key = eqIdx === -1 ? token.replace(/^--/, "") : token.slice(2, eqIdx);
    const setter = assign[key];
    if (!setter) continue;
    if (eqIdx !== -1) setter(token.slice(eqIdx + 1));
    else if (argv[i + 1] !== undefined) setter(argv[++i]);
  }
  return { version, basePath, outDir, checkOnly };
}

/** Runs the full `resources/docs` check sequence or validates an already-built directory (`--check-only`). */
export function runDocsSiteCheck({
  docsRoot = defaultDocsRoot,
  repoRoot = resolveRepoRoot(docsRoot),
  version = "next",
  basePath,
  outDir,
  checkOnly = false,
} = {}) {
  const safeVersion = assertSafeVersionId(version);
  const config = resolveDocsRuntimeConfig({ repoRoot, version: safeVersion, basePath });
  const distRoot = outDir ? resolve(docsRoot, outDir) : resolve(docsRoot, "dist");
  const distVersionDir = resolve(distRoot, safeVersion);

  if (!checkOnly) {
    runNodeScriptOrThrow(docsRoot, resolve(docsRoot, "node_modules", "typescript", "bin", "tsc"), ["--noEmit"], "typecheck");
    const buildArgs = ["build", "--version", safeVersion];
    if (basePath !== undefined) buildArgs.push("--base-path", config.basePath);
    if (outDir) buildArgs.push("--outDir", distRoot);
    runNodeScriptOrThrow(docsRoot, resolve(docsRoot, "scripts", "cli.mjs"), buildArgs, "docs build");
  }

  const rules = loadDocsRules(repoRoot);
  const contentRoots = discoverDocsContentRoots(docsRoot);
  const errors = [
    ...checkBuiltHtmlLinksAndAnchors(distVersionDir, { basePath: config.basePath, rules }),
    ...checkSiteFrontMatter(contentRoots, { repoRoot, rules }),
    ...checkSiteContentAndAssets({ docsRoot, repoRoot, contentRoots, distVersionDir, rules }),
  ];
  if (errors.length > 0) {
    throw new Error(`Docs site check failed with ${errors.length} issue(s):\n${errors.map((l) => `- ${l}`).join("\n")}`);
  }
  console.log(`Docs site check passed (${contentRoots.length} content root(s), basePath="${config.basePath}", dist=${toPosixRel(repoRoot, distVersionDir)})`);
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  try {
    runDocsSiteCheck(parseCheckArgs(process.argv.slice(2)));
  } catch (err) {
    console.error(err instanceof Error ? err.message : err);
    process.exit(1);
  }
}
