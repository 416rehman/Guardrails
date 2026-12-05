// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// ARCH-009 (docs/design/03, design/36 section 2): no product, company or vendor name, brand
// domain, host or address in source code outside the brand manifest. The values come from the
// manifest itself, so a partner's rebrand is checked against the partner's own names.

import { maskRustComments, stripTestItems } from "./rust-scan.mjs";

export const BRAND_MANIFEST = "contracts/interface/brand/brand.toml";
export const BRAND_ALLOW_FILE = "contracts/brand-literals-allow.toml";
export const BRAND_ALLOW_SCHEMA = "grdr.brand-literals-allow.v1";

// Repository paths and design tokens, not names.
const UNSCANNED_TABLES = new Set(["assets", "tokens"]);
// Class A wire identity and the licence id are not brand names.
const UNSCANNED_KEYS = new Set(["schema", "identity.namespace", "legal.licence"]);
// Lowercase machine names (`grdr-daemon`, `wsl-guest`) are built from the Class A namespace or
// from generic words; ARCH-009 targets names a person reads and the domain.
const MACHINE_TOKEN = /^[a-z0-9][a-z0-9._/-]*$/;
const SOURCE_ROOTS = ["bpf/", "crates/", "desktop/", "platform/", "programs/", "sdk/", "web/"];
const SOURCE_FILE = /\.(rs|ts|tsx|js|mjs|cjs)$/;
const TEST_PATH = /(^|\/)(tests?|__tests__|e2e|fixtures|testdata)\/|(^|\/)tests?\.rs$|_tests?\.rs$|\.(test|spec)\.[cm]?[jt]sx?$|\.d\.ts$/;
const GENERATED_MARK = "@generated";

function scalarEntries(manifest) {
  const out = [];
  for (const [table, body] of Object.entries(manifest)) {
    if (typeof body !== "object" || body === null) {
      out.push([table, body]);
      continue;
    }
    if (UNSCANNED_TABLES.has(table)) continue;
    for (const [key, raw] of Object.entries(body)) {
      const value = raw && typeof raw === "object" && "value" in raw ? raw.value : raw;
      out.push([`${table}.${key}`, value]);
    }
  }
  return out;
}

/** The literal values ARCH-009 looks for, longest first, each with the manifest key it came from. */
export function brandLiteralValues(manifest) {
  const domain = String(manifest.identity?.domain ?? "");
  if (!domain) throw new Error(`ARCH-009: ${BRAND_MANIFEST} has no identity.domain`);
  const reverseDomain = domain.split(".").reverse().join(".");
  const onDomain = (value) => value.includes(domain) || value.includes(reverseDomain);
  const found = new Map([
    [domain, "identity.domain"],
    [reverseDomain, "identity.domain (reversed)"],
  ]);
  for (const [key, value] of scalarEntries(manifest)) {
    if (typeof value !== "string" || UNSCANNED_KEYS.has(key)) continue;
    const text = value.trim();
    if (!text || /^\d+$/.test(text)) continue;
    if (MACHINE_TOKEN.test(text) && !onDomain(text)) continue;
    if (!found.has(text)) found.set(text, key);
  }
  return [...found.entries()]
    .map(([value, key]) => ({ value, key, lower: value.toLowerCase() }))
    .sort((a, b) => b.value.length - a.value.length);
}

function blankRange(text, start, end) {
  return text.slice(start, end).replace(/[^\r\n]/g, " ");
}

/** Blanks `//` and block comments in TypeScript or JavaScript, keeping string contents. */
export function maskScriptComments(text) {
  let out = "";
  let last = 0;
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"' || ch === "'" || ch === "`") {
      let j = i + 1;
      while (j < text.length && text[j] !== ch) j += text[j] === "\\" ? 2 : 1;
      i = j + 1;
      continue;
    }
    let end = -1;
    if (ch === "/" && text[i + 1] === "/") {
      end = text.indexOf("\n", i);
      if (end < 0) end = text.length;
    } else if (ch === "/" && text[i + 1] === "*") {
      end = text.indexOf("*/", i + 2);
      end = end < 0 ? text.length : end + 2;
    }
    if (end > i) {
      out += text.slice(last, i) + blankRange(text, i, end);
      last = end;
      i = end;
    } else {
      i += 1;
    }
  }
  return out + text.slice(last);
}

/** Whether `file` is product source ARCH-009 scans. */
export function isScannedSource(file) {
  return (
    SOURCE_ROOTS.some((root) => file.startsWith(root)) &&
    SOURCE_FILE.test(file) &&
    !TEST_PATH.test(file) &&
    !file.includes("generated")
  );
}

function codeOf(file, content) {
  if (content.slice(0, 400).includes(GENERATED_MARK)) return "";
  return file.endsWith(".rs") ? maskRustComments(stripTestItems(content).prod) : maskScriptComments(content);
}

/**
 * Every brand literal in `sources` ({ file, content }), as `{ file, line, value, key }`. Names
 * match without regard to case, so `guardrails` in a path or `GuardrailsMark` in an identifier
 * is found as well.
 */
export function findBrandLiterals(sources, literals) {
  const hits = [];
  for (const { file, content } of sources) {
    const lines = codeOf(file, content).split(/\r?\n/);
    lines.forEach((line, idx) => {
      if (line.includes("SPDX-")) return;
      const lower = line.toLowerCase();
      const literal = literals.find((lit) => lower.includes(lit.lower));
      if (literal) hits.push({ file, line: idx + 1, value: literal.value, key: literal.key });
    });
  }
  return hits;
}

/**
 * ARCH-009 errors: hits in files the allow-list does not name, and, with `stale` (the whole tree
 * is scanned), allow-list entries that no longer match any hit, so the list shrinks as files are
 * fixed.
 */
export function validateBrandLiterals(sources, manifest, allowCfg, { stale = true } = {}) {
  const literals = brandLiteralValues(manifest);
  const entries = Array.isArray(allowCfg?.allow) ? allowCfg.allow : [];
  const errors = [];
  if (allowCfg?.schema !== undefined && allowCfg.schema !== BRAND_ALLOW_SCHEMA) {
    errors.push(`ARCH-009: ${BRAND_ALLOW_FILE} declares schema ${allowCfg.schema}; expected ${BRAND_ALLOW_SCHEMA}`);
  }
  for (const entry of entries) {
    if (!entry.path || !entry.owner || !entry.reason) {
      errors.push(`ARCH-009: ${BRAND_ALLOW_FILE} entry ${JSON.stringify(entry)} needs path, owner and reason`);
    }
  }
  const allowed = new Map(entries.map((entry) => [entry.path, 0]));
  const scanned = sources.filter(({ file }) => isScannedSource(file));
  for (const hit of findBrandLiterals(scanned, literals)) {
    if (allowed.has(hit.file)) {
      allowed.set(hit.file, allowed.get(hit.file) + 1);
      continue;
    }
    errors.push(
      `ARCH-009: ${hit.file}:${hit.line} contains the brand value "${hit.value}" (${hit.key}); read it from the brand manifest`,
    );
  }
  if (!stale) return errors;
  for (const [path, count] of allowed) {
    if (count === 0) errors.push(`ARCH-009: ${BRAND_ALLOW_FILE} lists ${path}, which has no brand literal any more; remove the entry`);
  }
  return errors;
}
