// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// ARCH-009 (docs/design/03, design/36 section 2): no product, company or vendor name, brand
// domain, host or address in source code outside the brand manifest. The values, and the files
// a generator writes, come from contracts/interface/generated/brand-literals.json, which
// grdr-interface-gen writes from the one brand loader in grdr-schema; a partner's rebrand is
// checked against the partner's own names.

import { maskRustComments, stripTestItems } from "./rust-scan.mjs";

export const BRAND_LITERALS_FILE = "contracts/interface/generated/brand-literals.json";
export const BRAND_ALLOW_FILE = "contracts/brand-literals-allow.toml";
export const BRAND_ALLOW_SCHEMA = "grdr.brand-literals-allow.v2";
const BRAND_LITERALS_SCHEMA = "grdr.brand-literals.v1";

const SOURCE_ROOTS = ["bpf/", "crates/", "deploy/helm/", "deploy/packaging/", "desktop/", "platform/", "programs/", "sdk/", "web/"];
const TEST_PATH =
  /(^|\/)(tests?|Tests|__tests__|e2e|fixtures|testdata)\/|(^|\/)tests?\.rs$|_tests?\.(rs|py|go)$|\.(test|spec)\.[cm]?[jt]sx?$|\.d\.ts$|(^|\/)(test_[^/]*|conftest)\.py$/;
const OWNER = /^#\d+$/;

function blankRange(text, start, end) {
  return text.slice(start, end).replace(/[^\r\n]/g, " ");
}

function blankSpans(text, spans) {
  let out = "";
  let last = 0;
  for (const [start, end] of spans) {
    out += text.slice(last, start) + blankRange(text, start, end);
    last = end;
  }
  return out + text.slice(last);
}

/** Blanks `//` and block comments in C-family sources (TypeScript, JavaScript, Go, Swift), keeping strings. */
export function maskScriptComments(text) {
  const spans = [];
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
      spans.push([i, end]);
      i = end;
    } else {
      i += 1;
    }
  }
  return blankSpans(text, spans);
}

function matchHeredoc(line, start) {
  if (line[start + 2] === "<") return null;
  const rest = line.slice(start + 2);
  const m = rest.match(
    /^(-?)\s*(?:'([A-Za-z0-9_-]+)'|"([A-Za-z0-9_-]+)"|\\([A-Za-z0-9_-]+)|([A-Za-z0-9_-]+))/,
  );
  if (!m) return null;
  return { stripTabs: m[1] === "-", delim: m[2] ?? m[3] ?? m[4] ?? m[5] };
}

function scanHashLine(line, { quote = "", requireSpaceBeforeHash = true, detectHeredoc = false } = {}) {
  let heredoc = null;
  let commentAt = -1;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (quote === '"' && ch === "\\") i += 1;
      else if (ch === quote) quote = "";
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (detectHeredoc && ch === "<" && line[i + 1] === "<") {
      const next = matchHeredoc(line, i);
      if (next) heredoc = next;
      i += 1;
    } else if (ch === "#" && (!requireSpaceBeforeHash || i === 0 || /\s/.test(line[i - 1]))) {
      commentAt = i;
      break;
    }
  }
  const code = commentAt >= 0 ? line.slice(0, commentAt) : line;
  return { quote, commentAt, heredoc, code };
}

/** Blanks `#` comments (Python, shell, PowerShell) without treating `\` as escape in `'...'`, carrying quotes across lines and leaving heredocs unmasked. */
export function maskHashComments(text) {
  const spans = [];
  let offset = 0;
  let quote = "";
  let heredoc = null;
  for (const rawLine of text.split("\n")) {
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    if (heredoc) {
      const candidate = heredoc.stripTabs ? line.replace(/^\t+/, "") : line;
      if (candidate === heredoc.delim) heredoc = null;
      offset += rawLine.length + 1;
      continue;
    }
    const scan = scanHashLine(line, { quote, detectHeredoc: true });
    if (scan.commentAt >= 0) spans.push([offset + scan.commentAt, offset + line.length]);
    quote = scan.quote;
    heredoc = scan.heredoc;
    offset += rawLine.length + 1;
  }
  return blankSpans(text, spans);
}

const YAML_BLOCK_SCALAR_END = /[|>](?:[+-]\d*|\d+[+-]?)?\s*$/;

/** YAML comments: carries quotes across lines and skips `#` inside indented block scalars (`|`, `>`, `|2-`, etc.). */
export function maskYamlComments(text) {
  const spans = [];
  let offset = 0;
  let quote = "";
  let blockIndent = -1;
  for (const rawLine of text.split("\n")) {
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    const indent = line.match(/^[ \t]*/)[0].length;
    if (blockIndent >= 0) {
      if (line.trim() === "" || indent > blockIndent) {
        offset += rawLine.length + 1;
        continue;
      }
      blockIndent = -1;
    }
    const scan = scanHashLine(line, { quote });
    if (scan.commentAt >= 0) spans.push([offset + scan.commentAt, offset + line.length]);
    if (!scan.quote && /^\s*(?:[^:#\n]+:|-\s*)[^#\n]*[|>](?:[+-]\d*|\d+[+-]?)?\s*$/.test(scan.code)) {
      const noQuotes = scan.code.replace(/"(?:\\.|[^"\\])*"|'[^']*'/g, "");
      if (YAML_BLOCK_SCALAR_END.test(noQuotes)) blockIndent = indent;
    }
    quote = scan.quote;
    offset += rawLine.length + 1;
  }
  return blankSpans(text, spans);
}

/** TOML comments: skips `#` inside single-line and multiline (`"""` / `'''`) strings. */
export function maskTomlComments(text) {
  const spans = [];
  let offset = 0;
  let multiline = "";
  for (const rawLine of text.split("\n")) {
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    let quote = "";
    for (let i = 0; i < line.length; i += 1) {
      const ch = line[i];
      if (multiline) {
        if (multiline === '"""' && ch === "\\") {
          i += 1;
        } else if (line.startsWith(multiline, i)) {
          i += 2;
          multiline = "";
        }
      } else if (quote) {
        if (quote === '"' && ch === "\\") i += 1;
        else if (ch === quote) quote = "";
      } else if (line.startsWith('"""', i) || line.startsWith("'''", i)) {
        multiline = line.slice(i, i + 3);
        i += 2;
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === "#") {
        spans.push([offset + i, offset + line.length]);
        break;
      }
    }
    offset += rawLine.length + 1;
  }
  return blankSpans(text, spans);
}

function stripGoTemplateComments(text) {
  const spans = [];
  let i = 0;
  let inAction = false;
  let quote = "";
  while (i < text.length) {
    if (!inAction) {
      if (text.startsWith("{{", i)) {
        inAction = true;
        i += text[i + 2] === "-" ? 3 : 2;
      } else {
        i += 1;
      }
      continue;
    }
    if (quote) {
      if (quote === '"' && text[i] === "\\") i += 2;
      else if (text[i] === quote) {
        quote = "";
        i += 1;
      } else {
        i += 1;
      }
      continue;
    }
    if (text[i] === '"' || text[i] === "`" || text[i] === "'") {
      quote = text[i];
      i += 1;
      continue;
    }
    if (text.startsWith("/*", i)) {
      const end = text.indexOf("*/", i + 2);
      const stop = end < 0 ? text.length : end + 2;
      spans.push([i, stop]);
      i = stop;
      continue;
    }
    if (text.startsWith("}}", i)) {
      inAction = false;
      i += 2;
      continue;
    }
    i += 1;
  }
  return blankSpans(text, spans);
}

// Helm templates: blank Go template comments (skipping quoted strings) before masking YAML comments.
export function maskHelmComments(text) {
  return maskYamlComments(stripGoTemplateComments(text));
}

/** PowerShell: `<# ... #>` blocks, then `#` comments. */
export function maskPowerShellComments(text) {
  return maskHashComments(maskDelimited(text, "<#", "#>"));
}

/** systemd units and Windows INF files: whole lines starting with `#` or `;`. */
export function maskUnitComments(text) {
  return text.replace(/^[ \t]*[#;].*$/gm, (line) => line.replace(/[^\r\n]/g, " "));
}

/** XML and HTML: `<!-- ... -->`. */
export function maskXmlComments(text) {
  return maskDelimited(text, "<!--", "-->");
}

function maskDelimited(text, open, close) {
  const spans = [];
  let i = text.indexOf(open);
  while (i >= 0) {
    const end = text.indexOf(close, i + open.length);
    const stop = end < 0 ? text.length : end + close.length;
    spans.push([i, stop]);
    i = text.indexOf(open, stop);
  }
  return blankSpans(text, spans);
}

const MASKERS = new Map([
  ...["ts", "tsx", "js", "mjs", "cjs", "go", "swift"].map((ext) => [ext, maskScriptComments]),
  ["rs", (text) => maskRustComments(stripTestItems(text).prod)],
  ["py", maskHashComments],
  ["sh", maskHashComments],
  ["ps1", maskPowerShellComments],
  ...["service", "socket", "inf"].map((ext) => [ext, maskUnitComments]),
  ...["html", "wxs", "wixproj", "plist"].map((ext) => [ext, maskXmlComments]),
]);

/** The comment masker for `file`; a `.in` template uses the masker of the file it renders. */
function maskerFor(file) {
  const name = file.endsWith(".in") ? file.slice(0, -3) : file;
  const dot = name.lastIndexOf(".");
  const ext = dot > name.lastIndexOf("/") ? name.slice(dot + 1) : "";
  if (file.startsWith("deploy/helm/") && (["yaml", "yml", "tpl"].includes(ext) || file.endsWith(".txt.in"))) {
    return ext === "txt" ? (text) => text : maskHelmComments;
  }
  const base = MASKERS.get(ext);
  if (base) return base;
  if (!file.endsWith(".in")) return undefined;
  if (["yaml", "yml"].includes(ext)) return maskYamlComments;
  if (ext === "toml") return maskTomlComments;
  if (ext === "conf" || /\/(?:pre|post)install$/.test(name)) return maskHashComments;
  if (["xml", "admx", "adml", "mobileconfig", "template"].includes(ext)) {
    return maskXmlComments;
  }
  return (text) => text;
}

/**
 * The scan inputs: the literal list and generated files from `brand-literals.json` and the
 * exceptions from the allow-list. Throws when the literal file is missing or malformed, so a
 * caller fails closed.
 */
export function loadBrandScan(literalsDoc, allowCfg = {}) {
  if (literalsDoc?.schema !== BRAND_LITERALS_SCHEMA || !Array.isArray(literalsDoc.literals) || literalsDoc.literals.length === 0) {
    throw new Error(`ARCH-009: ${BRAND_LITERALS_FILE} is missing or is not ${BRAND_LITERALS_SCHEMA}; run grdr-interface-gen`);
  }
  const literals = literalsDoc.literals
    .map(({ value, key }) => ({ value: String(value), key: String(key), lower: String(value).toLowerCase() }))
    .sort((a, b) => b.value.length - a.value.length);
  return {
    literals,
    generated: new Set(Array.isArray(literalsDoc.generated) ? literalsDoc.generated : []),
    allowCfg,
  };
}

/** Whether `file` is product source of a scanned type, before the generated files are excepted. */
export function isScanCandidate(file) {
  return SOURCE_ROOTS.some((root) => file.startsWith(root)) && maskerFor(file) !== undefined && !TEST_PATH.test(file);
}

/** Whether `file` is product source ARCH-009 scans. */
export function isScannedSource(file, scan) {
  return isScanCandidate(file) && !scan.generated.has(file);
}

function genericPhrases(scan) {
  const entries = Array.isArray(scan.allowCfg?.generic) ? scan.allowCfg.generic : [];
  return entries.map((entry) => String(entry.phrase ?? "").toLowerCase()).filter(Boolean);
}

/** Every literal occurrence on one line, longest literal first, each counted once. */
function lineHits(line, literals, phrases) {
  let lower = line.toLowerCase();
  for (const phrase of phrases) lower = lower.replaceAll(phrase, " ".repeat(phrase.length));
  const hits = [];
  for (const literal of literals) {
    let at = lower.indexOf(literal.lower);
    while (at >= 0) {
      hits.push(literal);
      lower = lower.slice(0, at) + " ".repeat(literal.lower.length) + lower.slice(at + literal.lower.length);
      at = lower.indexOf(literal.lower, at + literal.lower.length);
    }
  }
  return hits;
}

/**
 * Every brand literal in `sources` ({ file, content }), as `{ file, line, value, key }`. Names
 * match without regard to case, so `guardrails` in a path or `GuardrailsMark` in an identifier
 * is found as well. Comments are skipped; string literals are not.
 */
export function findBrandLiterals(sources, scan) {
  const phrases = genericPhrases(scan);
  const hits = [];
  for (const { file, content } of sources) {
    const mask = maskerFor(file) ?? ((text) => text);
    mask(content)
      .split(/\r?\n/)
      .forEach((line, idx) => {
        for (const literal of lineHits(line, scan.literals, phrases)) {
          hits.push({ file, line: idx + 1, value: literal.value, key: literal.key });
        }
      });
  }
  return hits;
}

function entryErrors(scan) {
  const errors = [];
  const { allowCfg } = scan;
  if (allowCfg?.schema !== BRAND_ALLOW_SCHEMA) {
    errors.push(`ARCH-009: ${BRAND_ALLOW_FILE} declares schema ${allowCfg?.schema}; expected ${BRAND_ALLOW_SCHEMA}`);
  }
  const known = new Set(scan.literals.map((lit) => lit.value));
  for (const entry of Array.isArray(allowCfg?.allow) ? allowCfg.allow : []) {
    const where = `${BRAND_ALLOW_FILE} entry ${entry.path ?? JSON.stringify(entry)}`;
    if (!entry.path || !entry.reason) errors.push(`ARCH-009: ${where} needs path, owner and reason`);
    if (!OWNER.test(String(entry.owner ?? ""))) errors.push(`ARCH-009: ${where} owner must be an issue such as "#123"`);
    if (!Array.isArray(entry.values) || entry.values.length === 0 || !Number.isInteger(entry.count) || entry.count < 1) {
      errors.push(`ARCH-009: ${where} must pin values (the brand values it holds) and count (how many)`);
    } else {
      for (const value of entry.values.filter((v) => !known.has(v))) {
        errors.push(`ARCH-009: ${where} pins "${value}", which is not a brand value`);
      }
    }
  }
  for (const generic of Array.isArray(allowCfg?.generic) ? allowCfg.generic : []) {
    const phrase = String(generic.phrase ?? "").toLowerCase();
    const inner = scan.literals.filter((lit) => phrase.includes(lit.lower));
    if (!generic.reason || inner.length === 0 || inner.some((lit) => lit.lower === phrase)) {
      errors.push(`ARCH-009: ${BRAND_ALLOW_FILE} generic phrase "${generic.phrase}" needs a reason and must be longer than the brand value it holds`);
    }
  }
  return errors;
}

function pinErrors(entry, hits) {
  const found = new Map();
  for (const hit of hits) found.set(hit.value, (found.get(hit.value) ?? 0) + 1);
  const pinned = new Set(entry.values);
  const errors = [];
  for (const hit of hits.filter((h) => !pinned.has(h.value))) {
    errors.push(`ARCH-009: ${hit.file}:${hit.line} adds the brand value "${hit.value}" (${hit.key}) to an allow-listed file; read it from the brand manifest`);
  }
  for (const value of entry.values.filter((v) => !found.has(v))) {
    errors.push(`ARCH-009: ${BRAND_ALLOW_FILE} pins "${value}" for ${entry.path}, which no longer holds it; remove it from values`);
  }
  if (hits.length > entry.count) {
    errors.push(`ARCH-009: ${entry.path} holds ${hits.length} brand literals but ${BRAND_ALLOW_FILE} pins ${entry.count}; read the new ones from the brand manifest`);
  } else if (hits.length < entry.count && hits.length > 0) {
    errors.push(`ARCH-009: ${entry.path} holds ${hits.length} brand literals; lower count in ${BRAND_ALLOW_FILE} from ${entry.count} to ${hits.length}`);
  }
  return errors;
}

/**
 * ARCH-009 errors. A hit in an unlisted file fails. A listed file must hold exactly its pinned
 * values and count, so the list only shrinks. With `stale` (the whole tree is in `sources`), an
 * entry whose file holds no literal, or is not scanned, fails too.
 */
export function validateBrandLiterals(sources, scan, { stale = true } = {}) {
  const errors = entryErrors(scan);
  const entries = new Map((Array.isArray(scan.allowCfg?.allow) ? scan.allowCfg.allow : []).map((e) => [e.path, e]));
  const scanned = sources.filter(({ file }) => isScannedSource(file, scan));
  const byFile = new Map(scanned.map(({ file }) => [file, []]));
  for (const hit of findBrandLiterals(scanned, scan)) byFile.get(hit.file).push(hit);
  for (const [file, hits] of byFile) {
    const entry = entries.get(file);
    if (entry && Array.isArray(entry.values)) {
      if (hits.length > 0) errors.push(...pinErrors(entry, hits));
      continue;
    }
    for (const hit of hits) {
      errors.push(`ARCH-009: ${hit.file}:${hit.line} contains the brand value "${hit.value}" (${hit.key}); read it from the brand manifest`);
    }
  }
  if (!stale) return errors;
  for (const [path] of entries) {
    const hits = byFile.get(path);
    if (hits === undefined || hits.length === 0) {
      errors.push(`ARCH-009: ${BRAND_ALLOW_FILE} lists ${path}, which is not scanned or has no brand literal any more; remove the entry`);
    }
  }
  return errors;
}
