// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_RULES_PATH = path.resolve(THIS_DIR, "..", "contracts", "interface", "docs-rules.json");
const DEFAULT_RULES_CONTRACT = existsSync(DEFAULT_RULES_PATH)
  ? JSON.parse(readFileSync(DEFAULT_RULES_PATH, "utf8"))
  : null;

/** Relocated `docs/` paths listed in `contracts/interface/docs-rules.json`. */
export const RELOCATED_DOCS_PATHS = (DEFAULT_RULES_CONTRACT?.relocated_data_citations?.relocations ?? []).map(
  (entry) => entry.old_path,
);

function isAsciiDigit(code) {
  return code >= 48 && code <= 57;
}

function isWordCode(code) {
  return isAsciiDigit(code) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95;
}

function isLowerCode(code) {
  return code >= 97 && code <= 122;
}

function isUpperOrUnderscore(code) {
  return (code >= 65 && code <= 90) || code === 95;
}

function isWhitespaceCode(code) {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12 || code === 11;
}

function hasWordBoundaryBefore(text, idx) {
  return idx <= 0 || !isWordCode(text.charCodeAt(idx - 1));
}

function hasWordBoundaryAfter(text, endIdx) {
  return endIdx >= text.length || !isWordCode(text.charCodeAt(endIdx));
}

function hasEdgeBoundaryBefore(text, idx, forbidDotOrDigit) {
  if (!forbidDotOrDigit) return hasWordBoundaryBefore(text, idx);
  if (idx <= 0) return true;
  const prev = text.charCodeAt(idx - 1);
  return !isAsciiDigit(prev) && prev !== 46;
}

function hasEdgeBoundaryAfter(text, endIdx, forbidDotOrDigit) {
  if (!forbidDotOrDigit) return hasWordBoundaryAfter(text, endIdx);
  if (endIdx >= text.length) return true;
  const next = text.charCodeAt(endIdx);
  return !isAsciiDigit(next) && next !== 46;
}

function readDigitsEnd(text, startIdx) {
  let pos = startIdx;
  while (pos < text.length && isAsciiDigit(text.charCodeAt(pos))) pos += 1;
  return pos;
}

function skipWhitespace(text, startIdx) {
  let pos = startIdx;
  while (pos < text.length && isWhitespaceCode(text.charCodeAt(pos))) pos += 1;
  return pos;
}

/** Loads `contracts/interface/docs-rules.json`, falling back to the repository copy when testing temp roots. */
export function loadDocsRulesContract(rootDir) {
  if (rootDir) {
    const candidate = path.resolve(rootDir, "contracts", "interface", "docs-rules.json");
    if (existsSync(candidate)) {
      return JSON.parse(readFileSync(candidate, "utf8"));
    }
  }
  if (!existsSync(DEFAULT_RULES_PATH)) {
    throw new Error(`Missing shared docs rules contract: ${DEFAULT_RULES_PATH}`);
  }
  return JSON.parse(readFileSync(DEFAULT_RULES_PATH, "utf8"));
}

function matchPrefixRule(text, rule) {
  const prefix = rule.prefix ?? "";
  if (!prefix) return null;
  let from = 0;
  while (from < text.length) {
    const idx = text.indexOf(prefix, from);
    if (idx === -1) return null;
    from = idx + 1;

    const forbidDotOrDigit = Boolean(rule.forbid_dot_or_digit_edge);
    if (!hasEdgeBoundaryBefore(text, idx, forbidDotOrDigit)) continue;

    const bodyStart = idx + prefix.length;
    const firstDigitsEnd = readDigitsEnd(text, bodyStart);
    const digitCount = firstDigitsEnd - bodyStart;
    if (digitCount === 0) continue;

    if (rule.digits_dash_digits) {
      if (text.charCodeAt(firstDigitsEnd) !== 45) continue;
      const secondDigitsEnd = readDigitsEnd(text, firstDigitsEnd + 1);
      if (secondDigitsEnd === firstDigitsEnd + 1) continue;
      if (!hasWordBoundaryAfter(text, secondDigitsEnd)) continue;
      return text.slice(idx, secondDigitsEnd);
    }

    if (typeof rule.min_value === "number" && typeof rule.max_value === "number") {
      if (text.charCodeAt(bodyStart) === 48) continue;
      if (!hasWordBoundaryAfter(text, firstDigitsEnd)) continue;
      const value = Number.parseInt(text.slice(bodyStart, firstDigitsEnd), 10);
      if (value >= rule.min_value && value <= rule.max_value) {
        return text.slice(idx, firstDigitsEnd);
      }
      continue;
    }

    if (typeof rule.min_digits === "number" && digitCount < rule.min_digits) continue;
    if (typeof rule.max_digits === "number" && digitCount > rule.max_digits) continue;

    let end = firstDigitsEnd;
    if (rule.optional_trailing_lower && end < text.length && isLowerCode(text.charCodeAt(end))) {
      end += 1;
    }
    if (!hasEdgeBoundaryAfter(text, end, forbidDotOrDigit)) continue;
    return text.slice(idx, end);
  }
  return null;
}

/** Matches design IDs (`D-xx`, `P1..P17`) or design paths (`docs/design/`, `dev-docs/design/`). */
export function matchDesignReference(text, rules) {
  if (typeof text !== "string" || !text) return null;
  for (const pathSub of rules.design_path_substrings ?? []) {
    if (text.includes(pathSub)) return pathSub;
  }
  for (const rule of rules.design_id_rules ?? []) {
    const hit = matchPrefixRule(text, rule);
    if (hit) return hit;
  }
  return null;
}

/** Matches leaked internal planning labels, design IDs, and optionally design paths (returns first match). */
export function matchPlanningAnchor(text, rules, { includeDesignPaths = true } = {}) {
  const hits = findAllPlanningAnchors(text, rules, { includeDesignPaths });
  return hits[0] ?? null;
}

/** Collects every distinct leaked planning label, design ID, and optional design path in `text`. */
export function findAllPlanningAnchors(text, rules, { includeDesignPaths = true } = {}) {
  if (typeof text !== "string" || !text) return [];
  const hits = new Set();
  for (const rule of [...(rules.design_id_rules ?? []), ...(rules.planning_label_rules ?? [])]) {
    const hit = matchPrefixRule(text, rule);
    if (hit) hits.add(hit);
  }
  if (includeDesignPaths) {
    for (const pathSub of rules.design_path_substrings ?? []) {
      if (text.includes(pathSub)) hits.add(pathSub);
    }
  }
  return Array.from(hits);
}

/** Finds any banned CDN hostname inside HTTP/HTTPS URLs of `text`. */
export function findBannedCdnHost(text, rules) {
  const banned = new Set((rules.banned_cdn_hosts ?? []).map((host) => host.toLowerCase()));
  for (const rawUrl of text.match(/https?:\/\/[^\s)>'"`]+/gi) ?? []) {
    const cleaned = rawUrl.replace(/[.,;:!?]+$/, "");
    try {
      const parsed = new URL(cleaned);
      if (banned.has(parsed.hostname.toLowerCase())) {
        return parsed.hostname;
      }
    } catch {}
  }
  return null;
}

/** Finds third-party analytics, font, or CDN references in text or URLs. */
export function findThirdPartyViolation(text, rules) {
  const lower = text.toLowerCase();
  for (const sub of rules.third_party_substrings ?? []) {
    if (lower.includes(sub.toLowerCase())) return sub;
  }
  for (const host of rules.banned_cdn_hosts ?? []) {
    if (lower.includes(host.toLowerCase())) return host;
  }
  return findBannedCdnHost(text, rules);
}

/** Returns true when `text` contains a single-line `curl ... | sh` / `bash` / `zsh` command. */
export function matchesPipeToShell(text, pipeRule) {
  const cmd = String(pipeRule?.command ?? "curl").toLowerCase();
  const shells = (pipeRule?.shells ?? ["bash", "zsh", "sh"]).map((s) => s.toLowerCase());
  const lower = text.toLowerCase();
  let from = 0;
  while (from < lower.length) {
    const idx = lower.indexOf(cmd, from);
    if (idx === -1) return false;
    from = idx + 1;
    if (!hasWordBoundaryBefore(lower, idx)) continue;
    if (idx + cmd.length < lower.length && isWordCode(lower.charCodeAt(idx + cmd.length))) continue;

    const lineEndIdx = lower.indexOf("\n", idx + cmd.length);
    const lineEnd = lineEndIdx === -1 ? lower.length : lineEndIdx;
    const pipeIdx = lower.indexOf("|", idx + cmd.length);
    if (pipeIdx === -1 || pipeIdx >= lineEnd) continue;

    let pos = skipWhitespace(lower, pipeIdx + 1);
    if (lower.startsWith("sudo", pos) && pos + 4 < lower.length && isWhitespaceCode(lower.charCodeAt(pos + 4))) {
      pos = skipWhitespace(lower, pos + 4);
    }
    for (const shell of shells) {
      if (lower.startsWith(shell, pos) && hasWordBoundaryAfter(lower, pos + shell.length)) {
        return true;
      }
    }
  }
  return false;
}

function containsWholeWord(text, word, caseInsensitive) {
  const haystack = caseInsensitive ? text.toLowerCase() : text;
  const needle = caseInsensitive ? word.toLowerCase() : word;
  let from = 0;
  while (from < haystack.length) {
    const idx = haystack.indexOf(needle, from);
    if (idx === -1) return false;
    from = idx + 1;
    if (hasWordBoundaryBefore(haystack, idx) && hasWordBoundaryAfter(haystack, idx + needle.length)) {
      return true;
    }
  }
  return false;
}

function matchesCliSequence(text, tokens) {
  if (!Array.isArray(tokens) || tokens.length === 0) return false;
  let from = 0;
  while (from < text.length) {
    const idx = text.indexOf(tokens[0], from);
    if (idx === -1) return false;
    from = idx + 1;
    let pos = idx + tokens[0].length;
    let matched = true;
    for (let i = 1; i < tokens.length; i += 1) {
      const wsStart = pos;
      pos = skipWhitespace(text, pos);
      if (pos === wsStart || !text.startsWith(tokens[i], pos)) {
        matched = false;
        break;
      }
      pos += tokens[i].length;
    }
    if (matched && hasWordBoundaryAfter(text, pos)) return true;
  }
  return false;
}

function matchesCliLine(text, commandTokens, requiredFlag) {
  if (!Array.isArray(commandTokens) || commandTokens.length === 0) return false;
  let from = 0;
  while (from < text.length) {
    const idx = text.indexOf(commandTokens[0], from);
    if (idx === -1) return false;
    from = idx + 1;
    let pos = idx + commandTokens[0].length;
    let matched = true;
    for (let i = 1; i < commandTokens.length; i += 1) {
      const wsStart = pos;
      pos = skipWhitespace(text, pos);
      if (pos === wsStart || !text.startsWith(commandTokens[i], pos)) {
        matched = false;
        break;
      }
      pos += commandTokens[i].length;
    }
    if (!matched) continue;
    const lineEndIdx = text.indexOf("\n", pos);
    const lineRest = lineEndIdx === -1 ? text.slice(pos) : text.slice(pos, lineEndIdx);
    const flagIdx = lineRest.indexOf(requiredFlag);
    if (flagIdx !== -1 && hasWordBoundaryAfter(lineRest, flagIdx + requiredFlag.length)) {
      return true;
    }
  }
  return false;
}

/** Returns hygiene and pipe-to-shell violation messages matched in `text`. */
export function findHygieneViolations(text, rules, { includeNonexistentCli = false } = {}) {
  const messages = [];
  for (const rule of rules.hygiene_rules ?? []) {
    if (rule.kind === "substring" && text.includes(rule.value)) {
      messages.push(rule.message);
    } else if (rule.kind === "word" && containsWholeWord(text, rule.value, Boolean(rule.case_insensitive))) {
      messages.push(rule.message);
    } else if (rule.kind === "cli_sequence" && matchesCliSequence(text, rule.tokens)) {
      messages.push(rule.message);
    }
  }
  if (rules.pipe_to_shell && matchesPipeToShell(text, rules.pipe_to_shell)) {
    messages.push(rules.pipe_to_shell.message);
  }
  if (includeNonexistentCli) {
    for (const rule of rules.nonexistent_cli_rules ?? []) {
      if (rule.kind === "cli_line" && matchesCliLine(text, rule.command, rule.required_flag)) {
        messages.push(rule.message);
      }
    }
  }
  return messages;
}

/** Finds any leaked internal Rust identifier in `text`. */
export function findInternalIdentifier(text, rules) {
  const idents = rules.internal_identifiers ?? {};
  for (const prefix of idents.prefixes ?? []) {
    let from = 0;
    while (from < text.length) {
      const idx = text.indexOf(prefix, from);
      if (idx === -1) break;
      from = idx + 1;
      if (!hasWordBoundaryBefore(text, idx)) continue;
      if (prefix.endsWith("_")) {
        let end = idx + prefix.length;
        while (end < text.length && isUpperOrUnderscore(text.charCodeAt(end))) end += 1;
        if (end > idx + prefix.length) return text.slice(idx, end);
      } else {
        return prefix;
      }
    }
  }
  for (const word of idents.words ?? []) {
    if (containsWholeWord(text, word, false)) return word;
  }
  return null;
}

/** Lists files under `dir` matching `extensions`, sorted deterministically by entry name. */
export function listFilesWithExtensions(dir, extensions, { excludeGenerated = false, recursive = true } = {}, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!recursive) continue;
      if (entry.name === "node_modules" || entry.name === "build" || entry.name === ".docusaurus") continue;
      if (excludeGenerated && entry.name === "_generated") continue;
      listFilesWithExtensions(full, extensions, { excludeGenerated, recursive }, out);
    } else if (entry.isFile() && extensions.some((ext) => entry.name.endsWith(ext))) {
      out.push(full);
    }
  }
  return out;
}

function collectCitationTargetFiles(root, citationRules) {
  const seen = new Set();
  const out = [];
  const addFile = (full) => {
    const resolved = path.resolve(full);
    if (!seen.has(resolved) && existsSync(resolved)) {
      seen.add(resolved);
      out.push(resolved);
    }
  };
  for (const rel of citationRules.root_files ?? []) {
    addFile(path.join(root, rel));
  }
  for (const [dirs, recursive] of [
    [citationRules.top_level_doc_dirs ?? [], false],
    [citationRules.recursive_dirs ?? [], true],
  ]) {
    for (const entry of dirs) {
      for (const full of listFilesWithExtensions(path.join(root, entry.dir), entry.extensions ?? [".md"], { recursive })) {
        addFile(full);
      }
    }
  }
  return out;
}

/** Checks governed docs for stale relocated paths and unqualified file citations using `docs-rules.json`. */
export function checkRelocatedDataCitations(root, rules = loadDocsRulesContract(root)) {
  const errors = [];
  const citationRules = rules?.relocated_data_citations;
  const relocations = citationRules?.relocations ?? [];
  if (relocations.length === 0) {
    errors.push("docs-rules: relocated_data_citations.relocations must not be empty");
    return errors;
  }

  const compiled = relocations.map((entry) => ({
    oldPath: entry.old_path,
    newPath: entry.new_path,
    unqualified: entry.unqualified ?? "",
    exemptFiles: new Set(entry.exempt_files ?? []),
  }));

  for (const file of collectCitationTargetFiles(root, citationRules)) {
    const rel = path.relative(root, file).replace(/\\/g, "/");
    const text = readFileSync(file, "utf8");
    for (const rule of compiled) {
      if (rule.oldPath && text.includes(rule.oldPath)) {
        errors.push(`${rel}: stale citation to moved path '${rule.oldPath}' (use '${rule.newPath}')`);
      }
      if (rule.unqualified && !rule.exemptFiles.has(rel) && text.includes(rule.unqualified)) {
        errors.push(`${rel}: unqualified citation '${rule.unqualified}' (use '${rule.newPath}')`);
      }
    }
  }
  return errors;
}
