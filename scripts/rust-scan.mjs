// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Lightweight Rust source scanner for check-architecture: masks comments and literals,
// removes `#[cfg(test)]` items, and locates items and `unsafe` occurrences with their spans.

const TEST_ATTR = /#\s*(!?)\s*\[\s*cfg\s*\(\s*(?:test\s*\)|all\s*\(\s*test\b)/g;
const IDENT_START = /[A-Za-z_]/;
const IDENT_CHAR = /[A-Za-z0-9_]/;
const SEMICOLON_ITEMS = new Set(["const", "static", "type", "use", "let"]);
const BODY_ITEMS = new Set(["fn", "impl", "struct", "enum", "union", "trait", "mod", "macro_rules"]);
const BLOCK_PREFIXES = new Set(["const", "unsafe", "async"]);
const FN_QUALIFIERS = new Set(["fn", "unsafe", "async", "extern", "const"]);
const IMPL_PREV = new Set([null, ";", "{", "}", "]", "unsafe", "default"]);
const NAMED_ITEMS = new Set(["trait", "mod", "struct", "enum", "macro_rules"]);
const VALUE_ITEMS = new Set(["const", "static", "type"]);

function blank(text, start, end) {
  return text.slice(start, end).replace(/[^\r\n]/g, " ");
}

function rawStringEnd(text, i) {
  let j = i;
  while (text[j] === "#") j += 1;
  if (text[j] !== '"') return -1;
  const close = '"' + "#".repeat(j - i);
  const end = text.indexOf(close, j + 1);
  return end < 0 ? text.length : end + close.length;
}

function quotedEnd(text, i) {
  let j = i + 1;
  while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
  return Math.min(j + 1, text.length);
}

function charLiteralEnd(text, i) {
  if (text[i + 1] === "\\") {
    const end = text.indexOf("'", i + 3);
    return end < 0 ? -1 : end + 1;
  }
  const cp = text.codePointAt(i + 1);
  if (cp === undefined || text[i + 1] === "\n") return -1;
  const width = cp > 0xffff ? 2 : 1;
  return text[i + 1 + width] === "'" ? i + 2 + width : -1;
}

function blockCommentEnd(text, i) {
  let depth = 0;
  let j = i;
  while (j < text.length) {
    if (text.startsWith("/*", j)) {
      depth += 1;
      j += 2;
    } else if (text.startsWith("*/", j)) {
      depth -= 1;
      j += 2;
      if (depth === 0) return j;
    } else {
      j += 1;
    }
  }
  return text.length;
}

// Replaces comments, string, byte-string, raw-string and char literals with spaces,
// keeping offsets and line breaks so positions map back to the original source.
export function maskRust(text) {
  return maskRustSpans(text, true);
}

// Replaces only comments with spaces; literals stay as written.
export function maskRustComments(text) {
  return maskRustSpans(text, false);
}

function maskRustSpans(text, maskLiterals) {
  let out = "";
  let last = 0;
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    const prevIdent = i > 0 && IDENT_CHAR.test(text[i - 1]);
    let end = -1;
    if (ch === "/" && text[i + 1] === "/") {
      end = text.indexOf("\n", i);
      if (end < 0) end = text.length;
    } else if (ch === "/" && text[i + 1] === "*") {
      end = blockCommentEnd(text, i);
    } else if (ch === '"') {
      end = quotedEnd(text, i);
    } else if (ch === "'") {
      end = charLiteralEnd(text, i);
    } else if (!prevIdent && /[rbc]/.test(ch)) {
      const prefix = text.startsWith("br", i) || text.startsWith("cr", i) ? 2 : ch === "r" ? 1 : 0;
      if (prefix > 0) end = rawStringEnd(text, i + prefix);
    }
    const isComment = ch === "/";
    if (end > i && (maskLiterals || isComment)) {
      out += text.slice(last, i) + blank(text, i, end);
      last = end;
      i = end;
    } else if (end > i) {
      i = end;
    } else {
      i += 1;
    }
  }
  return out + text.slice(last);
}

export function tokenize(masked) {
  const tokens = [];
  let i = 0;
  while (i < masked.length) {
    const ch = masked[i];
    if (IDENT_START.test(ch)) {
      let j = i + 1;
      while (j < masked.length && IDENT_CHAR.test(masked[j])) j += 1;
      tokens.push({ text: masked.slice(i, j), pos: i, ident: true });
      i = j;
    } else if (/\s/.test(ch)) {
      i += 1;
    } else if (/[0-9]/.test(ch)) {
      while (i < masked.length && IDENT_CHAR.test(masked[i])) i += 1;
    } else if ((ch === "-" || ch === "=") && masked[i + 1] === ">") {
      tokens.push({ text: `${ch}>`, pos: i, ident: false });
      i += 2;
    } else if (ch === "'" && IDENT_START.test(masked[i + 1] ?? "")) {
      let j = i + 1;
      while (j < masked.length && IDENT_CHAR.test(masked[j])) j += 1;
      tokens.push({ text: masked.slice(i, j), pos: i, ident: false });
      i = j;
    } else {
      tokens.push({ text: ch, pos: i, ident: false });
      i += 1;
    }
  }
  return tokens;
}

function matchingClose(tokens, openIdx) {
  let depth = 0;
  for (let k = openIdx; k < tokens.length; k += 1) {
    const t = tokens[k].text;
    if (t === "(" || t === "[" || t === "{") depth += 1;
    else if (t === ")" || t === "]" || t === "}") {
      depth -= 1;
      if (depth === 0) return k;
    }
  }
  return tokens.length - 1;
}

function skipAttributes(tokens, k) {
  let idx = k;
  while (tokens[idx]?.text === "#") {
    const open = tokens[idx + 1]?.text === "!" ? idx + 2 : idx + 1;
    if (tokens[open]?.text !== "[") break;
    idx = matchingClose(tokens, open) + 1;
  }
  return idx;
}

function headKeyword(tokens, k) {
  for (let idx = k; idx < tokens.length; idx += 1) {
    const t = tokens[idx];
    const next = tokens[idx + 1]?.text;
    if (!t.ident) return t.text;
    if (BLOCK_PREFIXES.has(t.text) && (next === "{" || next === "move")) return "block";
    if (t.text === "pub" && next === "(") {
      idx = matchingClose(tokens, idx + 1);
    } else if (!["pub", "unsafe", "async", "extern", "default"].includes(t.text)) {
      return t.text === "const" && FN_QUALIFIERS.has(next) ? "fn" : t.text;
    }
  }
  return null;
}

// End token index (inclusive) of the item, statement, field, variant or arm starting at token k.
// Items end at `;` or their body; anything else ends at the first `,`/`;`/`{..}` at depth 0,
// so an unrecognised shape ends early and the code after it stays in the production scan.
function itemEnd(tokens, k) {
  const head = headKeyword(tokens, k);
  const semicolonItem = SEMICOLON_ITEMS.has(head);
  const item = semicolonItem || BODY_ITEMS.has(head);
  for (let idx = k; idx < tokens.length; idx += 1) {
    const t = tokens[idx].text;
    if (t === ";" || (t === "," && !item)) return idx;
    if (t === ")" || t === "]" || t === "}") return idx - 1;
    if (t === "(" || t === "[" || t === "{") {
      idx = matchingClose(tokens, idx);
      if (t === "{" && !semicolonItem) return idx;
    }
  }
  return tokens.length - 1;
}

function isMacroGroup(tokens, openIdx) {
  const before = tokens[openIdx - 1];
  return before?.text === "!" || (before?.ident === true && tokens[openIdx - 2]?.text === "!");
}

// Open delimiter token indices enclosing each wanted token index.
function openersAt(tokens, wanted) {
  const result = new Map();
  const stack = [];
  for (let idx = 0; idx < tokens.length; idx += 1) {
    if (wanted.has(idx)) result.set(idx, [...stack]);
    const t = tokens[idx].text;
    if (t === "(" || t === "[" || t === "{") stack.push(idx);
    else if (t === ")" || t === "]" || t === "}") stack.pop();
  }
  return result;
}

// An outer attribute at token k starts an item, statement, field, variant or arm only after a
// boundary token. After `,` the list must not be generic or closure parameters (`<` or `|`
// between the enclosing `{` and k), since those are not delimiters the scanner tracks.
function startsItem(tokens, k, innermostOpen) {
  const prev = tokens[k - 1]?.text;
  if (prev === undefined || prev === ";" || prev === "{" || prev === "}") return true;
  if (prev === "]") {
    const open = matchingOpen(tokens, k - 1);
    return open >= 2 && tokens[open].text === "[" && tokens[open - 1].text === "!" && tokens[open - 2].text === "#";
  }
  if (prev !== ",") return false;
  for (let idx = (innermostOpen ?? -1) + 1; idx < k; idx += 1) {
    const t = tokens[idx].text;
    if (t === "<" || t === "|") return false;
    if (t === "(" || t === "[" || t === "{") idx = matchingClose(tokens, idx);
  }
  return true;
}

function matchingOpen(tokens, closeIdx) {
  let depth = 0;
  for (let k = closeIdx; k >= 0; k -= 1) {
    const t = tokens[k].text;
    if (t === ")" || t === "]" || t === "}") depth += 1;
    else if (t === "(" || t === "[" || t === "{") {
      depth -= 1;
      if (depth === 0) return k;
    }
  }
  return -1;
}

// Index of the first `#` in the run of outer `#[..]` attributes that ends just before token k.
function attributeChainStart(tokens, k) {
  let start = k;
  while (tokens[start - 1]?.text === "]") {
    const open = matchingOpen(tokens, start - 1);
    if (open < 1 || tokens[open].text !== "[" || tokens[open - 1].text !== "#") break;
    start = open - 1;
  }
  return start;
}

function leadsInnerAttributes(tokens, from, k) {
  let idx = from;
  while (idx < k && tokens[idx].text === "#" && tokens[idx + 1]?.text === "!" && tokens[idx + 2]?.text === "[") {
    idx = matchingClose(tokens, idx + 2) + 1;
  }
  return idx === k;
}

// Character ranges [start, end) covered by `#[cfg(test)]` / `#[cfg(all(test, ..))]` items and
// `#![cfg(test)]` inner attributes (whole file when leading the file, else the interior of the
// enclosing `{..}`). Attributes inside `(..)`, `[..]` or a macro group are left in the scan.
export function testRanges(masked, tokens = tokenize(masked)) {
  const ranges = [];
  const indexAt = new Map(tokens.map((t, idx) => [t.pos, idx]));
  const matches = [...masked.matchAll(TEST_ATTR)].filter((m) => indexAt.has(m.index));
  const openers = openersAt(tokens, new Set(matches.map((m) => indexAt.get(m.index))));
  for (const m of matches) {
    if (ranges.some(([s, e]) => m.index >= s && m.index < e)) continue;
    const k = indexAt.get(m.index);
    const stack = openers.get(k) ?? [];
    const innermostOpen = stack.at(-1);
    if (stack.some((o) => isMacroGroup(tokens, o))) continue;
    if (innermostOpen !== undefined && tokens[innermostOpen].text !== "{") continue;
    if (m[1] === "!") {
      if (innermostOpen === undefined) {
        if (leadsInnerAttributes(tokens, 0, k)) ranges.push([0, masked.length]);
      } else if (leadsInnerAttributes(tokens, innermostOpen + 1, k)) {
        ranges.push([tokens[innermostOpen].pos + 1, tokens[matchingClose(tokens, innermostOpen)].pos]);
      }
      continue;
    }
    const chainStart = attributeChainStart(tokens, k);
    if (!startsItem(tokens, chainStart, innermostOpen)) continue;
    const last = itemEnd(tokens, skipAttributes(tokens, k));
    const endTok = tokens[Math.max(last, k)];
    ranges.push([tokens[chainStart].pos, endTok.pos + endTok.text.length]);
  }
  return ranges;
}

export function stripTestItems(text) {
  const masked = maskRust(text);
  let prod = text;
  let prodMasked = masked;
  for (const [s, e] of testRanges(masked)) {
    prod = prod.slice(0, s) + blank(prod, s, e) + prod.slice(e);
    prodMasked = prodMasked.slice(0, s) + blank(prodMasked, s, e) + prodMasked.slice(e);
  }
  return { prod, prodMasked };
}

function lineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) if (text[i] === "\n") starts.push(i + 1);
  return (pos) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= pos) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
}

function implName(tokens, k) {
  let idx = k + 1;
  let angle = 0;
  if (tokens[idx]?.text === "<") {
    for (; idx < tokens.length; idx += 1) {
      if (tokens[idx].text === "<") angle += 1;
      else if (tokens[idx].text === ">" && --angle === 0) break;
    }
    idx += 1;
  }
  let name = null;
  for (; idx < tokens.length; idx += 1) {
    const t = tokens[idx];
    if (angle === 0 && (t.text === "{" || t.text === ";" || t.text === "where")) break;
    if (t.text === "<") angle += 1;
    else if (t.text === ">") angle -= 1;
    else if (angle === 0 && t.text === "for") name = null;
    else if (angle === 0 && t.ident && name === null && !["dyn", "mut", "const"].includes(t.text)) name = t.text;
    else if (angle === 0 && t.ident && tokens[idx - 1]?.text === ":") name = t.text;
  }
  return name || "<impl>";
}

function headerAt(tokens, k, prev) {
  const t = tokens[k];
  const next = tokens[k + 1];
  if (t.text === "fn" && next?.ident) return { kind: "fn", name: next.text };
  if (t.text === "impl" && IMPL_PREV.has(prev)) return { kind: "impl", name: implName(tokens, k) };
  if (t.text === "extern" && next?.text === "{") return { kind: "foreign", name: "extern" };
  if (t.text === "macro_rules" && next?.text === "!") return { kind: "other", name: tokens[k + 2]?.text };
  if (NAMED_ITEMS.has(t.text) && next?.ident) return { kind: "other", name: next.text };
  if (VALUE_ITEMS.has(t.text) && !FN_QUALIFIERS.has(next?.text) && next?.text !== "{") {
    return { kind: "value", name: next?.text };
  }
  return null;
}

// Items (fn/impl/foreign/other/value) with character spans that include their attributes,
// plus every `unsafe` keyword position. Expects masked production text.
function scanItems(masked) {
  const tokens = tokenize(masked);
  const items = [];
  const unsafePositions = [];
  const stack = [];
  const pending = new Map();
  const segStart = new Map();
  let prev = null;

  for (let k = 0; k < tokens.length; k += 1) {
    const t = tokens[k];
    const level = stack.length;
    if (!segStart.has(level)) segStart.set(level, t.pos);
    if (t.text === "unsafe") unsafePositions.push(t.pos);
    const inForeign = stack.at(-1)?.item?.kind === "foreign";
    const header = t.ident && !inForeign ? headerAt(tokens, k, prev) : null;
    if (header && !pending.has(level)) {
      pending.set(level, { ...header, start: segStart.get(level), end: null });
    }
    if (t.text === "{" || t.text === "(" || t.text === "[") {
      const p = pending.get(level);
      const owns = t.text === "{" && p && p.kind !== "value";
      const innerAttr = t.text === "[" && tokens[k - 1]?.text === "!" && tokens[k - 2]?.text === "#";
      stack.push({ item: owns ? p : null, innerAttr });
      if (owns) pending.delete(level);
      segStart.delete(level + 1);
    } else if (t.text === "}" || t.text === ")" || t.text === "]") {
      const frame = stack.pop();
      if (frame?.item) {
        frame.item.end = t.pos + 1;
        items.push(frame.item);
      }
      pending.delete(level);
      if (t.text === "}" || frame?.innerAttr) segStart.delete(stack.length);
    } else if (t.text === ";") {
      const p = pending.get(level);
      if (p) {
        p.end = t.pos + 1;
        items.push(p);
        pending.delete(level);
      }
      segStart.delete(level);
    }
    prev = t.text;
  }
  return { items, unsafePositions };
}

function innermost(items, start, end, kind) {
  let best = null;
  for (const it of items) {
    if ((kind && it.kind !== kind) || start < it.start || end > it.end) continue;
    if (!best || it.start >= best.start) best = it;
  }
  return best;
}

// Non-test `unsafe` occurrences with their symbol (`Type::fn`, `fn` or `<top-level>`)
// and the line span of the enclosing fn, or of the innermost item when outside any fn.
export function findUnsafeOccurrences(content) {
  const { prodMasked } = stripTestItems(content);
  const lineOf = lineIndex(content);
  const { items, unsafePositions } = scanItems(prodMasked);
  const seen = new Set();
  const occurrences = [];
  for (const pos of unsafePositions) {
    const fn = innermost(items, pos, pos + 1, "fn");
    const impl = fn ? innermost(items, fn.start, fn.end, "impl") : null;
    const fnName = fn ? fn.name : "<top-level>";
    const symbol = fn && impl ? `${impl.name}::${fn.name}` : fnName;
    const spanItem = fn || innermost(items, pos, pos + 1, null);
    const line = lineOf(pos);
    const span = spanItem ? [lineOf(spanItem.start), lineOf(spanItem.end - 1)] : [line, line];
    const key = `${line}:${symbol}`;
    if (seen.has(key)) continue;
    seen.add(key);
    occurrences.push({ line, symbol, fnName, span });
  }
  return occurrences;
}
