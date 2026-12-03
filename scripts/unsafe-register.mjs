// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Matches non-test `unsafe` occurrences to security/unsafe-register.toml entries and derives
// each entry's `lines` as the merged spans (attributes included) of its enclosing items.

import { findUnsafeOccurrences } from "./rust-scan.mjs";

const REGEN_HINT = "run node scripts/check-architecture.mjs --write-unsafe-ranges";

export function parseLineRanges(text) {
  if (typeof text !== "string") return [];
  return text
    .split(",")
    .map((part) => part.trim().match(/^(\d+)(?:-(\d+))?$/))
    .filter(Boolean)
    .map((m) => [Number(m[1]), Number(m[2] ?? m[1])]);
}

export function formatLineRanges(spans) {
  const sorted = [...spans].sort((a, b) => a[0] - b[0]);
  const merged = [];
  for (const [s, e] of sorted) {
    const last = merged.at(-1);
    if (last && s <= last[1] + 1) last[1] = Math.max(last[1], e);
    else merged.push([s, e]);
  }
  return merged.map(([s, e]) => `${s}-${e}`).join(", ");
}

function inRanges(ranges, line) {
  return ranges.some(([s, e]) => line >= s && line <= e);
}

function distance(ranges, span) {
  if (ranges.length === 0) return Number.MAX_SAFE_INTEGER;
  return Math.min(...ranges.map(([s, e]) => Math.max(0, s - span[1], span[0] - e)));
}

function groupOccurrences(occurrences) {
  const groups = new Map();
  for (const occ of occurrences) {
    const key = `${occ.symbol}|${occ.span[0]}-${occ.span[1]}`;
    if (!groups.has(key)) groups.set(key, { symbol: occ.symbol, fnName: occ.fnName, span: occ.span, lines: [] });
    groups.get(key).lines.push(occ.line);
  }
  return [...groups.values()].sort((a, b) => a.span[0] - b.span[0]);
}

function assignGroups(entries, groups) {
  const byEntry = new Map(entries.map((e) => [e, []]));
  if (entries.length === 1) {
    byEntry.set(entries[0], groups);
    return byEntry;
  }
  const ordered = [...entries].sort((a, b) => (a.ranges[0]?.[0] ?? 0) - (b.ranges[0]?.[0] ?? 0));
  if (ordered.length === groups.length) {
    ordered.forEach((e, idx) => byEntry.get(e).push(groups[idx]));
    return byEntry;
  }
  for (const g of groups) {
    const best = ordered.reduce((acc, e) => (distance(e.ranges, g.span) < distance(acc.ranges, g.span) ? e : acc));
    byEntry.get(best).push(g);
  }
  return byEntry;
}

// Returns { errors, expected } where expected[i] is the derived `lines` value for register entry i.
export function planUnsafeRegister(registerEntries, sourceEntries) {
  const errors = [];
  const entries = registerEntries.map((e, index) => ({ ...e, index, ranges: parseLineRanges(e.lines), groups: [] }));
  const expected = entries.map(() => null);

  for (const source of sourceEntries) {
    const fileEntries = entries.filter((e) => e.file === source.file);
    const bucket = new Map();
    for (const g of groupOccurrences(findUnsafeOccurrences(source.content))) {
      const exact = fileEntries.filter((e) => e.symbol === g.symbol);
      const candidates = exact.length > 0 ? exact : fileEntries.filter((e) => e.symbol === g.fnName);
      if (candidates.length === 0) {
        for (const line of g.lines) {
          errors.push(`SD-01: unregistered unsafe item in ${g.symbol} at ${source.file}:${line}; document it in security/unsafe-register.toml`);
        }
        continue;
      }
      const key = candidates[0].symbol;
      if (!bucket.has(key)) bucket.set(key, { candidates, groups: [] });
      bucket.get(key).groups.push(g);
    }
    for (const { candidates, groups } of bucket.values()) {
      for (const [entry, assigned] of assignGroups(candidates, groups)) entry.groups.push(...assigned);
    }
  }

  for (const entry of entries) {
    const label = `${entry.file}::${entry.symbol}`;
    if (entry.groups.length === 0) {
      errors.push(`SD-01: stale unsafe-register.toml entry ${label} not found in non-test source`);
      continue;
    }
    const derived = formatLineRanges(entry.groups.map((g) => g.span));
    expected[entry.index] = derived;
    const unsafeLines = entry.groups.flatMap((g) => g.lines);
    const outside = unsafeLines.filter((line) => !inRanges(entry.ranges, line));
    for (const line of outside) {
      errors.push(`SD-01: unsafe at ${entry.file}:${line} is outside registered lines "${entry.lines ?? ""}" of ${label}; ${REGEN_HINT}`);
    }
    if (!unsafeLines.some((line) => inRanges(entry.ranges, line))) {
      errors.push(`SD-01: registered lines "${entry.lines ?? ""}" of ${label} contain no unsafe; ${REGEN_HINT}`);
    } else if (outside.length === 0 && formatLineRanges(entry.ranges) !== derived) {
      errors.push(`SD-01: registered lines "${entry.lines}" of ${label} differ from item span "${derived}"; ${REGEN_HINT}`);
    }
  }
  return { errors, expected };
}

// Rewrites the `lines = "..."` value of the i-th [[entry]] block to expected[i] when known.
export function rewriteUnsafeRanges(tomlText, expected) {
  const parts = tomlText.split(/^(?=\[\[entry\]\]\s*$)/m);
  let entryIdx = -1;
  return parts
    .map((part) => {
      if (!/^\[\[entry\]\]/.test(part)) return part;
      entryIdx += 1;
      const value = expected[entryIdx];
      if (!value) return part;
      if (/^lines\s*=/m.test(part)) return part.replace(/^lines\s*=\s*"[^"]*"/m, `lines = "${value}"`);
      return part.replace(/^(symbol\s*=.*)$/m, `$1\nlines = "${value}"`);
    })
    .join("");
}
