// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// ARCH-033 (P14, design/03): no catalogue agent id as a string literal in non-test Rust under
// crates/ and programs/. What an agent does or is called comes from its entry in
// packs/catalogue/agents/, so code that names an agent is a special case the catalogue should
// carry. The ids are read from the entries themselves; generated files are named explicitly in
// GENERATED_PATHS, and any remaining non-agent word or tracked debt is pinned in
// contracts/agent-literals-allow.toml, which only shrinks.

import { maskRustComments, stripTestItems } from "./rust-scan.mjs";

export const AGENT_ALLOW_FILE = "contracts/agent-literals-allow.toml";
export const AGENT_ALLOW_SCHEMA = "grdr.agent-literals-allow.v1";
export const AGENT_CATALOGUE_DIR = "packs/catalogue/agents/";

const SOURCE_ROOTS = ["crates/", "programs/"];
const TEST_PATH =
  /(^|\/)(tests?|benches|examples)\/|(^|\/)tests?\.rs$|_tests?\.rs$|(^|\/)tests_[^/]*\.rs$|^crates\/[^/]+-(testkit|conformance)\//;
const GENERATED_PATHS = new Set([
  "crates/grdr-fastpath/src/catalogue_generated.rs",
  "crates/grdr-hook-capture/src/hook_dialects.generated.rs",
  "crates/grdr-messages/src/generated.rs",
  "crates/grdr-model/src/catalogue_generated.rs",
  "crates/grdr-sandbox-engine/src/catalogue_env_markers.rs",
  "crates/grdr-sensor-macos/src/catalogue_generated.rs",
  "crates/grdr-strings/src/generated.rs",
  "crates/grdr-ui-model/src/route_id.rs",
]);
const OWNER = /^#\d+$/;

/** The agent ids of the catalogue entries `{ file, content }`, from each entry's `id:` line. */
export function agentIdsFromEntries(entries) {
  const ids = entries.map(({ file, content }) => {
    const id = /^id:\s*["']?([a-z0-9-]+)["']?\s*$/m.exec(content)?.[1];
    if (!id) throw new Error(`ARCH-033: ${file} has no \`id:\` line`);
    return id;
  });
  if (ids.length === 0) throw new Error(`ARCH-033: no catalogue entries found under ${AGENT_CATALOGUE_DIR}`);
  return ids;
}

/** Whether `file` is non-test Rust source of a scanned root. */
export function isAgentScanCandidate(file) {
  return (
    file.endsWith(".rs") &&
    SOURCE_ROOTS.some((root) => file.startsWith(root)) &&
    !TEST_PATH.test(file) &&
    !GENERATED_PATHS.has(file)
  );
}

/** Every `"<agent id>"` literal in `sources` ({ file, content }) outside test items and comments. */
export function findAgentLiterals(sources, ids) {
  const wanted = new Set(ids.map((id) => `"${id}"`));
  const hits = [];
  for (const { file, content } of sources) {
    if (GENERATED_PATHS.has(file)) continue;
    maskRustComments(stripTestItems(content).prod)
      .split(/\r?\n/)
      .forEach((line, idx) => {
        for (const literal of line.match(/"[^"\\\n]*"/g) ?? []) {
          if (wanted.has(literal)) hits.push({ file, line: idx + 1, value: literal.slice(1, -1) });
        }
      });
  }
  return hits;
}

function entryErrors(allowCfg, ids) {
  const errors = [];
  if (allowCfg?.schema !== AGENT_ALLOW_SCHEMA) {
    errors.push(`ARCH-033: ${AGENT_ALLOW_FILE} declares schema ${allowCfg?.schema}; expected ${AGENT_ALLOW_SCHEMA}`);
  }
  const known = new Set(ids);
  const seenPaths = new Set();
  for (const entry of Array.isArray(allowCfg?.allow) ? allowCfg.allow : []) {
    const where = `${AGENT_ALLOW_FILE} entry ${entry.path ?? JSON.stringify(entry)}`;
    if (!entry.path || !entry.reason) errors.push(`ARCH-033: ${where} needs path and reason`);
    if (entry.path) {
      if (seenPaths.has(entry.path)) {
        errors.push(`ARCH-033: ${AGENT_ALLOW_FILE} lists ${entry.path} more than once; combine its values and count`);
      }
      seenPaths.add(entry.path);
    }
    if (entry.owner !== undefined && !OWNER.test(String(entry.owner))) {
      errors.push(`ARCH-033: ${where} owner must be an issue such as "#123"`);
    }
    if (!Array.isArray(entry.values) || entry.values.length === 0 || !Number.isInteger(entry.count) || entry.count < 1) {
      errors.push(`ARCH-033: ${where} must pin values (the agent ids it holds) and count (how many)`);
    } else {
      for (const value of entry.values.filter((v) => !known.has(v))) {
        errors.push(`ARCH-033: ${where} pins "${value}", which is not a catalogue agent id`);
      }
    }
  }
  return errors;
}

function pinErrors(entry, hits) {
  const found = new Set(hits.map((hit) => hit.value));
  const pinned = new Set(entry.values);
  const errors = [];
  for (const hit of hits.filter((h) => !pinned.has(h.value))) {
    errors.push(`ARCH-033: ${hit.file}:${hit.line} adds the agent id "${hit.value}" to an allow-listed file; read it from the catalogue`);
  }
  for (const value of entry.values.filter((v) => !found.has(v))) {
    errors.push(`ARCH-033: ${AGENT_ALLOW_FILE} pins "${value}" for ${entry.path}, which no longer holds it; remove it from values`);
  }
  if (hits.length > entry.count) {
    errors.push(`ARCH-033: ${entry.path} holds ${hits.length} agent id literals but ${AGENT_ALLOW_FILE} pins ${entry.count}; read the new ones from the catalogue`);
  } else if (hits.length < entry.count && hits.length > 0) {
    errors.push(`ARCH-033: ${entry.path} holds ${hits.length} agent id literals; lower count in ${AGENT_ALLOW_FILE} from ${entry.count} to ${hits.length}`);
  }
  return errors;
}

/**
 * ARCH-033 errors. A literal in an unlisted file fails. A listed file must hold exactly its
 * pinned ids and count, so the list only shrinks. With `stale` (the whole tree is in
 * `sources`), an entry whose file holds no literal any more fails too.
 */
export function validateAgentLiterals(sources, ids, allowCfg, { stale = true } = {}) {
  const errors = entryErrors(allowCfg, ids);
  const entries = new Map();
  for (const entry of Array.isArray(allowCfg?.allow) ? allowCfg.allow : []) {
    if (entry.path && !entries.has(entry.path)) entries.set(entry.path, entry);
  }
  const scanned = sources.filter(({ file }) => isAgentScanCandidate(file));
  const byFile = new Map(scanned.map(({ file }) => [file, []]));
  for (const hit of findAgentLiterals(scanned, ids)) byFile.get(hit.file).push(hit);
  for (const [file, hits] of byFile) {
    const entry = entries.get(file);
    if (entry && Array.isArray(entry.values)) {
      if (hits.length > 0) errors.push(...pinErrors(entry, hits));
      continue;
    }
    for (const hit of hits) {
      errors.push(`ARCH-033: ${hit.file}:${hit.line} names the catalogue agent "${hit.value}" in code; read what you need from its catalogue entry`);
    }
  }
  if (!stale) return errors;
  for (const [path] of entries) {
    if ((byFile.get(path) ?? []).length === 0) {
      errors.push(`ARCH-033: ${AGENT_ALLOW_FILE} lists ${path}, which is not scanned or holds no agent id literal any more; remove the entry`);
    }
  }
  return errors;
}
