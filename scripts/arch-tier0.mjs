// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// ARCH-014 `tier0-no-port`: no relational, bus, lake or blob port handle is reachable from a
// tier 0 request handler (docs/design/03, docs/design/20 section 1).

import { stripTestItems, tokenize } from "./rust-scan.mjs";

function isIdentChar(ch) {
  return (
    (ch >= "A" && ch <= "Z") ||
    (ch >= "a" && ch <= "z") ||
    (ch >= "0" && ch <= "9") ||
    ch === "_"
  );
}

function liveCode(content) {
  return stripTestItems(content).prodMasked;
}

function namedHits(code, forbidden) {
  const hits = new Set();
  for (const prefix of forbidden) {
    if (!prefix) continue;
    let idx = code.indexOf(prefix);
    while (idx >= 0) {
      if (idx === 0 || !isIdentChar(code[idx - 1])) {
        hits.add(prefix);
        break;
      }
      idx = code.indexOf(prefix, idx + 1);
    }
  }
  return [...hits];
}

function functionBodies(code, name) {
  const tokens = tokenize(code);
  const bodies = [];
  for (let i = 0; i + 1 < tokens.length; i += 1) {
    if (!(tokens[i].ident && tokens[i].text === "fn" && tokens[i + 1].ident && tokens[i + 1].text === name)) {
      continue;
    }
    const headerIdx = tokens[i].pos;
    const open = code.indexOf("{", headerIdx);
    if (open < 0) continue;
    let depth = 0;
    for (let j = open; j < code.length; j += 1) {
      if (code[j] === "{") depth += 1;
      else if (code[j] === "}") {
        depth -= 1;
        if (depth === 0) {
          bodies.push(code.slice(headerIdx, j + 1));
          break;
        }
      }
    }
  }
  return bodies;
}

function checkModules(modules, forbidden, sources) {
  const errors = [];
  for (const { file, content } of sources) {
    if (!modules.some((prefix) => file.startsWith(prefix))) continue;
    const hits = namedHits(liveCode(content), forbidden);
    if (hits.length > 0) {
      errors.push(
        `ARCH-014 tier0-no-port: ${file} is a tier 0 module and names ${hits.join(", ")}; serve from memory and hand the write to the tier 1 outbox`,
      );
    }
  }
  return errors;
}

function checkHandler(handler, forbidden, byFile) {
  const where = `${handler.file}::${handler.name}`;
  const content = byFile.get(handler.file);
  if (content === undefined) {
    return [`ARCH-014 tier0-no-port: handler ${where} is declared in contracts/architecture.toml but the file is not tracked`];
  }
  const bodies = functionBodies(liveCode(content), handler.name);
  if (bodies.length === 0) {
    return [`ARCH-014 tier0-no-port: handler ${where} is declared in contracts/architecture.toml but no such function exists`];
  }
  const hits = [...new Set(bodies.flatMap((body) => namedHits(body, forbidden)))];
  if (hits.length > 0 && !handler.tracked) {
    return [`ARCH-014 tier0-no-port: tier 0 handler ${where} names ${hits.join(", ")}; serve from memory and hand the write to the tier 1 outbox`];
  }
  if (hits.length === 0 && handler.tracked) {
    return [`ARCH-014 tier0-no-port: handler ${where} no longer names a port; remove its tracked ${handler.tracked} entry from contracts/architecture.toml`];
  }
  return [];
}

function checkTier0Coverage(handlers, serverTargets) {
  if (!Array.isArray(serverTargets)) return [];
  const covered = new Set(handlers.map((h) => h.path).filter(Boolean));
  const errors = [];
  for (const target of serverTargets) {
    if (target.tier !== 0) continue;
    for (const path of target.paths || []) {
      if (!covered.has(path)) {
        errors.push(
          `ARCH-014 tier0-no-port: tier 0 target ${target.name} path ${path} has no handler entry in contracts/architecture.toml [tier0_no_port]`,
        );
      }
    }
  }
  return errors;
}

export function validateTier0NoPort(cfg, sources, serverTargets) {
  if (!cfg || !Array.isArray(cfg.forbidden) || cfg.forbidden.length === 0) {
    return ["ARCH-014 tier0-no-port: contracts/architecture.toml [tier0_no_port] must list `forbidden` identifiers"];
  }
  const handlers = cfg.handler || [];
  const byFile = new Map(sources.map((s) => [s.file, s.content]));
  return [
    ...checkModules(cfg.modules || [], cfg.forbidden, sources),
    ...handlers.flatMap((handler) => checkHandler(handler, cfg.forbidden, byFile)),
    ...checkTier0Coverage(handlers, serverTargets),
  ];
}
