// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// ARCH-014 `tier0-no-port`: no relational, bus, lake or blob port handle is reachable from a
// tier 0 request handler (docs/design/03, docs/design/20 section 1).

import { stripTestItems } from "./rust-scan.mjs";

function forbiddenPattern(prefixes) {
  const escaped = prefixes.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  return new RegExp(`(?<![A-Za-z0-9_])(?:${escaped.join("|")})`, "g");
}

function liveCode(content) {
  return stripTestItems(content).prodMasked;
}

function namedHits(code, pattern) {
  return [...new Set([...code.matchAll(pattern)].map((m) => m[0]))];
}

function functionText(code, name) {
  const header = new RegExp(`(?<![A-Za-z0-9_])fn\\s+${name}\\b`).exec(code);
  if (!header) return null;
  const open = code.indexOf("{", header.index);
  if (open < 0) return null;
  let depth = 0;
  for (let i = open; i < code.length; i += 1) {
    if (code[i] === "{") depth += 1;
    else if (code[i] === "}") {
      depth -= 1;
      if (depth === 0) return code.slice(header.index, i + 1);
    }
  }
  return null;
}

function checkModules(modules, pattern, sources) {
  const errors = [];
  for (const { file, content } of sources) {
    if (!modules.some((prefix) => file.startsWith(prefix))) continue;
    const hits = namedHits(liveCode(content), pattern);
    if (hits.length > 0) {
      errors.push(
        `ARCH-014 tier0-no-port: ${file} is a tier 0 module and names ${hits.join(", ")}; serve from memory and hand the write to the tier 1 outbox`,
      );
    }
  }
  return errors;
}

function checkHandler(handler, pattern, byFile) {
  const where = `${handler.file}::${handler.name}`;
  const content = byFile.get(handler.file);
  if (content === undefined) {
    return [`ARCH-014 tier0-no-port: handler ${where} is declared in contracts/architecture.toml but the file is not tracked`];
  }
  const body = functionText(liveCode(content), handler.name);
  if (body === null) {
    return [`ARCH-014 tier0-no-port: handler ${where} is declared in contracts/architecture.toml but no such function exists`];
  }
  const hits = namedHits(body, pattern);
  if (hits.length > 0 && !handler.tracked) {
    return [`ARCH-014 tier0-no-port: tier 0 handler ${where} names ${hits.join(", ")}; serve from memory and hand the write to the tier 1 outbox`];
  }
  if (hits.length === 0 && handler.tracked) {
    return [`ARCH-014 tier0-no-port: handler ${where} no longer names a port; remove its tracked ${handler.tracked} entry from contracts/architecture.toml`];
  }
  return [];
}

export function validateTier0NoPort(cfg, sources) {
  if (!cfg || !Array.isArray(cfg.forbidden) || cfg.forbidden.length === 0) {
    return ["ARCH-014 tier0-no-port: contracts/architecture.toml [tier0_no_port] must list `forbidden` identifiers"];
  }
  const pattern = forbiddenPattern(cfg.forbidden);
  const byFile = new Map(sources.map((s) => [s.file, s.content]));
  return [
    ...checkModules(cfg.modules || [], pattern, sources),
    ...(cfg.handler || []).flatMap((handler) => checkHandler(handler, pattern, byFile)),
  ];
}
