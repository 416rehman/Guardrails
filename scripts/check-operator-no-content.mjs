// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// ARCH-026 operator-no-content (docs/design/03, 20 section 16.2, D-70): the Operator Plane has no
// route to tenant content. Two static checks, both driven by [operator_no_content] in
// contracts/architecture.toml:
//   1. no message reachable from an operator descriptor or operator RPC carries a content-class field;
//   2. no operator handler module (or #[path] child module it includes) names a content read or a content-key unwrap.

import { readFileSync } from "node:fs";
import { posix, resolve } from "node:path";

import { compileGlob } from "./glob-match.mjs";
import { maskRust, maskRustComments, stripTestItems } from "./rust-scan.mjs";

const SCALARS = new Set([
  "double", "float", "int32", "int64", "uint32", "uint64", "sint32", "sint64",
  "fixed32", "fixed64", "sfixed32", "sfixed64", "bool", "string", "bytes",
]);
const FIELD = /^(?:(?:repeated|optional)\s+)?(map\s*<\s*[\w.]+\s*,\s*([\w.]+)\s*>|[\w.]+)\s+(\w+)\s*=\s*\d+\s*(?:\[([\s\S]*)\])?$/;
const DATA_CLASS = /\bdata_class\s*\)\s*=\s*(DATA_CLASS_\w+)/;
const RPC_DECL = /\brpc\s+\w+\s*\(\s*(?:stream\s+)?([\w.]+)\s*\)\s*returns\s*\(\s*(?:stream\s+)?([\w.]+)\s*\)/;
const PATH_ATTR = /#\[\s*path\s*=\s*"([^"]+)"\s*\]/g;
const WORD_CHAR = /\w/;

function stripProtoComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " ")).replace(/\/\/[^\n]*/g, "");
}

/** Messages and services of the given proto sources. */
export function parseProtoSchema(protoFiles) {
  const messages = new Map();
  const rpcRoots = [];
  for (const { file, content } of protoFiles) {
    const text = stripProtoComments(content);
    const pkg = /\bpackage\s+([\w.]+)\s*;/.exec(text)?.[1] ?? "";
    const scopes = [];
    let pending = null;
    let line = 1;
    for (const match of text.matchAll(/[{};]|[^{};]+/g)) {
      const fragment = match[0];
      const startLine = line + (/^\s*/.exec(fragment)?.[0].split("\n").length ?? 1) - 1;
      line += fragment.split("\n").length - 1;
      if (fragment === "{") {
        const parent = scopes.at(-1);
        const header = pending?.text ?? "";
        const next = openScope(parent, header, pkg, file, messages);
        if (parent?.service) addRpcTypes(header, pkg, file, rpcRoots);
        scopes.push(next);
        pending = null;
      } else if (fragment === "}") {
        scopes.pop();
        pending = null;
      } else if (fragment === ";") {
        const scope = scopes.at(-1);
        if (scope?.message && pending) addField(scope.message, pending.text, pending.line);
        if (scope?.service && pending) addRpcTypes(pending.text, pkg, file, rpcRoots);
        pending = null;
      } else if (fragment.trim()) {
        pending = { text: fragment.trim(), line: startLine };
      }
    }
  }
  return { messages, rpcRoots };
}

/** Messages of the given proto sources: full name -> { file, fields: [{ name, type, dataClass, line }] }. */
export function parseProtoMessages(protoFiles) {
  return parseProtoSchema(protoFiles).messages;
}

function openScope(parent, header, pkg, file, messages) {
  const named = /^message\s+(\w+)$/.exec(header);
  if (named) {
    const full = `${parent?.message?.full ?? pkg}.${named[1]}`;
    const message = { full, pkg, file, fields: [] };
    messages.set(full, message);
    return { message, service: null };
  }
  if (/^service\s+(\w+)$/.test(header)) {
    return { message: null, service: pkg };
  }
  return { message: /^oneof\s+\w+$/.test(header) ? parent?.message ?? null : null, service: null };
}

function addRpcTypes(statement, pkg, file, rpcRoots) {
  const match = RPC_DECL.exec(statement.replace(/\s+/g, " "));
  if (!match) return;
  rpcRoots.push({ pkg, file, type: match[1] }, { pkg, file, type: match[2] });
}

function addField(message, statement, line) {
  const match = FIELD.exec(statement.replace(/\s+/g, " "));
  if (!match || /^(?:reserved|option)\s/.test(statement)) return;
  const [, rawType, mapValue, name, options = ""] = match;
  message.fields.push({
    name,
    type: mapValue ?? rawType,
    dataClass: DATA_CLASS.exec(options)?.[1] ?? "",
    line,
  });
}

function resolveMessageFromScope(messages, scopeFull, type) {
  if (SCALARS.has(type)) return null;
  const bare = type.startsWith(".") ? type.slice(1) : type;
  const scopes = scopeFull ? scopeFull.split(".") : [];
  while (scopes.length > 0) {
    const candidate = `${scopes.join(".")}.${bare}`;
    if (messages.has(candidate)) return messages.get(candidate);
    scopes.pop();
  }
  return messages.get(bare) ?? null;
}

function matchesAllow(entry, rootFull, edges, fieldWhere) {
  return (
    entry.root === rootFull &&
    entry.field === fieldWhere &&
    Array.isArray(entry.via_path) &&
    entry.via_path.length === edges.length &&
    entry.via_path.every((edge, idx) => edge === edges[idx])
  );
}

function allowPrefixKey(rootAllow, edges) {
  const matching = [];
  for (let i = 0; i < rootAllow.length; i += 1) {
    const via = rootAllow[i].via_path;
    if (
      Array.isArray(via) &&
      edges.length <= via.length &&
      edges.every((edge, idx) => edge === via[idx])
    ) {
      matching.push(i);
    }
  }
  return matching.length > 0 ? matching.join(",") : "plain";
}

/**
 * ARCH-026: every operator message and every RPC request/response message in an operator service,
 * followed through the messages its fields name. An [[operator_no_content.allow]] entry accepts
 * only its exact (root, via_path, field) tuple until the schema stops reaching it; an unused entry
 * is an error.
 */
export function validateOperatorDescriptors(protoFiles, cfg) {
  const { messages, rpcRoots } = parseProtoSchema(protoFiles);
  const forbidden = new Set(cfg.forbidden_data_classes ?? []);
  const packages = cfg.descriptor_packages ?? [];
  const allow = (cfg.allow ?? []).map((entry) => ({ ...entry, used: false }));
  const rootsByName = new Map();
  for (const message of messages.values()) {
    if (packages.some((p) => message.pkg.startsWith(p))) {
      rootsByName.set(message.full, message);
    }
  }
  for (const rpc of rpcRoots) {
    if (!packages.some((p) => rpc.pkg.startsWith(p))) continue;
    const resolved = resolveMessageFromScope(messages, rpc.pkg, rpc.type);
    if (resolved) rootsByName.set(resolved.full, resolved);
  }
  const roots = [...rootsByName.values()].sort((a, b) => a.full.localeCompare(b.full));
  const errors = [];
  const reported = new Set();
  for (const root of roots) {
    const rootAllow = allow.filter((entry) => entry.root === root.full);
    const seen = new Set([`${root.full}|${allowPrefixKey(rootAllow, [])}`]);
    const queue = [{ message: root, path: [root.full], edges: [] }];
    while (queue.length > 0) {
      const { message, path, edges } = queue.shift();
      for (const field of message.fields) {
        const where = `${message.full}.${field.name}`;
        if (forbidden.has(field.dataClass)) {
          const accepted = rootAllow.find((entry) => matchesAllow(entry, root.full, edges, where));
          if (accepted) {
            accepted.used = true;
          } else if (!reported.has(`${root.full}|${where}`)) {
            reported.add(`${root.full}|${where}`);
            errors.push(
              `ARCH-026: operator-no-content: ${root.full} reaches ${field.dataClass} field ${where} (${message.file}:${field.line}) via ${path.join(" -> ")}; the Operator Plane carries no content`,
            );
          }
        }
        const next = resolveMessageFromScope(messages, message.full, field.type);
        if (next) {
          const nextEdges = [...edges, where];
          const key = `${next.full}|${allowPrefixKey(rootAllow, nextEdges)}`;
          if (!seen.has(key)) {
            seen.add(key);
            queue.push({ message: next, path: [...path, next.full], edges: nextEdges });
          }
        }
      }
    }
  }
  for (const entry of allow.filter((e) => !e.used)) {
    errors.push(
      `ARCH-026: operator-no-content: the allow entry for ${entry.root ?? "<missing root>"} -> ${entry.field ?? "<missing field>"} reaches no content field; remove or update it in [[operator_no_content.allow]]`,
    );
  }
  return errors;
}

function namesSymbol(text, symbol) {
  if (!symbol) return false;
  let from = 0;
  while (from <= text.length - symbol.length) {
    const idx = text.indexOf(symbol, from);
    if (idx === -1) return false;
    const beforeOk = idx === 0 || !WORD_CHAR.test(text[idx - 1]);
    const end = idx + symbol.length;
    const afterOk = end === text.length || !WORD_CHAR.test(text[end]);
    if (beforeOk && afterOk) return true;
    from = idx + 1;
  }
  return false;
}

function expandHandlerFiles(sourceFiles, matchers) {
  const byPath = new Map(sourceFiles.map((entry) => [entry.file, entry]));
  const selected = new Map();
  const queue = [];
  for (const entry of sourceFiles) {
    if (matchers.some((m) => m.test(entry.file))) {
      selected.set(entry.file, entry);
      queue.push(entry);
    }
  }
  while (queue.length > 0) {
    const current = queue.shift();
    const prodNoComments = maskRustComments(stripTestItems(current.content).prod);
    const dir = posix.dirname(current.file);
    PATH_ATTR.lastIndex = 0;
    for (const match of prodNoComments.matchAll(PATH_ATTR)) {
      const target = posix.normalize(posix.join(dir, match[1]));
      const child = byPath.get(target);
      if (child && !selected.has(child.file)) {
        selected.set(child.file, child);
        queue.push(child);
      }
    }
  }
  return [...selected.values()];
}

/** ARCH-026: operator handler modules never name a content read or a content-key unwrap. */
export function validateOperatorHandlers(sourceFiles, cfg) {
  const matchers = (cfg.handler_paths ?? []).map((glob) => compileGlob(glob));
  const symbols = cfg.forbidden_symbols ?? [];
  const errors = [];
  for (const { file, content } of expandHandlerFiles(sourceFiles, matchers)) {
    const code = maskRust(stripTestItems(content).prod);
    code.split(/\r?\n/).forEach((text, idx) => {
      for (const symbol of symbols) {
        if (namesSymbol(text, symbol)) {
          errors.push(
            `ARCH-026: operator-no-content: ${file}:${idx + 1} names \`${symbol}\`, a content read or content-key unwrap; call control's lifecycle functions or the operator API instead`,
          );
        }
      }
    });
  }
  return errors;
}

export function validateOperatorNoContent(protoFiles, sourceFiles, cfg) {
  if (!cfg || (cfg.descriptor_packages ?? []).length === 0) {
    return ["ARCH-026: contracts/architecture.toml has no [operator_no_content] descriptor_packages"];
  }
  return [...validateOperatorDescriptors(protoFiles, cfg), ...validateOperatorHandlers(sourceFiles, cfg)];
}

/** Reads the tracked proto and Rust sources the check judges. */
export function loadOperatorNoContentInputs(root, trackedFiles) {
  const read = (file) => ({ file, content: readFileSync(resolve(root, file), "utf8") });
  return {
    protoFiles: trackedFiles.filter((f) => f.startsWith("contracts/proto/") && f.endsWith(".proto")).map(read),
    sourceFiles: trackedFiles.filter((f) => f.endsWith(".rs") && f.startsWith("programs/")).map(read),
  };
}
