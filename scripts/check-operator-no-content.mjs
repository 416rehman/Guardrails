// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// ARCH-026 operator-no-content (docs/design/03, 20 section 16.2, D-70): the Operator Plane has no
// route to tenant content. Two static checks, both driven by [operator_no_content] in
// contracts/architecture.toml:
//   1. no message reachable from an operator descriptor carries a content-class field;
//   2. no operator handler module names a content read or a content-key unwrap.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { compileGlob } from "./glob-match.mjs";
import { maskRust, stripTestItems } from "./rust-scan.mjs";

const SCALARS = new Set([
  "double", "float", "int32", "int64", "uint32", "uint64", "sint32", "sint64",
  "fixed32", "fixed64", "sfixed32", "sfixed64", "bool", "string", "bytes",
]);
const FIELD = /^(?:(?:repeated|optional)\s+)?(map\s*<\s*[\w.]+\s*,\s*([\w.]+)\s*>|[\w.]+)\s+(\w+)\s*=\s*\d+\s*(?:\[([\s\S]*)\])?$/;
const DATA_CLASS = /\bdata_class\s*\)\s*=\s*(DATA_CLASS_\w+)/;
const WORD_CHAR = /\w/;

function stripProtoComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " ")).replace(/\/\/[^\n]*/g, "");
}

/** Messages of the given proto sources: full name -> { file, fields: [{ name, type, dataClass, line }] }. */
export function parseProtoMessages(protoFiles) {
  const messages = new Map();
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
        scopes.push(openScope(scopes.at(-1)?.message, pending?.text ?? "", pkg, file, messages));
        pending = null;
      } else if (fragment === "}") {
        scopes.pop();
        pending = null;
      } else if (fragment === ";") {
        const message = scopes.at(-1)?.message;
        if (message && pending) addField(message, pending.text, pending.line);
        pending = null;
      } else if (fragment.trim()) {
        pending = { text: fragment.trim(), line: startLine };
      }
    }
  }
  return messages;
}

function openScope(parent, header, pkg, file, messages) {
  const named = /^message\s+(\w+)$/.exec(header);
  if (named) {
    const full = `${parent?.full ?? pkg}.${named[1]}`;
    const message = { full, pkg, file, fields: [] };
    messages.set(full, message);
    return { message };
  }
  return { message: /^oneof\s+\w+$/.test(header) ? parent : null };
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

function resolveMessage(messages, from, type) {
  if (SCALARS.has(type)) return null;
  const bare = type.startsWith(".") ? type.slice(1) : type;
  const scopes = from.full.split(".");
  while (scopes.length > 0) {
    const candidate = `${scopes.join(".")}.${bare}`;
    if (messages.has(candidate)) return messages.get(candidate);
    scopes.pop();
  }
  return messages.get(bare) ?? null;
}

/**
 * ARCH-026: every operator message, followed through the messages its fields name. An
 * [[operator_no_content.allow]] entry (a `via` field, a reason) accepts the content reached through
 * that one field until the schema stops reaching it; an entry that matches nothing is an error.
 */
export function validateOperatorDescriptors(protoFiles, cfg) {
  const messages = parseProtoMessages(protoFiles);
  const forbidden = new Set(cfg.forbidden_data_classes ?? []);
  const allow = (cfg.allow ?? []).map((entry) => ({ ...entry, used: false }));
  const roots = [...messages.values()]
    .filter((m) => (cfg.descriptor_packages ?? []).some((p) => m.pkg.startsWith(p)))
    .sort((a, b) => a.full.localeCompare(b.full));
  const errors = [];
  const reported = new Set();
  for (const root of roots) {
    const seen = new Set([root.full]);
    const queue = [{ message: root, path: [root.full], edges: [] }];
    while (queue.length > 0) {
      const { message, path, edges } = queue.shift();
      for (const field of message.fields) {
        const where = `${message.full}.${field.name}`;
        const accepted = allow.find((entry) => edges.includes(entry.via));
        if (accepted && forbidden.has(field.dataClass)) {
          accepted.used = true;
        } else if (forbidden.has(field.dataClass) && !reported.has(where)) {
          reported.add(where);
          errors.push(
            `ARCH-026: operator-no-content: ${root.full} reaches ${field.dataClass} field ${where} (${message.file}:${field.line}) via ${path.join(" -> ")}; the Operator Plane carries no content`,
          );
        }
        const next = resolveMessage(messages, message, field.type);
        if (next && !seen.has(next.full)) {
          seen.add(next.full);
          queue.push({ message: next, path: [...path, next.full], edges: [...edges, where] });
        }
      }
    }
  }
  for (const entry of allow.filter((e) => !e.used)) {
    errors.push(
      `ARCH-026: operator-no-content: the allow entry via ${entry.via} reaches no content field; remove it from [[operator_no_content.allow]]`,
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

/** ARCH-026: operator handler modules never name a content read or a content-key unwrap. */
export function validateOperatorHandlers(sourceFiles, cfg) {
  const matchers = (cfg.handler_paths ?? []).map((glob) => compileGlob(glob));
  const symbols = cfg.forbidden_symbols ?? [];
  const errors = [];
  for (const { file, content } of sourceFiles) {
    if (!matchers.some((m) => m.test(file))) continue;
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
