// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const DESCRIPTOR_PATH_REL = "crates/grdr-proto/descriptors/proto.binpb";
const BUF_GEN_PATH_REL = "contracts/proto/buf.gen.yaml";
const GEN_DIR_REL = "crates/grdr-proto/src/gen";

const WIRE_VARINT = 0;
const WIRE_I64 = 1;
const WIRE_LEN = 2;
const WIRE_I32 = 5;

const FIELD_LABEL_REPEATED = 3;
const FIELD_TYPE_STRING = 9;
const FIELD_TYPE_BYTES = 12;
const MAX_DESCRIPTOR_DEPTH = 64;
const MAX_FIELD_TAG = 0x1fffffffn;
const STANDALONE_DEFAULT_KEY = /(?:^|,)\s*default\s*(?:,|$|=)/;

export function runBuffaRedactCli(argv = process.argv.slice(2), root = process.cwd()) {
  const check = argv.includes("--check");
  try {
    const result = applyBuffaRedactions(root, { check });
    if (result.drifted.length > 0) {
      for (const rel of result.drifted) {
        console.error(`  redaction drift: ${rel}`);
      }
      console.error(
        "GRDR-GATE-0022: generated Buffa secret redactions/zeroize drifted; run `node scripts/dev/buffa-redact.mjs`",
      );
      return 1;
    }
    const mode = check ? "verified" : "applied";
    console.log(
      `buffa-redact: ${mode} ${result.fieldCount} debug_redact field(s) across ${result.updated.length} file(s)`,
    );
    return 0;
  } catch (err) {
    console.error(`GRDR-GATE-0021: buffa-redact failed: ${err.message}`);
    return 1;
  }
}

export function applyBuffaRedactions(root, opts = {}) {
  const check = Boolean(opts.check);
  const read = opts.readFileSync ?? readFileSync;
  const write = opts.writeFileSync ?? writeFileSync;
  const exists = opts.existsSync ?? existsSync;

  const descriptorBytes = read(resolve(root, DESCRIPTOR_PATH_REL));
  const bufGenText = read(resolve(root, BUF_GEN_PATH_REL), "utf8");
  const excludedPackages = parseBuffaExcludedPackages(bufGenText);
  const targets = collectRedactedFields(descriptorBytes, excludedPackages);

  const byFile = new Map();
  for (const target of targets) {
    const rel = fileStemToGenPath(root, target.fileName);
    if (!byFile.has(rel)) byFile.set(rel, new Map());
    const byMsg = byFile.get(rel);
    if (!byMsg.has(target.messageName)) byMsg.set(target.messageName, []);
    byMsg.get(target.messageName).push(target);
  }

  const updated = [];
  const drifted = [];

  for (const [rel, byMsg] of byFile.entries()) {
    const fullPath = resolve(root, rel);
    if (!exists(fullPath)) {
      throw new Error(`missing generated Buffa file ${rel} for debug_redact field(s)`);
    }
    const original = read(fullPath, "utf8");
    const next = patchBuffaSource(original, byMsg, rel);
    if (next !== original) {
      if (check) {
        drifted.push(rel);
      } else {
        write(fullPath, next, "utf8");
        updated.push(rel);
      }
    }
  }

  return {
    fieldCount: targets.length,
    updated,
    drifted,
  };
}

export function parseBuffaExcludedPackages(bufGenText) {
  const excluded = [];
  let inPlugins = false;
  let pluginIndent = -1;
  let pluginPropIndent = -1;
  let inBuffa = false;
  let inOpt = false;
  let optIndent = -1;

  for (const rawLine of bufGenText.split(/\r?\n/)) {
    const clean = stripYamlComment(rawLine).trimEnd();
    const trimmed = clean.trim();
    if (!trimmed) continue;

    const indent = clean.length - clean.trimStart().length;

    if (indent === 0 && /^[a-zA-Z0-9_-]+\s*:/.test(clean)) {
      inPlugins = clean.startsWith("plugins:");
      pluginIndent = -1;
      pluginPropIndent = -1;
      inBuffa = false;
      inOpt = false;
      optIndent = -1;
      continue;
    }
    if (!inPlugins) continue;

    const itemMatch = trimmed.match(/^-\s+([a-zA-Z0-9_-]+)\s*:\s*(.*)$/);
    if (itemMatch && (pluginIndent === -1 || indent <= pluginIndent)) {
      pluginIndent = indent;
      pluginPropIndent = -1;
      inOpt = false;
      optIndent = -1;
      inBuffa = itemMatch[1] === "local" && unquoteYaml(itemMatch[2]) === "protoc-gen-buffa";
      continue;
    }

    if (inOpt && indent <= optIndent) {
      inOpt = false;
      optIndent = -1;
    }

    const propMatch = trimmed.match(/^([a-zA-Z0-9_-]+)\s*:\s*(.*)$/);
    if (propMatch && indent > pluginIndent && (pluginPropIndent === -1 || indent <= pluginPropIndent)) {
      pluginPropIndent = indent;
      if (propMatch[1] === "local") {
        inBuffa = unquoteYaml(propMatch[2]) === "protoc-gen-buffa";
        inOpt = false;
        optIndent = -1;
      } else if (propMatch[1] === "opt") {
        inOpt = inBuffa;
        optIndent = indent;
      } else {
        inOpt = false;
        optIndent = -1;
      }
      continue;
    }

    if (!inBuffa || !inOpt || !trimmed.startsWith("-")) continue;
    const rawOpt = trimmed.replace(/^-\s*/, "");
    const value = unquoteYaml(rawOpt);
    if (!value.startsWith("exclude_package=")) continue;
    const pkg = unquoteYaml(value.slice("exclude_package=".length));
    if (!pkg) {
      throw new Error("empty exclude_package= value in contracts/proto/buf.gen.yaml");
    }
    excluded.push(pkg);
  }
  return excluded;
}

export function collectRedactedFields(descriptorBytes, excludedPackages = []) {
  const buf = Buffer.isBuffer(descriptorBytes) ? descriptorBytes : Buffer.from(descriptorBytes);
  const files = decodeFileDescriptorSet(buf);
  const debugRedactTag = findFieldOptionTag(files, "debug_redact");
  if (debugRedactTag === null) {
    throw new Error("google.protobuf.FieldOptions.debug_redact missing from proto.binpb");
  }

  const out = [];
  for (const file of files) {
    if (isPackageExcluded(file.packageName, excludedPackages)) continue;
    for (const msg of file.messages) {
      collectMessageRedactions(file, msg, null, debugRedactTag, out, 0);
    }
  }
  return out;
}

function collectMessageRedactions(file, msg, parentName, debugRedactTag, out, depth) {
  if (depth > MAX_DESCRIPTOR_DEPTH) {
    throw new Error(
      `message traversal exceeded max depth ${MAX_DESCRIPTOR_DEPTH} in ${file.name}`,
    );
  }
  const fullMsg = parentName ? `${parentName}.${msg.name}` : msg.name;
  for (const field of msg.fields) {
    if (!hasBoolOption(field.rawOptions, debugRedactTag)) continue;
    if (parentName !== null) {
      throw new Error(
        `debug_redact field ${file.packageName}.${fullMsg}.${field.name} is inside a nested message, which buffa-redact does not support yet`,
      );
    }
    if (field.label === FIELD_LABEL_REPEATED) {
      throw new Error(
        `debug_redact field ${file.packageName}.${fullMsg}.${field.name} is repeated, which buffa-redact does not support`,
      );
    }
    if (field.oneofIndex !== null && !field.proto3Optional) {
      throw new Error(
        `debug_redact field ${file.packageName}.${fullMsg}.${field.name} is a oneof member, which buffa-redact does not support`,
      );
    }
    if (field.type !== FIELD_TYPE_STRING && field.type !== FIELD_TYPE_BYTES) {
      throw new Error(
        `debug_redact field ${file.packageName}.${fullMsg}.${field.name} has unsupported protobuf field type ${field.type}`,
      );
    }
    if (!/^[a-z_][a-z0-9_]*$/.test(field.name)) {
      throw new Error(
        `debug_redact field ${file.packageName}.${fullMsg}.${field.name} has unsupported identifier name`,
      );
    }
    out.push({
      fileName: file.name,
      packageName: file.packageName,
      messageName: msg.name,
      fieldName: field.name,
      optional: field.proto3Optional,
    });
  }
  for (const nested of msg.nestedMessages) {
    collectMessageRedactions(file, nested, fullMsg, debugRedactTag, out, depth + 1);
  }
}

export function patchBuffaSource(source, byMsg, label = "<generated>") {
  let out = source;
  for (const [msgName, fields] of byMsg.entries()) {
    const marker = `impl ::core::fmt::Debug for ${msgName} {`;
    const firstIdx = out.indexOf(marker);
    if (firstIdx === -1) {
      throw new Error(`missing \`${marker}\` in ${label}`);
    }
    if (out.indexOf(marker, firstIdx + marker.length) !== -1) {
      throw new Error(`duplicate \`${marker}\` in ${label}`);
    }

    const blockEnd = findClosingBrace(out, firstIdx + marker.length - 1, label, marker);
    let debugBlock = out.slice(firstIdx, blockEnd + 1);
    for (const field of fields) {
      const f = escapeRegExp(field.fieldName);
      const nativeRedacted = new RegExp(
        `\\.field\\("${f}",\\s*&::core::format_args!\\("\\[REDACTED\\]"\\)\\)`,
      );
      const rewrittenRedacted = new RegExp(`\\.field\\("${f}",\\s*&"\\[redacted\\]"\\)`);
      const rawPattern = new RegExp(`(\\.field\\("${f}",\\s*)&self\\.${f}(\\))`);
      if (nativeRedacted.test(debugBlock) || rewrittenRedacted.test(debugBlock)) {
        continue;
      }
      if (rawPattern.test(debugBlock)) {
        debugBlock = debugBlock.replace(rawPattern, '$1&"[redacted]"$2');
      } else {
        throw new Error(
          `missing redacted Debug entry for "${field.fieldName}" in ${msgName} (${label})`,
        );
      }
    }

    const zeroizeLines = fields.map((field) =>
      field.optional
        ? `        if let ::core::option::Option::Some(ref mut secret) = self.${field.fieldName} {\n            ::zeroize::Zeroize::zeroize(secret);\n        }`
        : `        ::zeroize::Zeroize::zeroize(&mut self.${field.fieldName});`,
    );
    const dropImpl = `\nimpl ::core::ops::Drop for ${msgName} {\n    fn drop(&mut self) {\n${zeroizeLines.join("\n")}\n    }\n}`;

    out = `${out.slice(0, firstIdx)}${debugBlock}${out.slice(blockEnd + 1)}`;

    const existingDrop = new RegExp(
      `\\bimpl\\s+(?:::core::ops::|core::ops::|std::ops::)?Drop\\s+for\\s+${escapeRegExp(msgName)}\\s*\\{`,
    );
    const dropMatch = out.match(existingDrop);
    if (dropMatch) {
      const dropStart = dropMatch.index;
      const braceIdx = out.indexOf("{", dropStart);
      const dropEnd = findClosingBrace(out, braceIdx, label, dropMatch[0]);
      const existingBlock = out.slice(dropStart, dropEnd + 1);
      if (existingBlock !== dropImpl.trim()) {
        throw new Error(`conflicting existing Drop impl for ${msgName} in ${label}`);
      }
    } else {
      const updatedEnd = firstIdx + debugBlock.length;
      out = `${out.slice(0, updatedEnd)}${dropImpl}${out.slice(updatedEnd)}`;
    }

    out = convertStructSerdeDefaultToFieldDefaults(out, msgName, label);
    out = patchMessageClearZeroize(out, msgName, fields, label);
  }
  return out;
}

function convertStructSerdeDefaultToFieldDefaults(source, msgName, label) {
  const structMarker = `pub struct ${msgName} {`;
  const structIdx = source.indexOf(structMarker);
  if (structIdx === -1) {
    throw new Error(`missing \`${structMarker}\` in ${label}`);
  }
  if (source.indexOf(structMarker, structIdx + structMarker.length) !== -1) {
    throw new Error(`duplicate \`${structMarker}\` in ${label}`);
  }

  const structBodyOpen = structIdx + structMarker.length - 1;
  const structBodyClose = findClosingBrace(source, structBodyOpen, label, structMarker);
  const body = source.slice(structBodyOpen, structBodyClose + 1);
  const patchedBody = body.replace(/#\[serde\(([\s\S]*?)\)\]/g, (full, inner) => {
    if (STANDALONE_DEFAULT_KEY.test(inner)) return full;
    if (/^\s*\n/.test(inner)) {
      const indentMatch = inner.match(/^\s*\n(\s*)/);
      const indent = indentMatch ? indentMatch[1] : "";
      return `#[serde(\n${indent}default,${inner})]`;
    }
    return `#[serde(default, ${inner})]`;
  });

  const attrWindowStart = Math.max(0, source.lastIndexOf("\n}", structIdx));
  const prefix = source.slice(0, attrWindowStart);
  const attrs = source.slice(attrWindowStart, structIdx);
  const structDefaultPattern = /#\[serde\(default\)\]\r?\n(?=(?:#\[[^\]]*\]\r?\n)*$)/;
  const patchedAttrs = attrs.replace(structDefaultPattern, "");
  const tailChunks = patchedAttrs.split(/\r?\n\r?\n/);
  const immediateAttrs = tailChunks[tailChunks.length - 1] ?? "";
  if (/#\[serde\(default\)\]/.test(immediateAttrs)) {
    throw new Error(`unexpected #[serde(default)] remaining on \`${structMarker}\` in ${label}`);
  }
  if (patchedAttrs === attrs) {
    const fieldAttrs = [...body.matchAll(/#\[serde\(([\s\S]*?)\)\]/g)];
    if (fieldAttrs.length === 0 || fieldAttrs.some((m) => !STANDALONE_DEFAULT_KEY.test(m[1]))) {
      throw new Error(`missing #[serde(default)] above \`${structMarker}\` in ${label}`);
    }
  }
  return `${prefix}${patchedAttrs}${source.slice(structIdx, structBodyOpen)}${patchedBody}${source.slice(structBodyClose + 1)}`;
}

function patchMessageClearZeroize(source, msgName, fields, label) {
  const implMarker = `impl ::buffa::Message for ${msgName} {`;
  const implIdx = source.indexOf(implMarker);
  if (implIdx === -1) {
    throw new Error(`missing \`${implMarker}\` in ${label}`);
  }
  if (source.indexOf(implMarker, implIdx + implMarker.length) !== -1) {
    throw new Error(`duplicate \`${implMarker}\` in ${label}`);
  }

  const implOpen = implIdx + implMarker.length - 1;
  const implClose = findClosingBrace(source, implOpen, label, implMarker);
  const implBody = source.slice(implIdx, implClose + 1);
  const clearMarker = "fn clear(&mut self) {";
  const clearIdx = implBody.indexOf(clearMarker);
  if (clearIdx === -1) {
    throw new Error(`missing \`${clearMarker}\` in ${msgName} (${label})`);
  }
  if (implBody.indexOf(clearMarker, clearIdx + clearMarker.length) !== -1) {
    throw new Error(`duplicate \`${clearMarker}\` in ${msgName} (${label})`);
  }

  const clearOpen = clearIdx + clearMarker.length - 1;
  const clearClose = findClosingBrace(implBody, clearOpen, label, clearMarker);
  let clearBlock = implBody.slice(clearIdx, clearClose + 1);

  for (const field of fields) {
    const f = field.fieldName;
    if (field.optional) {
      const zeroizedOpt = `if let ::core::option::Option::Some(ref mut secret) = self.${f} {\n            ::zeroize::Zeroize::zeroize(secret);\n        }\n        self.${f} = ::core::option::Option::None;`;
      if (clearBlock.includes(zeroizedOpt)) continue;
      const noneStmt = `self.${f} = ::core::option::Option::None;`;
      const clearStmt = `self.${f}.clear();`;
      if (clearBlock.includes(noneStmt)) {
        clearBlock = clearBlock.replace(noneStmt, zeroizedOpt);
      } else if (clearBlock.includes(clearStmt)) {
        clearBlock = clearBlock.replace(clearStmt, zeroizedOpt);
      } else {
        throw new Error(`missing clear statement for optional field "${f}" in ${msgName} (${label})`);
      }
      continue;
    }

    const zeroizedStmt = `::zeroize::Zeroize::zeroize(&mut self.${f});`;
    if (clearBlock.includes(zeroizedStmt)) continue;
    const clearStmt = `self.${f}.clear();`;
    if (!clearBlock.includes(clearStmt)) {
      throw new Error(`missing \`${clearStmt}\` in ${msgName}::clear (${label})`);
    }
    clearBlock = clearBlock.replace(clearStmt, zeroizedStmt);
  }

  const updatedImpl = `${implBody.slice(0, clearIdx)}${clearBlock}${implBody.slice(clearClose + 1)}`;
  return `${source.slice(0, implIdx)}${updatedImpl}${source.slice(implClose + 1)}`;
}

export function fileStemToGenPath(root, fileName) {
  if (!fileName || !fileName.endsWith(".proto")) {
    throw new Error(`unexpected proto file name ${fileName}`);
  }
  if (
    fileName.includes("\\") ||
    fileName.includes("\0") ||
    fileName.startsWith("/") ||
    /^[A-Za-z]:/.test(fileName)
  ) {
    throw new Error(`unsafe proto file path ${fileName}`);
  }
  const segments = fileName.slice(0, -".proto".length).split("/");
  if (segments.some((seg) => !seg || seg === "." || seg === "..")) {
    throw new Error(`unsafe proto file path ${fileName}`);
  }
  const rel = `${GEN_DIR_REL}/${segments.join(".")}.rs`;
  const genRoot = resolve(root, GEN_DIR_REL);
  const full = resolve(root, rel);
  if (!full.startsWith(`${genRoot}${sep}`)) {
    throw new Error(`generated Buffa path escapes ${GEN_DIR_REL}: ${fileName}`);
  }
  return rel;
}

function isPackageExcluded(packageName, excludedPackages) {
  return excludedPackages.some(
    (entry) => packageName === entry || packageName.startsWith(`${entry}.`),
  );
}

function stripYamlComment(line) {
  let quote = "";
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (ch === quote && line[i - 1] !== "\\") quote = "";
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === "#" && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function unquoteYaml(raw) {
  const s = raw.trim();
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    return s.slice(1, -1).replace(/\\(["\\])/g, "$1");
  }
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  return s;
}

function findClosingBrace(text, openIdx, label, context) {
  let depth = 0;
  let i = openIdx;
  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1];

    if (ch === "/" && next === "/") {
      const nl = text.indexOf("\n", i + 2);
      i = nl === -1 ? text.length : nl + 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      const end = text.indexOf("*/", i + 2);
      if (end === -1) throw new Error(`unterminated block comment in ${label}`);
      i = end + 2;
      continue;
    }

    const rawEnd = skipRawString(text, i);
    if (rawEnd !== -1) {
      i = rawEnd;
      continue;
    }
    if (ch === '"' || (ch === "b" && next === '"')) {
      i = skipQuoted(text, ch === "b" ? i + 1 : i, '"', label);
      continue;
    }
    if (ch === "'" || (ch === "b" && next === "'")) {
      const start = ch === "b" ? i + 1 : i;
      const charEnd = trySkipCharLiteral(text, start);
      if (charEnd !== -1) {
        i = charEnd;
        continue;
      }
    }

    if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth === 0) return i;
    }
    i += 1;
  }
  throw new Error(`unterminated block \`${context}\` in ${label}`);
}

function skipRawString(text, idx) {
  let p = idx;
  if (text[p] === "b" && text[p + 1] === "r") p += 2;
  else if (text[p] === "r") p += 1;
  else return -1;

  if (idx > 0 && /[A-Za-z0-9_]/.test(text[idx - 1])) return -1;
  let hashes = 0;
  while (text[p] === "#") {
    hashes += 1;
    p += 1;
  }
  if (text[p] !== '"') return -1;
  const close = `"${"#".repeat(hashes)}`;
  const end = text.indexOf(close, p + 1);
  if (end === -1) {
    throw new Error("unterminated raw string literal while scanning generated Rust");
  }
  return end + close.length;
}

function skipQuoted(text, quoteIdx, quoteChar, label) {
  let i = quoteIdx + 1;
  while (i < text.length) {
    if (text[i] === "\\") {
      i += 2;
      continue;
    }
    if (text[i] === quoteChar) return i + 1;
    i += 1;
  }
  throw new Error(`unterminated string literal in ${label}`);
}

function trySkipCharLiteral(text, quoteIdx) {
  if (text[quoteIdx + 1] === "\\") {
    let i = quoteIdx + 2;
    if (text[i] === "u" && text[i + 1] === "{") {
      const closeBrace = text.indexOf("}", i + 2);
      if (closeBrace !== -1 && text[closeBrace + 1] === "'") return closeBrace + 2;
      return -1;
    }
    const maxEsc = text[i] === "x" ? quoteIdx + 5 : quoteIdx + 3;
    if (text[maxEsc] === "'") return maxEsc + 1;
    return -1;
  }
  if (text[quoteIdx + 2] === "'" && text[quoteIdx + 1] !== "\n") {
    return quoteIdx + 3;
  }
  return -1;
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function readVarint(buf, pos) {
  let result = 0n;
  let shift = 0n;
  while (pos < buf.length) {
    const byte = buf[pos];
    pos += 1;
    if (shift === 63n && byte > 0x01) {
      throw new Error("varint overflow while decoding proto.binpb");
    }
    result |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result, pos };
    }
    shift += 7n;
    if (shift >= 70n) {
      throw new Error("varint overflow while decoding proto.binpb");
    }
  }
  throw new Error("truncated varint while decoding proto.binpb");
}

function forEachField(buf, fn) {
  let pos = 0;
  while (pos < buf.length) {
    const keyRes = readVarint(buf, pos);
    pos = keyRes.pos;
    const rawTag = keyRes.value >> 3n;
    if (rawTag <= 0n || rawTag > MAX_FIELD_TAG) {
      throw new Error(`invalid field tag ${rawTag.toString()} in proto.binpb`);
    }
    const tag = Number(rawTag);
    const wire = Number(keyRes.value & 7n);
    if (wire === WIRE_VARINT) {
      const valRes = readVarint(buf, pos);
      pos = valRes.pos;
      fn(tag, wire, valRes.value);
    } else if (wire === WIRE_I64) {
      if (pos + 8 > buf.length) throw new Error("truncated 64-bit field in proto.binpb");
      fn(tag, wire, buf.subarray(pos, pos + 8));
      pos += 8;
    } else if (wire === WIRE_LEN) {
      const lenRes = readVarint(buf, pos);
      pos = lenRes.pos;
      const len = Number(lenRes.value);
      if (!Number.isSafeInteger(len) || len < 0 || pos + len > buf.length) {
        throw new Error("truncated length-delimited field in proto.binpb");
      }
      fn(tag, wire, buf.subarray(pos, pos + len));
      pos += len;
    } else if (wire === WIRE_I32) {
      if (pos + 4 > buf.length) throw new Error("truncated 32-bit field in proto.binpb");
      fn(tag, wire, buf.subarray(pos, pos + 4));
      pos += 4;
    } else {
      throw new Error(`unsupported wire type ${wire} in proto.binpb`);
    }
  }
}

function decodeFileDescriptorSet(buf) {
  const files = [];
  forEachField(buf, (tag, wire, val) => {
    if (tag === 1 && wire === WIRE_LEN) {
      files.push(decodeFileDescriptor(val));
    }
  });
  return files;
}

function decodeFileDescriptor(buf) {
  const file = { name: "", packageName: "", messages: [] };
  forEachField(buf, (tag, wire, val) => {
    if (tag === 1 && wire === WIRE_LEN) file.name = val.toString("utf8");
    else if (tag === 2 && wire === WIRE_LEN) file.packageName = val.toString("utf8");
    else if (tag === 4 && wire === WIRE_LEN) file.messages.push(decodeDescriptor(val, 0));
  });
  return file;
}

function decodeDescriptor(buf, depth) {
  if (depth > MAX_DESCRIPTOR_DEPTH) {
    throw new Error(`descriptor nesting exceeded max depth ${MAX_DESCRIPTOR_DEPTH}`);
  }
  const msg = { name: "", fields: [], nestedMessages: [] };
  forEachField(buf, (tag, wire, val) => {
    if (tag === 1 && wire === WIRE_LEN) msg.name = val.toString("utf8");
    else if (tag === 2 && wire === WIRE_LEN) msg.fields.push(decodeFieldDescriptor(val));
    else if (tag === 3 && wire === WIRE_LEN) msg.nestedMessages.push(decodeDescriptor(val, depth + 1));
  });
  return msg;
}

function decodeFieldDescriptor(buf) {
  const field = {
    name: "",
    number: 0,
    label: 0,
    type: 0,
    oneofIndex: null,
    proto3Optional: false,
    rawOptions: Buffer.alloc(0),
  };
  forEachField(buf, (tag, wire, val) => {
    if (tag === 1 && wire === WIRE_LEN) field.name = val.toString("utf8");
    else if (tag === 3 && wire === WIRE_VARINT) field.number = Number(val);
    else if (tag === 4 && wire === WIRE_VARINT) field.label = Number(val);
    else if (tag === 5 && wire === WIRE_VARINT) field.type = Number(val);
    else if (tag === 8 && wire === WIRE_LEN) {
      field.rawOptions =
        field.rawOptions.length === 0 ? val : Buffer.concat([field.rawOptions, val]);
    } else if (tag === 9 && wire === WIRE_VARINT) field.oneofIndex = Number(val);
    else if (tag === 17 && wire === WIRE_VARINT) field.proto3Optional = val !== 0n;
  });
  return field;
}

function findFieldOptionTag(files, optionName) {
  for (const file of files) {
    if (file.packageName !== "google.protobuf" || file.name !== "google/protobuf/descriptor.proto") {
      continue;
    }
    const fieldOpts = file.messages.find((m) => m.name === "FieldOptions");
    if (!fieldOpts) return null;
    const field = fieldOpts.fields.find((f) => f.name === optionName);
    return field ? field.number : null;
  }
  return null;
}

function hasBoolOption(rawOptions, optionTag) {
  let found = false;
  forEachField(rawOptions, (tag, wire, val) => {
    if (tag !== optionTag) return;
    if (wire !== WIRE_VARINT) {
      throw new Error(`debug_redact option tag ${optionTag} has unexpected wire type ${wire}`);
    }
    found = val !== 0n;
  });
  return found;
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  process.exitCode = runBuffaRedactCli();
}
