// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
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

export function runBuffaRedactCli(argv = process.argv.slice(2), root = process.cwd()) {
  const check = argv.includes("--check");
  try {
    const result = applyBuffaRedactions(root, { check });
    if (result.drifted.length > 0) {
      for (const rel of result.drifted) {
        console.error(`  redaction drift: ${rel}`);
      }
      console.error(
        "GRDR-GATE-0021: generated Buffa secret redactions/zeroize drifted; run `node scripts/dev/buffa-redact.mjs`",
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
  const descriptorBytes = (opts.readFileSync ?? readFileSync)(resolve(root, DESCRIPTOR_PATH_REL));
  const bufGenText = (opts.readFileSync ?? readFileSync)(resolve(root, BUF_GEN_PATH_REL), "utf8");
  const excludedPackages = parseBuffaExcludedPackages(bufGenText);
  const targets = collectRedactedFields(descriptorBytes, excludedPackages);

  const byFile = new Map();
  for (const target of targets) {
    const rel = fileStemToGenPath(target.fileName);
    if (!byFile.has(rel)) byFile.set(rel, new Map());
    const byMsg = byFile.get(rel);
    if (!byMsg.has(target.messageName)) byMsg.set(target.messageName, []);
    byMsg.get(target.messageName).push(target);
  }

  const read = opts.readFileSync ?? readFileSync;
  const write = opts.writeFileSync ?? writeFileSync;
  const exists = opts.existsSync ?? existsSync;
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
  let inBuffa = false;
  for (const rawLine of bufGenText.split(/\r?\n/)) {
    const line = rawLine.replace(/\s+#.*$/, "").trimEnd();
    const trimmed = line.trim();
    if (!trimmed) continue;
    const localMatch = trimmed.match(/^-\s+local\s*:\s*(.+)$/);
    if (localMatch) {
      inBuffa = localMatch[1].trim().replace(/^["']|["']$/g, "") === "protoc-gen-buffa";
      continue;
    }
    if (!inBuffa) continue;
    const optMatch = trimmed.match(/^-\s+exclude_package\s*=\s*(.+)$/);
    if (optMatch) {
      excluded.push(optMatch[1].trim().replace(/^["']|["']$/g, ""));
    }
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
      collectMessageRedactions(file, msg, null, debugRedactTag, out);
    }
  }
  return out;
}

function collectMessageRedactions(file, msg, parentName, debugRedactTag, out) {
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
    collectMessageRedactions(file, nested, fullMsg, debugRedactTag, out);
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
      const expectedTrimmed = dropImpl.trim();
      if (existingBlock !== expectedTrimmed) {
        throw new Error(`conflicting existing Drop impl for ${msgName} in ${label}`);
      }
      continue;
    }

    const updatedEnd = firstIdx + debugBlock.length;
    out = `${out.slice(0, updatedEnd)}${dropImpl}${out.slice(updatedEnd)}`;
    out = convertStructSerdeDefaultToFieldDefaults(out, msgName, label);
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
    if (/\bdefault\b/.test(inner)) return full;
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
  if (patchedAttrs === attrs && !/\bdefault\b/.test(body)) {
    throw new Error(`missing #[serde(default)] above \`${structMarker}\` in ${label}`);
  }
  if (/#\[serde\(default\)\]/.test(patchedAttrs.slice(patchedAttrs.lastIndexOf("\n\n")))) {
    throw new Error(`unexpected #[serde(default)] remaining on \`${structMarker}\` in ${label}`);
  }
  return `${prefix}${patchedAttrs}${source.slice(structIdx, structBodyOpen)}${patchedBody}${source.slice(structBodyClose + 1)}`;
}

function fileStemToGenPath(fileName) {
  if (!fileName.endsWith(".proto")) {
    throw new Error(`unexpected proto file name ${fileName}`);
  }
  const stem = fileName.slice(0, -".proto".length).replaceAll("/", ".");
  return `${GEN_DIR_REL}/${stem}.rs`;
}

function isPackageExcluded(packageName, excludedPackages) {
  return excludedPackages.some(
    (entry) => packageName === entry || packageName.startsWith(`${entry}.`),
  );
}

function findClosingBrace(text, openIdx, label, context) {
  let depth = 0;
  for (let i = openIdx; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  throw new Error(`unterminated block \`${context}\` in ${label}`);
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
    const tag = Number(keyRes.value >> 3n);
    const wire = Number(keyRes.value & 7n);
    if (tag <= 0) {
      throw new Error(`invalid field tag ${tag} in proto.binpb`);
    }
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
    else if (tag === 4 && wire === WIRE_LEN) file.messages.push(decodeDescriptor(val));
  });
  return file;
}

function decodeDescriptor(buf) {
  const msg = { name: "", fields: [], nestedMessages: [] };
  forEachField(buf, (tag, wire, val) => {
    if (tag === 1 && wire === WIRE_LEN) msg.name = val.toString("utf8");
    else if (tag === 2 && wire === WIRE_LEN) msg.fields.push(decodeFieldDescriptor(val));
    else if (tag === 3 && wire === WIRE_LEN) msg.nestedMessages.push(decodeDescriptor(val));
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
    else if (tag === 8 && wire === WIRE_LEN) field.rawOptions = val;
    else if (tag === 9 && wire === WIRE_VARINT) field.oneofIndex = Number(val);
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
    if (tag === optionTag && wire === WIRE_VARINT) {
      found = val !== 0n;
    }
  });
  return found;
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  process.exitCode = runBuffaRedactCli();
}
