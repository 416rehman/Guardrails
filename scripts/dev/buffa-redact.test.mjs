// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  applyBuffaRedactions,
  collectRedactedFields,
  fileStemToGenPath,
  parseBuffaExcludedPackages,
  patchBuffaSource,
} from "./buffa-redact.mjs";

function encodeVarint(n) {
  let v = BigInt(n);
  const bytes = [];
  while (v >= 0x80n) {
    bytes.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  bytes.push(Number(v));
  return Buffer.from(bytes);
}

function lenField(tag, payload) {
  const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, "utf8");
  return Buffer.concat([encodeVarint((BigInt(tag) << 3n) | 2n), encodeVarint(buf.length), buf]);
}

function varintField(tag, val) {
  return Buffer.concat([encodeVarint((BigInt(tag) << 3n) | 0n), encodeVarint(val)]);
}

function makeDescriptorSet({
  pkg = "grdr.api.inventory.v1alpha1",
  fileName = "grdr/api/inventory/v1alpha1/inventory.proto",
  msgName = "CreateDeploymentKeyResponse",
  fieldName = "plaintext_token",
  fieldType = 9,
  fieldLabel = 1,
  oneofIndex = null,
  proto3Optional = false,
  nested = false,
  redact = true,
  splitOptions = false,
  optionWire = null,
  includeDebugRedactDef = true,
} = {}) {
  const optFields = includeDebugRedactDef
    ? [lenField(2, Buffer.concat([lenField(1, "debug_redact"), varintField(3, 16)]))]
    : [];
  const descriptorProto = lenField(
    1,
    Buffer.concat([
      lenField(1, "google/protobuf/descriptor.proto"),
      lenField(2, "google.protobuf"),
      lenField(4, Buffer.concat([lenField(1, "FieldOptions"), ...optFields])),
    ]),
  );

  const fieldParts = [
    lenField(1, fieldName),
    varintField(3, 2),
    varintField(4, fieldLabel),
    varintField(5, fieldType),
  ];
  if (optionWire !== null) {
    fieldParts.push(lenField(8, optionWire));
  } else if (splitOptions) {
    fieldParts.push(lenField(8, varintField(16, 1)));
    fieldParts.push(lenField(8, varintField(2, 0)));
  } else if (redact) {
    fieldParts.push(lenField(8, varintField(16, 1)));
  }
  if (oneofIndex !== null) fieldParts.push(varintField(9, oneofIndex));
  if (proto3Optional) fieldParts.push(varintField(17, 1));
  const fieldProto = Buffer.concat(fieldParts);

  const innerMsg = Buffer.concat([lenField(1, msgName), lenField(2, fieldProto)]);
  const msgProto = nested
    ? Buffer.concat([lenField(1, "Outer"), lenField(3, innerMsg)])
    : innerMsg;

  const targetFile = lenField(
    1,
    Buffer.concat([lenField(1, fileName), lenField(2, pkg), lenField(4, msgProto)]),
  );
  return Buffer.concat([descriptorProto, targetFile]);
}

function makeMessageFixture({
  msgName = "CreateDeploymentKeyResponse",
  fieldName = "plaintext_token",
  optional = false,
  docComment = "",
  attrs = "#[serde(default)]\n",
  fieldSerde = 'rename = "plaintextToken",\n        alias = "plaintext_token"',
  debugField = `&self.${fieldName}`,
  extraDrop = "",
  clearBody = optional
    ? `        self.${fieldName} = ::core::option::Option::None;`
    : `        self.${fieldName}.clear();`,
} = {}) {
  return `${attrs}pub struct ${msgName} {
    ${docComment}#[serde(
        ${fieldSerde}
    )]
    pub ${fieldName}: String,
    #[serde(skip)]
    pub __buffa_unknown_fields: Vec<u8>,
}
impl ::core::fmt::Debug for ${msgName} {
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        f.debug_struct("${msgName}")
            .field("${fieldName}", ${debugField})
            .finish()
    }
}${extraDrop}
impl ::buffa::Message for ${msgName} {
    fn clear(&mut self) {
${clearBody}
        self.__buffa_unknown_fields.clear();
    }
}
`;
}

test("parseBuffaExcludedPackages scopes strictly to protoc-gen-buffa opt entries and rejects empty values", () => {
  const cfg = `
version: v2
plugins:
  - local: protoc-gen-connect-openapi
    opt:
      - exclude_package=should.not.apply
  - local: protoc-gen-buffa
    other:
      - exclude_package=wrong.key
    opt:
      - views=false
      - exclude_package=grdr.event # comment
      - exclude_package="grdr.local"
      - 'exclude_package=grdr.feed'
  - local: protoc-gen-buffa-packaging
    opt:
      - exclude_package=after.buffa
top_level:
  - exclude_package=outside.plugins
`;
  assert.deepEqual(parseBuffaExcludedPackages(cfg), ["grdr.event", "grdr.local", "grdr.feed"]);

  assert.throws(
    () =>
      parseBuffaExcludedPackages(`
plugins:
  - local: protoc-gen-buffa
    opt:
      - exclude_package=
`),
    /empty exclude_package=/,
  );
});

test("patchBuffaSource redacts Debug, emits Drop and clear() zeroize, converts serde(default), and is idempotent", () => {
  const src = makeMessageFixture({
    docComment: '/// Example literal with unbalanced brace }\n    ',
    fieldSerde: 'rename = "default"',
  });
  const byMsg = new Map([
    ["CreateDeploymentKeyResponse", [{ fieldName: "plaintext_token", optional: false }]],
  ]);
  const once = patchBuffaSource(src, byMsg, "test.rs");
  assert.doesNotMatch(once, /#\[serde\(default\)\]\r?\npub struct CreateDeploymentKeyResponse/);
  assert.match(once, /#\[serde\(\n\s*default,\n\s*rename = "default"/);
  assert.match(once, /#\[serde\(default, skip\)\]/);
  assert.match(once, /\.field\("plaintext_token", &"\[redacted\]"\)/);
  assert.match(once, /impl ::core::ops::Drop for CreateDeploymentKeyResponse/);
  assert.match(once, /::zeroize::Zeroize::zeroize\(&mut self\.plaintext_token\);/);
  assert.match(
    once,
    /fn clear\(&mut self\) \{\s*::zeroize::Zeroize::zeroize\(&mut self\.plaintext_token\);/,
  );

  assert.equal(patchBuffaSource(once, byMsg, "test.rs"), once);

  const nativePatched = patchBuffaSource(
    makeMessageFixture({ debugField: '&::core::format_args!("[REDACTED]")' }),
    byMsg,
    "native.rs",
  );
  assert.match(nativePatched, /&::core::format_args!\("\[REDACTED\]"\)/);
  assert.match(nativePatched, /::zeroize::Zeroize::zeroize\(&mut self\.plaintext_token\);/);
});

test("patchBuffaSource handles optional clear(), no blank line before attrs, and checks serde(default) even when Drop exists", () => {
  const optSrc = makeMessageFixture({
    msgName: "SecretReply",
    fieldName: "token",
    optional: true,
    attrs: "#[serde(default)]\n",
  });
  const optPatched = patchBuffaSource(
    optSrc,
    new Map([["SecretReply", [{ fieldName: "token", optional: true }]]]),
    "opt.rs",
  );
  assert.match(
    optPatched,
    /fn clear\(&mut self\) \{\s*if let ::core::option::Option::Some\(ref mut secret\) = self\.token/,
  );
  assert.match(optPatched, /self\.token = ::core::option::Option::None;/);

  const existingMatchingDrop = makeMessageFixture({
    msgName: "SecretReply",
    fieldName: "token",
    attrs: "#[serde(default)]\n",
    extraDrop:
      "\nimpl ::core::ops::Drop for SecretReply {\n    fn drop(&mut self) {\n        ::zeroize::Zeroize::zeroize(&mut self.token);\n    }\n}",
  });
  const converted = patchBuffaSource(
    existingMatchingDrop,
    new Map([["SecretReply", [{ fieldName: "token", optional: false }]]]),
    "existing-drop.rs",
  );
  assert.doesNotMatch(converted, /#\[serde\(default\)\]\r?\npub struct SecretReply/);
  assert.match(converted, /#\[serde\(\n\s*default,/);
  assert.match(converted, /::zeroize::Zeroize::zeroize\(&mut self\.token\);/);

  assert.throws(
    () =>
      patchBuffaSource(
        makeMessageFixture({
          msgName: "SecretReply",
          fieldName: "token",
          extraDrop: "\nimpl Drop for SecretReply { fn drop(&mut self) {} }",
        }),
        new Map([["SecretReply", [{ fieldName: "token", optional: false }]]]),
        "conflict-drop.rs",
      ),
    /conflicting existing Drop impl/,
  );
});

test("wire decoder merges split options, rejects non-varint debug_redact, enforces depth cap, varint overflow, and tag bounds", () => {
  assert.equal(collectRedactedFields(makeDescriptorSet({ splitOptions: true })).length, 1);

  assert.throws(
    () => collectRedactedFields(makeDescriptorSet({ optionWire: lenField(16, "bad") })),
    /unexpected wire type/,
  );

  // 66 levels of nested DescriptorProto exceeds MAX_DESCRIPTOR_DEPTH (64).
  let deep = Buffer.concat([lenField(1, "Leaf")]);
  for (let i = 0; i < 66; i += 1) {
    deep = Buffer.concat([lenField(1, `L${i}`), lenField(3, deep)]);
  }
  const deepSet = Buffer.concat([
    lenField(
      1,
      Buffer.concat([
        lenField(1, "google/protobuf/descriptor.proto"),
        lenField(2, "google.protobuf"),
        lenField(
          4,
          Buffer.concat([
            lenField(1, "FieldOptions"),
            lenField(2, Buffer.concat([lenField(1, "debug_redact"), varintField(3, 16)])),
          ]),
        ),
      ]),
    ),
    lenField(1, Buffer.concat([lenField(1, "deep.proto"), lenField(2, "grdr.test"), lenField(4, deep)])),
  ]);
  assert.throws(() => collectRedactedFields(deepSet), /exceeded max depth 64/);

  // 10th varint byte > 0x01 overflows uint64.
  const overflowVarint = Buffer.from([
    0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02,
  ]);
  assert.throws(() => collectRedactedFields(overflowVarint), /varint overflow/);

  // Field tag > 2^29 - 1 (0x20000000).
  const badTag = Buffer.concat([encodeVarint((0x20000000n << 3n) | 0n), encodeVarint(1)]);
  assert.throws(() => collectRedactedFields(badTag), /invalid field tag/);

  assert.throws(
    () => collectRedactedFields(makeDescriptorSet({ includeDebugRedactDef: false })),
    /debug_redact missing/,
  );
  assert.throws(
    () => collectRedactedFields(makeDescriptorSet({ fieldType: 5 })),
    /unsupported protobuf field type 5/,
  );
  assert.throws(
    () => collectRedactedFields(makeDescriptorSet({ fieldLabel: 3 })),
    /repeated/,
  );
  assert.throws(
    () => collectRedactedFields(makeDescriptorSet({ oneofIndex: 0 })),
    /oneof member/,
  );
  assert.throws(
    () => collectRedactedFields(makeDescriptorSet({ nested: true })),
    /nested message/,
  );
});

test("fileStemToGenPath rejects Windows traversal, backslashes, drive letters, and absolute paths", () => {
  assert.equal(
    fileStemToGenPath("/repo", "grdr/api/inventory/v1alpha1/inventory.proto"),
    "crates/grdr-proto/src/gen/grdr.api.inventory.v1alpha1.inventory.rs",
  );
  for (const bad of [
    "..\\..\\escape.proto",
    "grdr/../../escape.proto",
    "/etc/passwd.proto",
    "C:/Windows/win.proto",
    "grdr/api/a\\b.proto",
    "grdr/./a.proto",
  ]) {
    assert.throws(() => fileStemToGenPath("/repo", bad), /unsafe proto file path/);
  }
});

test("applyBuffaRedactions detects drift in --check mode", () => {
  const descriptor = makeDescriptorSet();
  const genRel = "crates/grdr-proto/src/gen/grdr.api.inventory.v1alpha1.inventory.rs";
  let fileText = makeMessageFixture();
  const ioDeps = {
    existsSync: () => true,
    readFileSync: (p, enc) => {
      if (p.endsWith("proto.binpb")) return descriptor;
      if (p.endsWith("buf.gen.yaml")) return "plugins:\n  - local: protoc-gen-buffa\n";
      return enc === "utf8" ? fileText : Buffer.from(fileText);
    },
    writeFileSync: (_p, content) => {
      fileText = content;
    },
  };

  const checkBefore = applyBuffaRedactions("/repo", { ...ioDeps, check: true });
  assert.deepEqual(checkBefore.drifted, [genRel]);

  const applied = applyBuffaRedactions("/repo", { ...ioDeps, check: false });
  assert.deepEqual(applied.updated, [genRel]);

  const checkAfter = applyBuffaRedactions("/repo", { ...ioDeps, check: true });
  assert.deepEqual(checkAfter.drifted, []);
});
