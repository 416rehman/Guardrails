// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  applyBuffaRedactions,
  collectRedactedFields,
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
  return Buffer.concat([encodeVarint((tag << 3) | 2), encodeVarint(buf.length), buf]);
}

function varintField(tag, val) {
  return Buffer.concat([encodeVarint((tag << 3) | 0), encodeVarint(val)]);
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

  const rawOpts = redact ? varintField(16, 1) : Buffer.alloc(0);
  const fieldParts = [
    lenField(1, fieldName),
    varintField(3, 2),
    varintField(4, fieldLabel),
    varintField(5, fieldType),
  ];
  if (rawOpts.length > 0) fieldParts.push(lenField(8, rawOpts));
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

test("parseBuffaExcludedPackages reads only protoc-gen-buffa exclusions", () => {
  const cfg = `
version: v2
plugins:
  - local: protoc-gen-connect-openapi
    opt:
      - exclude_package=should.not.apply
  - local: protoc-gen-buffa
    opt:
      - views=false
      - exclude_package=grdr.event
      - exclude_package="grdr.local"
`;
  assert.deepEqual(parseBuffaExcludedPackages(cfg), ["grdr.event", "grdr.local"]);
});

test("patchBuffaSource redacts annotated field, adds Drop zeroize, converts serde(default), and is idempotent", () => {
  const src = `
#[derive(::serde::Serialize, ::serde::Deserialize)]
#[serde(default)]
pub struct CreateDeploymentKeyResponse {
    #[serde(
        rename = "key",
        skip_serializing_if = "is_unset"
    )]
    pub key: String,
    #[serde(
        rename = "plaintextToken",
        alias = "plaintext_token"
    )]
    pub plaintext_token: String,
    #[serde(skip)]
    pub __buffa_unknown_fields: Vec<u8>,
}
impl ::core::fmt::Debug for CreateDeploymentKeyResponse {
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        f.debug_struct("CreateDeploymentKeyResponse")
            .field("key", &self.key)
            .field("plaintext_token", &self.plaintext_token)
            .finish()
    }
}
`;
  const byMsg = new Map([
    ["CreateDeploymentKeyResponse", [{ fieldName: "plaintext_token", optional: false }]],
  ]);
  const once = patchBuffaSource(src, byMsg, "test.rs");
  assert.doesNotMatch(once, /#\[serde\(default\)\]\r?\npub struct CreateDeploymentKeyResponse/);
  assert.match(once, /#\[serde\(\n\s*default,\n\s*rename = "key"/);
  assert.match(once, /#\[serde\(default, skip\)\]/);
  assert.match(once, /\.field\("key", &self\.key\)/);
  assert.match(once, /\.field\("plaintext_token", &"\[redacted\]"\)/);
  assert.match(once, /impl ::core::ops::Drop for CreateDeploymentKeyResponse/);
  assert.match(once, /::zeroize::Zeroize::zeroize\(&mut self\.plaintext_token\);/);

  const twice = patchBuffaSource(once, byMsg, "test.rs");
  assert.equal(twice, once);

  const nativeSrc = src.replace(
    '.field("plaintext_token", &self.plaintext_token)',
    '.field("plaintext_token", &::core::format_args!("[REDACTED]"))',
  );
  const nativePatched = patchBuffaSource(nativeSrc, byMsg, "native.rs");
  assert.match(nativePatched, /&::core::format_args!\("\[REDACTED\]"\)/);
  assert.match(nativePatched, /impl ::core::ops::Drop for CreateDeploymentKeyResponse/);
  assert.equal(patchBuffaSource(nativePatched, byMsg, "native.rs"), nativePatched);
});

test("patchBuffaSource supports optional fields and fails closed on missing Debug/field or conflicting Drop", () => {
  const optSrc = `
#[serde(default)]
pub struct SecretReply {
    #[serde(rename = "token")]
    pub token: Option<String>,
}
impl ::core::fmt::Debug for SecretReply {
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        f.debug_struct("SecretReply").field("token", &self.token).finish()
    }
}
`;
  const optPatched = patchBuffaSource(
    optSrc,
    new Map([["SecretReply", [{ fieldName: "token", optional: true }]]]),
    "opt.rs",
  );
  assert.match(optPatched, /if let ::core::option::Option::Some\(ref mut secret\) = self\.token/);

  assert.throws(
    () =>
      patchBuffaSource(
        "pub struct Missing {}",
        new Map([["Missing", [{ fieldName: "secret", optional: false }]]]),
        "missing.rs",
      ),
    /missing `impl ::core::fmt::Debug for Missing \{`/,
  );

  assert.throws(
    () =>
      patchBuffaSource(
        optSrc,
        new Map([["SecretReply", [{ fieldName: "other", optional: false }]]]),
        "missing-field.rs",
      ),
    /missing redacted Debug entry for "other"/,
  );

  assert.throws(
    () =>
      patchBuffaSource(
        `${optSrc}\nimpl Drop for SecretReply { fn drop(&mut self) {} }\n`,
        new Map([["SecretReply", [{ fieldName: "token", optional: true }]]]),
        "conflict-drop.rs",
      ),
    /conflicting existing Drop impl/,
  );
});

test("collectRedactedFields reads debug_redact dynamically and fails closed on unsupported shapes", () => {
  const valid = collectRedactedFields(makeDescriptorSet());
  assert.equal(valid.length, 1);
  assert.equal(valid[0].messageName, "CreateDeploymentKeyResponse");
  assert.equal(valid[0].fieldName, "plaintext_token");

  assert.equal(collectRedactedFields(makeDescriptorSet(), ["grdr.api.inventory"]).length, 0);
  assert.equal(collectRedactedFields(makeDescriptorSet({ redact: false })).length, 0);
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
  assert.equal(
    collectRedactedFields(makeDescriptorSet({ oneofIndex: 0, proto3Optional: true })).length,
    1,
  );
});

test("applyBuffaRedactions detects drift in --check mode", () => {
  const descriptor = makeDescriptorSet();
  const genRel = "crates/grdr-proto/src/gen/grdr.api.inventory.v1alpha1.inventory.rs";
  let fileText = `
#[serde(default)]
pub struct CreateDeploymentKeyResponse {
    #[serde(rename = "plaintextToken")]
    pub plaintext_token: String,
}
impl ::core::fmt::Debug for CreateDeploymentKeyResponse {
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        f.debug_struct("CreateDeploymentKeyResponse")
            .field("plaintext_token", &self.plaintext_token)
            .finish()
    }
}
`;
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
