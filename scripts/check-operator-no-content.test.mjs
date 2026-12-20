// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";

import {
  loadOperatorNoContentInputs,
  parseProtoMessages,
  validateOperatorDescriptors,
  validateOperatorHandlers,
  validateOperatorNoContent,
} from "./check-operator-no-content.mjs";
import { parseSimpleToml } from "./toml-parse.mjs";

const ROOT = resolve(import.meta.dirname, "..");
const CFG = {
  descriptor_packages: ["grdr.operator."],
  forbidden_data_classes: ["DATA_CLASS_CONTENT"],
  handler_paths: ["programs/demo/src/rpc/operator*.rs"],
  forbidden_symbols: ["execute_query_ir", "root_unwrap"],
};

const OPERATOR_PROTO = (body) => ({
  file: "contracts/proto/grdr/operator/v1alpha1/demo.proto",
  content: `syntax = "proto3";\npackage grdr.operator.v1alpha1;\nimport "grdr/api/demo.proto";\n${body}\n`,
});

const API_PROTO = (body) => ({
  file: "contracts/proto/grdr/api/demo.proto",
  content: `syntax = "proto3";\npackage grdr.api.v1alpha1;\n${body}\n`,
});

const STRUCTURAL = "[(grdr.common.v1alpha1.data_class) = DATA_CLASS_STRUCTURAL]";
const CONTENT = "[(grdr.common.v1alpha1.data_class) = DATA_CLASS_CONTENT, (grdr.common.v1alpha1.content_kind) = CONTENT_KIND_PROMPT]";

test("an operator message of structural fields passes", () => {
  const errors = validateOperatorDescriptors(
    [OPERATOR_PROTO(`message Health { string status = 1 ${STRUCTURAL}; uint32 count = 2 ${STRUCTURAL}; }`)],
    CFG,
  );
  assert.deepEqual(errors, []);
});

test("a content field on an operator message fails and names the field", () => {
  const errors = validateOperatorDescriptors(
    [OPERATOR_PROTO(`message Probe {\n  string prompt = 1 ${CONTENT};\n}`)],
    CFG,
  );
  assert.equal(errors.length, 1);
  assert.match(errors[0], /ARCH-026/);
  assert.match(errors[0], /grdr\.operator\.v1alpha1\.Probe\.prompt/);
  assert.match(errors[0], /demo\.proto:5/);
});

test("a content field reached through another package, a nested message, a map or a oneof fails", () => {
  const api = API_PROTO(`message Row { string text = 1 ${CONTENT}; }\nmessage Page { repeated Row rows = 1; }`);
  for (const field of [
    "grdr.api.v1alpha1.Page page = 1;",
    "map<string, grdr.api.v1alpha1.Page> pages = 1;",
    "oneof body { grdr.api.v1alpha1.Page page = 1; }",
    "message Inner { grdr.api.v1alpha1.Page page = 1; } Inner inner = 1;",
  ]) {
    const errors = validateOperatorDescriptors([api, OPERATOR_PROTO(`message Reply { ${field} }`)], CFG);
    const expected = field.includes("message Inner") ? 2 : 1;
    assert.equal(errors.length, expected, field);
    assert.match(errors[0], /grdr\.api\.v1alpha1\.Row\.text/);
    assert.match(errors[0], /Reply/);
  }
});

test("content fields outside the operator descriptors, in comments and in enums are not judged", () => {
  const errors = validateOperatorDescriptors(
    [
      API_PROTO(`message Row { string text = 1 ${CONTENT}; }`),
      OPERATOR_PROTO(
        `// string prompt = 1 ${CONTENT};\nmessage Health { string status = 1 ${STRUCTURAL}; }\nenum Kind { KIND_UNSPECIFIED = 0; }`,
      ),
    ],
    CFG,
  );
  assert.deepEqual(errors, []);
});

test("an allow entry accepts only its exact root, path and content field and goes stale when unused", () => {
  const api = API_PROTO(`message Row { string text = 1 ${CONTENT}; string extra = 2 ${CONTENT}; }`);
  const reply = OPERATOR_PROTO(
    "message Reply { Wrapper wrapper = 1; }\nmessage Wrapper { grdr.api.v1alpha1.Row row = 1; }\nmessage Other { grdr.api.v1alpha1.Row row = 1; }",
  );
  const allow = [{
    root: "grdr.operator.v1alpha1.Reply",
    via_path: [
      "grdr.operator.v1alpha1.Reply.wrapper",
      "grdr.operator.v1alpha1.Wrapper.row",
    ],
    field: "grdr.api.v1alpha1.Row.text",
    reason: "x",
  }];
  const errors = validateOperatorDescriptors([api, reply], { ...CFG, allow });
  assert.equal(errors.length, 5, errors.join("\n"));
  assert.ok(errors.some((e) => e.includes("Reply reaches DATA_CLASS_CONTENT field grdr.api.v1alpha1.Row.extra")));
  assert.ok(errors.some((e) => e.includes("Other reaches DATA_CLASS_CONTENT field grdr.api.v1alpha1.Row.text")));
  assert.ok(errors.some((e) => e.includes("Other reaches DATA_CLASS_CONTENT field grdr.api.v1alpha1.Row.extra")));
  assert.ok(errors.some((e) => e.includes("Wrapper reaches DATA_CLASS_CONTENT field grdr.api.v1alpha1.Row.text")));
  assert.ok(errors.some((e) => e.includes("Wrapper reaches DATA_CLASS_CONTENT field grdr.api.v1alpha1.Row.extra")));
  const stale = validateOperatorDescriptors([API_PROTO(`message Row { string text = 1 ${STRUCTURAL}; }`), reply], { ...CFG, allow });
  assert.equal(stale.length, 1);
  assert.match(stale[0], /allow entry for grdr\.operator\.v1alpha1\.Reply -> grdr\.api\.v1alpha1\.Row\.text reaches no content field/);
});

test("an un-allowed sibling AuditEntry field on an allowed root fails", () => {
  const api = API_PROTO(
    `message PolicyRule { string cedar = 1 ${CONTENT}; }\nmessage PolicyAuditChange { PolicyRule before = 1; PolicyRule after = 2; }\nmessage AuditEntry { PolicyAuditChange policy_change = 1; }`,
  );
  const allow = [
    {
      root: "grdr.operator.v1alpha1.Reply",
      via_path: [
        "grdr.operator.v1alpha1.Reply.activity",
        "grdr.api.v1alpha1.AuditEntry.policy_change",
        "grdr.api.v1alpha1.PolicyAuditChange.before",
      ],
      field: "grdr.api.v1alpha1.PolicyRule.cedar",
      reason: "cleared",
    },
    {
      root: "grdr.operator.v1alpha1.Reply",
      via_path: [
        "grdr.operator.v1alpha1.Reply.activity",
        "grdr.api.v1alpha1.AuditEntry.policy_change",
        "grdr.api.v1alpha1.PolicyAuditChange.after",
      ],
      field: "grdr.api.v1alpha1.PolicyRule.cedar",
      reason: "cleared",
    },
  ];
  const clean = OPERATOR_PROTO("message Reply { grdr.api.v1alpha1.AuditEntry activity = 1; }");
  assert.deepEqual(validateOperatorDescriptors([api, clean], { ...CFG, allow }), []);
  const sibling = OPERATOR_PROTO(
    "message Reply { grdr.api.v1alpha1.AuditEntry activity = 1; grdr.api.v1alpha1.AuditEntry extra = 2; }",
  );
  const errors = validateOperatorDescriptors([api, sibling], { ...CFG, allow });
  assert.equal(errors.length, 1, errors.join("\n"));
  assert.match(errors[0], /Reply reaches DATA_CLASS_CONTENT field grdr\.api\.v1alpha1\.PolicyRule\.cedar/);
});

test("an operator service RPC referencing a non-operator content message fails", () => {
  const api = API_PROTO(`message SecretReply { string body = 1 ${CONTENT}; }\nmessage Empty {}`);
  const svc = OPERATOR_PROTO("service Op { rpc Leak(grdr.api.v1alpha1.Empty) returns (grdr.api.v1alpha1.SecretReply) {} }");
  const errors = validateOperatorDescriptors([api, svc], CFG);
  assert.equal(errors.length, 1, errors.join("\n"));
  assert.match(errors[0], /grdr\.api\.v1alpha1\.SecretReply reaches DATA_CLASS_CONTENT field grdr\.api\.v1alpha1\.SecretReply\.body/);
});

test("operator handler check follows #[path] modules", () => {
  const rootFile = handler('#[path = "child_helper.rs"]\nmod child;\nfn ok() {}');
  const child = handler("pub fn bad() { root_unwrap(); }", "programs/demo/src/rpc/child_helper.rs");
  const errors = validateOperatorHandlers([rootFile, child], CFG);
  assert.equal(errors.length, 1, errors.join("\n"));
  assert.match(errors[0], /child_helper\.rs:1 names `root_unwrap`/);
});

test("the parser reads fields, options and nested messages", () => {
  const messages = parseProtoMessages([
    OPERATOR_PROTO(
      `message Outer {\n  reserved 900 to 999;\n  message Inner { optional string a = 1 ${STRUCTURAL}; }\n  repeated Inner items = 1;\n}`,
    ),
  ]);
  const outer = messages.get("grdr.operator.v1alpha1.Outer");
  assert.deepEqual(outer.fields.map((f) => f.name), ["items"]);
  assert.deepEqual(messages.get("grdr.operator.v1alpha1.Outer.Inner").fields.map((f) => f.dataClass), ["DATA_CLASS_STRUCTURAL"]);
});

const handler = (content, file = "programs/demo/src/rpc/operator.rs") => ({ file, content });

test("an operator handler that names a content read or a key unwrap fails", () => {
  const read = validateOperatorHandlers([handler("fn f(p: &dyn P) { p.execute_query_ir(); }")], CFG);
  assert.equal(read.length, 1);
  assert.match(read[0], /operator\.rs:1 names `execute_query_ir`/);
  const unwrap = validateOperatorHandlers([handler("fn f() {\n    keys.root_unwrap(b, w);\n}")], CFG);
  assert.match(unwrap[0], /operator\.rs:2 names `root_unwrap`/);
  const partialThenExact = validateOperatorHandlers([handler("let x = my_root_unwrap; root_unwrap();")], CFG);
  assert.equal(partialThenExact.length, 1);
  assert.match(partialThenExact[0], /operator\.rs:1 names `root_unwrap`/);
  const edges = validateOperatorHandlers([handler("root_unwrap\nfn g() { execute_query_ir }")], CFG);
  assert.equal(edges.length, 2);
  const literal = validateOperatorHandlers(
    [handler("fn f() { a_x_b(); a.b(); }")],
    { ...CFG, forbidden_symbols: ["a.b"] },
  );
  assert.equal(literal.length, 1);
  assert.match(literal[0], /names `a\.b`/);
  const blank = validateOperatorHandlers([handler("fn f() { ok(); }")], { ...CFG, forbidden_symbols: [""] });
  assert.deepEqual(blank, []);
});

test("test code, comments, strings and other modules are not judged", () => {
  const code = [
    "// root_unwrap is forbidden here",
    'const NOTE: &str = "execute_query_ir";',
    "fn my_root_unwrap() {}",
    "fn root_unwrap_v2() {}",
    "#[cfg(test)]",
    "mod tests { fn f() { execute_query_ir(); } }",
  ].join("\n");
  assert.deepEqual(validateOperatorHandlers([handler(code)], CFG), []);
  assert.deepEqual(validateOperatorHandlers([handler("fn f() { root_unwrap(); }", "programs/demo/src/other.rs")], CFG), []);
});

test("a missing configuration is an error, not a pass", () => {
  assert.equal(validateOperatorNoContent([], [], undefined).length, 1);
});

test("the repository's operator descriptors and handlers carry no content", () => {
  const tracked = execFileSync("git", ["ls-files"], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
    .split(/\r?\n/)
    .filter(Boolean);
  const cfg = parseSimpleToml(readFileSync(resolve(ROOT, "contracts/architecture.toml"), "utf8")).operator_no_content;
  const { protoFiles, sourceFiles } = loadOperatorNoContentInputs(ROOT, tracked);
  const operatorMessages = [...parseProtoMessages(protoFiles).keys()].filter((name) => name.startsWith("grdr.operator."));
  assert.ok(operatorMessages.length > 20, `parsed ${operatorMessages.length} operator messages`);
  assert.deepEqual(validateOperatorNoContent(protoFiles, sourceFiles, cfg), []);
});

test("the repository check fails on a fixture that adds a content field to an operator route", () => {
  const tracked = execFileSync("git", ["ls-files"], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
    .split(/\r?\n/)
    .filter(Boolean);
  const cfg = parseSimpleToml(readFileSync(resolve(ROOT, "contracts/architecture.toml"), "utf8")).operator_no_content;
  const { protoFiles, sourceFiles } = loadOperatorNoContentInputs(ROOT, tracked);
  const planted = protoFiles.map((p) =>
    p.file.endsWith("operator/v1alpha1/runtime.proto")
      ? { ...p, content: p.content.replace("message ConfigDiffEntry {", `message ConfigDiffEntry {\n  string excerpt = 99 ${CONTENT};`) }
      : p,
  );
  const errors = validateOperatorNoContent(planted, sourceFiles, cfg);
  assert.ok(errors.some((e) => e.includes("ConfigDiffEntry.excerpt")), errors.join("\n"));
});

test("the repository check fails on a forbidden symbol in rpc/support_access.rs", () => {
  const tracked = execFileSync("git", ["ls-files"], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
    .split(/\r?\n/)
    .filter(Boolean);
  const cfg = parseSimpleToml(readFileSync(resolve(ROOT, "contracts/architecture.toml"), "utf8")).operator_no_content;
  const { protoFiles, sourceFiles } = loadOperatorNoContentInputs(ROOT, tracked);
  const planted = sourceFiles.map((s) =>
    s.file === "programs/grdr-server/src/rpc/support_access.rs"
      ? { ...s, content: `${s.content}\nfn planted_leak() { execute_query_ir(); }\n` }
      : s,
  );
  const errors = validateOperatorNoContent(protoFiles, planted, cfg);
  assert.ok(
    errors.some((e) => e.includes("rpc/support_access.rs") && e.includes("execute_query_ir")),
    errors.join("\n"),
  );
});
