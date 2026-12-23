// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";

import { REPO_ROOT, writeGeneratedDocs } from "../check-docs-gen.mjs";

const UNTRACKED_GENERATED = [
  "docs/product/reference/_generated/error-codes.md",
  "docs/product/reference/_generated/crate-layers.md",
  "docs/product/reference/_generated/surfaces-and-support.md",
  "resources/docs/content/reference/_generated/error-codes.md",
  "crates/grdr-proto/descriptors/proto.binpb",
];

const REGISTRY_REL = "contracts/codes/registry.toml";
const PROTO_REL = "contracts/proto/grdr/common/v1alpha1/ids.proto";
const SOURCES_COPIED = [
  ".gitignore",
  REGISTRY_REL,
  "contracts/architecture.toml",
  "contracts/surfaces.toml",
  "contracts/support.toml",
  "lifecycle.toml",
  PROTO_REL,
];
const GENERATED_DOCS_REL = "docs/product/reference/_generated";

function git(cwd, args, { allowFailure = false } = {}) {
  const res = spawnSync(
    "git",
    ["-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "core.autocrlf=false", ...args],
    { cwd, encoding: "utf8" },
  );
  if (res.status !== 0 && !allowFailure) {
    assert.fail(`git ${args.join(" ")} failed: ${res.stderr}`);
  }
  return res;
}

function seedRepo(dir) {
  git(dir, ["init", "-q", "-b", "main"]);
  for (const rel of SOURCES_COPIED) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    cpSync(join(REPO_ROOT, rel), join(dir, rel));
  }
  git(dir, ["add", "-A"]);
  git(dir, ["commit", "-q", "-m", "base"]);
}

function editSources(dir, { codeLine, codeAfter, messageName }) {
  const registryPath = join(dir, REGISTRY_REL);
  const lines = readFileSync(registryPath, "utf8").split("\n");
  const at = lines.findIndex((line) => line.startsWith(codeAfter)) + 1;
  lines.splice(at, 0, codeLine);
  writeFileSync(registryPath, lines.join("\n"));
  if (!messageName) return;
  const protoPath = join(dir, PROTO_REL);
  writeFileSync(protoPath, `${readFileSync(protoPath, "utf8")}\nmessage ${messageName} {}\n`);
}

function commitBranch(dir, name, edit) {
  git(dir, ["checkout", "-q", "-b", name, "main"]);
  editSources(dir, edit);
  writeGeneratedDocs(dir);
  git(dir, ["add", "-A"]);
  git(dir, ["commit", "-q", "-m", name]);
}

function mergeConflicts(dir, left, right) {
  const res = git(dir, ["merge-tree", "--write-tree", "--name-only", left, right], { allowFailure: true });
  const [, ...afterTree] = res.stdout.split("\n");
  const blank = afterTree.indexOf("");
  return afterTree.slice(0, blank === -1 ? afterTree.length : blank);
}

function codeLine(number) {
  return `GRDR-ACP-${number} = { owner = "grdr-acp", file = "programs/grdr-acp/src/lib.rs" }`;
}

test("no generated file named by the issue is tracked, and the generated docs folder is ignored", () => {
  const tracked = git(REPO_ROOT, ["ls-files", "--", ...UNTRACKED_GENERATED]).stdout.trim();
  assert.equal(tracked, "");
  const ignored = git(REPO_ROOT, ["check-ignore", "--no-index", `${GENERATED_DOCS_REL}/error-codes.md`], {
    allowFailure: true,
  });
  assert.equal(ignored.status, 0);
});

test("two branches that each add an error code and change a .proto conflict only in source files", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "grdr-generated-files-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  seedRepo(dir);

  commitBranch(dir, "adds-a", { codeLine: codeLine("9001"), codeAfter: "GRDR-ACP-0001", messageName: "AddedByA" });
  commitBranch(dir, "adds-b", { codeLine: codeLine("9002"), codeAfter: "GRDR-ACP-0006", messageName: "AddedByB" });

  assert.ok(existsSync(join(dir, GENERATED_DOCS_REL, "error-codes.md")), "the generated page exists in the work tree");
  const committed = git(dir, ["ls-tree", "-r", "--name-only", "adds-b"]).stdout.split("\n");
  assert.ok(!committed.some((file) => file.includes("_generated/")), "no generated page is committed");

  const conflicts = mergeConflicts(dir, "adds-a", "adds-b");
  assert.deepEqual(conflicts, [PROTO_REL]);
});

test("two branches that add different error codes in different places merge without a conflict", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "grdr-generated-files-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  seedRepo(dir);

  commitBranch(dir, "adds-a", { codeLine: codeLine("9001"), codeAfter: "GRDR-ACP-0001" });
  commitBranch(dir, "adds-b", { codeLine: codeLine("9002"), codeAfter: "GRDR-ACP-0006" });

  assert.deepEqual(mergeConflicts(dir, "adds-a", "adds-b"), []);
});
