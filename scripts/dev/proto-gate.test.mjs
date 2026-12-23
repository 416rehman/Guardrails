// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import {
  BREAKING_BASE,
  checkGeneratedDrift,
  ensurePinnedTools,
  parseBufGenConfig,
  resolveBreakingTarget,
  runProtoGate,
} from "./proto-gate.mjs";

function makeIo() {
  const out = [];
  const err = [];
  return {
    out,
    err,
    io: {
      stdout: (line) => out.push(String(line)),
      stderr: (line) => err.push(String(line)),
    },
  };
}

function repoTemp(t, prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("parseBufGenConfig extracts local plugins and output directories and rejects remote plugins", () => {
  const parsed = parseBufGenConfig(
    readFileSync(resolve("contracts/proto/buf.gen.yaml"), "utf8"),
  );
  assert.deepEqual(parsed.toolNames, ["protoc-gen-connect-openapi"]);
  assert.deepEqual(parsed.outDirs, ["contracts/proto/gen/openapi"]);

  const multi = parseBufGenConfig(`
version: v2
clean: true
plugins:
  - local: protoc-gen-connect-openapi # primary
    out: gen/openapi
  - local: protoc-gen-prost
    out: "gen/rust"
`);
  assert.deepEqual(multi.toolNames, ["protoc-gen-connect-openapi", "protoc-gen-prost"]);
  assert.deepEqual(multi.outDirs, ["contracts/proto/gen/openapi", "contracts/proto/gen/rust"]);

  assert.throws(
    () =>
      parseBufGenConfig(`
version: v2
plugins:
  - remote: buf.build/protocolbuffers/go
    out: gen/go
`),
    /remote plugins are forbidden/,
  );
});

test("ensurePinnedTools installs missing binaries via install_tool.py and fails with GRDR-GATE-0016 on error", (t) => {
  const root = repoTemp(t, "grdr-proto-tools-");
  const installed = new Set();
  const exe = process.platform === "win32" ? ".exe" : "";
  installed.add(join(root, "target/tools/bin", `buf${exe}`));

  const res = ensurePinnedTools(root, ["buf", "protoc-gen-connect-openapi"], {
    existsSync: (p) => installed.has(p),
    run: (cmd, args) => {
      if (args.includes("import tomllib")) return { status: 0, stdout: "", stderr: "" };
      if (cmd === "python3" && args[1] === ".github/actions/install-tool/install_tool.py") {
        const tool = args[2];
        installed.add(join(root, "target/tools/bin", `${tool}${exe}`));
        return { status: 0, stdout: "", stderr: "" };
      }
      return { status: 1, stdout: "", stderr: "unexpected command" };
    },
  });
  assert.equal(res.ok, true);
  assert.ok(res.tools.buf.endsWith(`buf${exe}`));
  assert.ok(res.tools["protoc-gen-connect-openapi"].endsWith(`protoc-gen-connect-openapi${exe}`));

  const missingPython = ensurePinnedTools(root, ["missing-tool"], {
    existsSync: () => false,
    run: () => ({ status: 1, stdout: "", stderr: "missing" }),
  });
  assert.equal(missingPython.ok, false);
  assert.equal(missingPython.code, "GRDR-GATE-0016");
});

test("resolveBreakingTarget supports PR merge-base, push-to-main parent commit, and release tags", () => {
  assert.equal(BREAKING_BASE.branch, "main");

  const pushTarget = resolveBreakingTarget("/repo", {
    env: { GITHUB_EVENT_NAME: "push", GITHUB_REF: "refs/heads/main" },
    run: (_cmd, args) => {
      if (args[3] === "HEAD^1^{commit}") return { status: 0, stdout: "abc1234\n", stderr: "" };
      return { status: 1, stdout: "", stderr: "" };
    },
  });
  assert.equal(pushTarget.ok, true);
  assert.equal(pushTarget.commit, "abc1234");
  assert.equal(pushTarget.label, "HEAD^1");

  const prTarget = resolveBreakingTarget("/repo", {
    env: { GITHUB_EVENT_NAME: "pull_request", GITHUB_BASE_REF: "main" },
    run: (_cmd, args) => {
      if (args[3] === "refs/remotes/origin/main^{commit}") return { status: 0, stdout: "deadbeef\n", stderr: "" };
      if (args[0] === "merge-base") return { status: 0, stdout: "cafebabe0000\n", stderr: "" };
      return { status: 1, stdout: "", stderr: "" };
    },
  });
  assert.equal(prTarget.ok, true);
  assert.equal(prTarget.commit, "cafebabe0000");

  const tagTarget = resolveBreakingTarget("/repo", {
    breakingBase: { kind: "tag", branch: "main", tagPattern: "v*" },
    run: (_cmd, args) => {
      if (args[0] === "describe") return { status: 0, stdout: "v0.1.0\n", stderr: "" };
      if (args[3] === "v0.1.0^{commit}") return { status: 0, stdout: "feedface\n", stderr: "" };
      return { status: 1, stdout: "", stderr: "" };
    },
  });
  assert.equal(tagTarget.ok, true);
  assert.equal(tagTarget.label, "v0.1.0");
  assert.equal(tagTarget.commit, "feedface");
});

test("checkGeneratedDrift fails with GRDR-GATE-0022 and names modified and untracked files", () => {
  const { err, io } = makeIo();
  const code = checkGeneratedDrift(
    "/repo",
    ["contracts/proto/gen/openapi"],
    {
      run: (_cmd, args) => {
        if (args[0] === "diff") {
          return {
            status: 1,
            stdout: "contracts/proto/gen/openapi/old.openapi.yaml\n",
            stderr: "",
          };
        }
        return {
          status: 0,
          stdout: "contracts/proto/gen/openapi/new.openapi.yaml\n",
          stderr: "",
        };
      },
    },
    io,
  );
  assert.equal(code, 1);
  const text = err.join("\n");
  assert.match(text, /GRDR-GATE-0022/);
  assert.match(text, /old\.openapi\.yaml/);
  assert.match(text, /new\.openapi\.yaml/);
});

test("runProtoGate fails locally on breaking changes, warns in CI with contract:breaking, and fails on lint", (t) => {
  const root = repoTemp(t, "grdr-proto-gate-");
  mkdirSync(join(root, "contracts/proto"), { recursive: true });
  writeFileSync(
    join(root, "contracts/proto/buf.gen.yaml"),
    "version: v2\nplugins:\n  - local: protoc-gen-connect-openapi\n    out: gen/openapi\n",
  );
  const exe = process.platform === "win32" ? ".exe" : "";
  const binDir = join(root, "target/tools/bin");
  mkdirSync(binDir, { recursive: true });
  writeFileSync(join(binDir, `buf${exe}`), "");
  writeFileSync(join(binDir, `protoc-gen-connect-openapi${exe}`), "");

  const fakeDeps = (opts) => ({
    existsSync: () => true,
    readFileSync: (p, enc) => readFileSync(p, enc),
    execFileSync: () => Buffer.alloc(0),
    mkdtempSync: () => join(root, "tmp-base"),
    rmSync: () => {},
    env: opts.env,
    io: opts.io,
    run: (cmd, args) => {
      if (cmd === "git" && args[0] === "rev-parse") return { status: 0, stdout: "basecommit\n", stderr: "" };
      if (cmd === "git" && args[0] === "merge-base") return { status: 0, stdout: "basecommit\n", stderr: "" };
      if (cmd === "git" && args[0] === "ls-tree") return { status: 0, stdout: opts.lsTree ?? "contracts/proto/a.proto\n", stderr: "" };
      if (cmd === "git") return { status: 0, stdout: "", stderr: "" };
      if (args[0] === "lint") return { status: opts.lintFail ? 100 : 0, stdout: opts.lintFail ? "bad lint\n" : "", stderr: "" };
      if (args[0] === "breaking") return { status: opts.breakingFail ? 100 : 0, stdout: opts.breakingFail ? "Field deleted\n" : "", stderr: "" };
      return { status: 0, stdout: "", stderr: "" };
    },
  });

  // The descriptor set is built by cargo from the sources, so the gate never writes one
  {
    const { io } = makeIo();
    const bufCalls = [];
    const buildOutputs = [];
    const deps = fakeDeps({ io, env: {} });
    const run = deps.run;
    const code = runProtoGate(root, {
      ...deps,
      run: (cmd, args, opts) => {
        if (cmd !== "git") bufCalls.push(args[0]);
        if (args[0] === "build") buildOutputs.push(args[args.indexOf("-o") + 1]);
        return run(cmd, args, opts);
      },
    });
    assert.equal(code, 0);
    assert.ok(bufCalls.includes("generate"));
    assert.ok(buildOutputs.every((out) => !out.endsWith("proto.binpb")), "the gate must not write a descriptor set");
  }

  // Lint failure -> GRDR-GATE-0017
  {
    const { err, io } = makeIo();
    const code = runProtoGate(root, fakeDeps({ io, env: {}, lintFail: true }));
    assert.equal(code, 1);
    assert.match(err.join("\n"), /GRDR-GATE-0017/);
  }

  // Breaking failure locally -> GRDR-GATE-0019 + prints label rule (even if env var set outside CI)
  {
    const { err, io } = makeIo();
    const code = runProtoGate(
      root,
      fakeDeps({
        io,
        env: { GRDR_PROTO_BREAKING_LABEL: "true" },
        breakingFail: true,
        lsTree: "contracts/proto/a.proto\n",
      }),
    );
    assert.equal(code, 1);
    const text = err.join("\n");
    assert.match(text, /GRDR-GATE-0019/);
    assert.match(text, /contract:breaking/);
    assert.match(text, /Field deleted/);
  }

  // In CI PR with contract:breaking label -> logs warning naming each break and passes
  {
    const { err, io } = makeIo();
    const code = runProtoGate(
      root,
      fakeDeps({
        io,
        env: {
          CI: "true",
          GITHUB_EVENT_NAME: "pull_request",
          GITHUB_BASE_REF: "main",
          GRDR_PROTO_BREAKING_LABEL: "true",
        },
        breakingFail: true,
        lsTree: "contracts/proto/a.proto\n",
      }),
    );
    assert.equal(code, 0);
    const text = err.join("\n");
    assert.match(text, /::warning::contract:breaking label active/);
    assert.match(text, /Field deleted/);
  }

  // On push to main merged from a contract:breaking PR -> also warns instead of failing
  {
    const { err, io } = makeIo();
    const code = runProtoGate(
      root,
      fakeDeps({
        io,
        env: {
          CI: "true",
          GITHUB_EVENT_NAME: "push",
          GITHUB_REF: "refs/heads/main",
          GRDR_PROTO_BREAKING_LABEL: "true",
        },
        breakingFail: true,
        lsTree: "contracts/proto/a.proto\n",
      }),
    );
    assert.equal(code, 0);
    assert.match(err.join("\n"), /::warning::contract:breaking label active/);
  }
});
