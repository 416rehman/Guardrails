// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { formatPlan, loadAreas, planVerify } from "./verify-plan.mjs";

const NO_RUST = { changedRustFiles: [], touchedCrates: [], needsCargoDeny: false, needsArchCheck: false };

function fixture(t, files) {
  const dir = mkdtempSync(join(tmpdir(), "grdr-verify-plan-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(dir, rel, ".."), { recursive: true });
    writeFileSync(join(dir, rel), text, "utf8");
  }
  return dir;
}

function plan(root, changedFiles) {
  return planVerify(root, { ...NO_RUST, changedFiles });
}

test("a web package change checks that package, its dependents and the root suite that imports it", (t) => {
  const root = fixture(t, { "web/packages/ui/package.json": '{"name":"@grdr/ui"}' });
  const steps = plan(root, ["web/packages/ui/src/Button.tsx", "web/packages/ui/src/Card.tsx"]);
  assert.deepEqual(steps, [
    {
      area: "web-package ui",
      kind: "pnpm",
      commands: [
        ["pnpm", "--dir", "web", "--filter", "...@grdr/ui", "run", "--if-present", "typecheck"],
        ["pnpm", "--dir", "web", "exec", "tsc", "--noEmit"],
        ["pnpm", "--dir", "web", "--filter", "@grdr/ui", "run", "--if-present", "test"],
        ["pnpm", "--dir", "web", "exec", "vitest", "run"],
      ],
    },
  ]);
});

test("the root web suite runs once when several packages and apps change", (t) => {
  const root = fixture(t, {
    "web/packages/ui/package.json": '{"name":"@grdr/ui"}',
    "web/packages/kit/package.json": '{"name":"@grdr/kit"}',
    "web/apps/console/package.json": '{"name":"@grdr/console"}',
  });
  const steps = plan(root, ["web/packages/ui/src/a.tsx", "web/packages/kit/src/b.ts", "web/apps/console/src/c.tsx"]);
  const all = steps.flatMap((s) => s.commands.map((args) => args.join(" ")));
  assert.equal(all.filter((c) => c === "pnpm --dir web exec vitest run").length, 1);
  assert.equal(all.filter((c) => c === "pnpm --dir web exec tsc --noEmit").length, 1);
  assert.ok(all.includes("pnpm --dir web --filter ...@grdr/kit run --if-present typecheck"));
  assert.ok(all.includes("pnpm --dir web --filter @grdr/console run typecheck"));
});

test("a web change outside packages and apps runs the whole web gate, and markdown runs none", (t) => {
  const root = fixture(t, {});
  assert.deepEqual(plan(root, ["web/vite.config.ts"]).map((s) => s.area), ["web"]);
  assert.deepEqual(plan(root, ["web/README.md"]), []);
});

test("desktop and the kernel object get their own manifest-path gates", (t) => {
  const root = fixture(t, {});
  const steps = plan(root, ["desktop/grdr-desktop/src/main.rs", "bpf/grdr-sensor-linux-bpf/src/lib.rs"]);
  assert.deepEqual(steps.map((s) => s.area), ["desktop", "kernel-object"]);
  assert.ok(steps[0].commands.every((args) => args.includes("desktop/grdr-desktop/Cargo.toml")));
});

test("a hook change runs every hook test except opt-in suites it did not touch", (t) => {
  const root = fixture(t, {
    ".claude/hooks/a.test.mjs": "",
    ".claude/hooks/security-audit-check.test.mjs": "",
    ".claude/hooks/a.mjs": "",
    ".agents/hooks/b.test.mjs": "",
  });
  const [hooks] = plan(root, [".claude/hooks/a.mjs"]);
  assert.deepEqual(hooks.commands, [["node", "--test", ".claude/hooks/a.test.mjs", ".agents/hooks/b.test.mjs"]]);
  const [withAudit] = plan(root, [".claude/hooks/security-audit-scan.mjs"]);
  assert.ok(withAudit.commands[0].includes(".claude/hooks/security-audit-check.test.mjs"));
});

test("a script change runs its own test file, and a script without one runs nothing", (t) => {
  const root = fixture(t, { "scripts/dev/ship.test.mjs": "" });
  assert.deepEqual(plan(root, ["scripts/dev/ship.mjs", "scripts/dev/ship.test.mjs", "scripts/dev/notest.mjs"]), [
    { area: "dev-scripts scripts/dev/ship", kind: "light", commands: [["node", "--test", "scripts/dev/ship.test.mjs"]] },
  ]);
});

test("folder AGENTS.md and CLAUDE.md changes run the agent-context check", (t) => {
  const root = fixture(t, {});
  assert.deepEqual(plan(root, ["web/AGENTS.md", "crates/x/CLAUDE.md"]).map((s) => s.area), ["agent-context"]);
});

test("docs site, docs-rules, and check-docs-gen changes run the docs area and ignore build output", (t) => {
  const root = fixture(t, { "resources/docs/package.json": "{}" });
  const expected = [{ area: "docs", kind: "pnpm", commands: [["node", "--test", "scripts/docs-rules.test.mjs"], ["pnpm", "--dir", "resources/docs", "run", "check"]] }];
  assert.deepEqual(plan(root, ["resources/docs/content/getting-started/index.mdx"]), expected);
  assert.deepEqual(plan(root, ["contracts/interface/docs-rules.json"]), expected);
  assert.deepEqual(plan(root, ["scripts/docs-rules.mjs"]), expected);
  assert.deepEqual(plan(root, ["scripts/check-docs-gen.mjs"]), expected);
  assert.deepEqual(plan(root, ["resources/docs/dist/next/index.html", "resources/docs/.output/server.js"]), []);
});

test("the area data loads and formatPlan prints one line per command", () => {
  assert.ok(loadAreas().length > 0);
  assert.equal(formatPlan([]), "No gates for these changes.");
  assert.equal(formatPlan([{ area: "x", kind: "light", commands: [["node", "a"]] }]), "# x\nnode a");
});
