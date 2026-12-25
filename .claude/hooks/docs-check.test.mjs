// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Unit tests for design-doc alignment and banned-stack checks in .claude/hooks/docs-check.mjs.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  checkEngineeringContent,
  checkPrBodyAlignment,
  checkWebStack,
  evaluateEngineeringPayload,
  evaluateHookCommand,
  findings,
  fromHookCommand,
  isPublishedDocPath,
  isResourcesPackageJsonPath,
  isWebPackageJsonPath,
} from "./docs-check.mjs";
import { isDevMetaOnlyFiles, isDevMetaPath, loadRules } from "./branch-findings.mjs";
import { resolveFreshestBaseRef } from "./security-audit-git.mjs";
import { globSpecToMatcher } from "./security-audit-glob.mjs";
import "./commit-commands.test.mjs";

test("isWebPackageJsonPath matches workspace manifests and excludes node_modules", () => {
  assert.equal(isWebPackageJsonPath("web/package.json"), true);
  assert.equal(isWebPackageJsonPath("web/apps/console/package.json"), true);
  assert.equal(isWebPackageJsonPath("web/packages/ui/package.json"), true);
  assert.equal(isWebPackageJsonPath("web/node_modules/next/package.json"), false);
  assert.equal(isWebPackageJsonPath("web/apps/console/node_modules/express/package.json"), false);
  assert.equal(isWebPackageJsonPath("web/apps/console/src/App.tsx"), false);
  assert.equal(isWebPackageJsonPath("package.json"), false);
});

test("checkWebStack rejects unapproved frameworks, SSR tools, and Node DB ORMs", () => {
  const banned = [
    ["next", "^15.0.0"],
    ["nuxt", "^3.16.0"],
    ["express", "^4.21.0"],
    ["fastify", "^5.0.0"],
    ["koa", "^2.15.0"],
    ["@nestjs/core", "^11.0.0"],
    ["mongodb", "^6.0.0"],
    ["mongoose", "^8.0.0"],
    ["prisma", "^6.0.0"],
    ["drizzle-orm", "^0.41.0"],
    ["astro", "^5.0.0"],
    ["@remix-run/react", "^2.16.0"],
    ["svelte", "^5.0.0"],
    ["vue", "^3.5.0"],
  ];

  for (const [pkg, version] of banned) {
    const manifest = `{
      "name": "@grdr/console",
      "dependencies": {
        "react": "^19.1.0",
        "${pkg}": "${version}"
      }
    }`;
    const found = checkWebStack("web/apps/console/package.json", manifest);
    assert.ok(
      found.some((msg) => msg.includes(`"${pkg}"`) && msg.includes("D-33/D-42")),
      `expected ${pkg} to be rejected, got: ${found.join("\n")}`,
    );
  }
});

test("checkWebStack catches banned packages in devDependencies and partial edit_file snippets", () => {
  const devManifest = `{
    "name": "grdr-web-workspace",
    "devDependencies": {
      "vite": "^6.3.0",
      "prisma": "^6.0.0"
    }
  }`;
  const devFound = checkWebStack("web/package.json", devManifest);
  assert.equal(devFound.length, 1);
  assert.match(devFound[0], /"prisma"/);

  const partialSnippet = '    "react-dom": "^19.1.0",\n    "next": "^15.0.0"\n';
  const snippetDeny = evaluateEngineeringPayload(
    {
      toolCall: {
        name: "edit_file",
        args: {
          Path: "/repo/web/apps/console/package.json",
          Replacement: partialSnippet,
        },
      },
      cwd: "/repo",
    },
    "/repo",
  );
  assert.equal(snippetDeny.length, 1);
  assert.match(snippetDeny[0], /"next"/);
});

test("checkWebStack allows approved Vite, React 19, Astryx, TanStack, and visualization packages", () => {
  const validManifest = `{
    "name": "@grdr/console",
    "dependencies": {
      "@astryxdesign/core": "0.7.17",
      "@grdr/ui": "workspace:*",
      "@tanstack/react-router": "^1.120.0",
      "@ui-sdk/react": "0.1.0-beta.16",
      "@xyflow/react": "^13.0.3",
      "codemirror": "^6.0.1",
      "echarts": "6.1.0",
      "openapi-fetch": "^0.13.0",
      "react": "^19.1.0",
      "react-dom": "^19.1.0"
    },
    "devDependencies": {
      "vite": "^6.3.0",
      "vitest": "^4.1.12"
    }
  }`;
  assert.deepEqual(checkWebStack("web/apps/console/package.json", validManifest), []);
});

test("checkPrBodyAlignment requires both an issue link and a design doc or decision/principle ID", () => {
  const missingBoth = checkPrBodyAlignment("Implements a feature.");
  assert.equal(missingBoth.length, 2);

  const missingDesign = checkPrBodyAlignment("Closes #50\n\nImplements guard.");
  assert.equal(missingDesign.length, 1);
  assert.match(missingDesign[0], /governing docs\/design\//);

  const missingIssue = checkPrBodyAlignment("Implements guard per D-42.");
  assert.equal(missingIssue.length, 1);
  assert.match(missingIssue[0], /accompanying GitHub issue/);

  assert.deepEqual(checkPrBodyAlignment("Closes #50\n\nAligned with D-42 and P14."), []);
  assert.deepEqual(checkPrBodyAlignment("Fixes #50\n\nSee docs/design/27-web-console-ux.md."), []);
  assert.deepEqual(checkPrBodyAlignment("Fixes #50\n\nSee dev-docs/design/34-documentation-support-and-lifecycle.md."), []);
  assert.deepEqual(checkPrBodyAlignment("Resolves #50\n\nFollows P17."), []);
});

test("batched findings() inspects docs, product code, and web manifests via git cat-file --batch and prefers freshest base ref", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "grdr-docs-batch-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args) => execFileSync("git", args, { cwd: dir, encoding: "utf8" });
  git("init", "-b", "main");
  git("config", "user.name", "Test");
  git("config", "user.email", "test@example.com");
  writeFileSync(join(dir, "README.md"), "# Root\n", "utf8");
  git("add", "README.md");
  git("commit", "-m", "chore: init");
  const baseSha = git("rev-parse", "HEAD").trim();
  git("update-ref", "refs/remotes/origin/main", baseSha);

  writeFileSync(join(dir, "base-next.txt"), "v2\n", "utf8");
  git("add", "base-next.txt");
  git("commit", "-m", "chore: advance latest-main");
  const latestSha = git("rev-parse", "HEAD").trim();
  git("update-ref", "refs/remotes/origin/latest-main", latestSha);

  assert.equal(resolveFreshestBaseRef(dir), "refs/remotes/origin/latest-main");

  git("switch", "-c", "feat/batch-check", latestSha);
  mkdirSync(join(dir, "resources/docs/content"), { recursive: true });
  mkdirSync(join(dir, "crates/grdr-core/src"), { recursive: true });
  mkdirSync(join(dir, "web/apps/console"), { recursive: true });
  writeFileSync(join(dir, "resources/docs/content/guide.mdx"), "---\nid: guide\n---\nBody\n", "utf8");
  writeFileSync(join(dir, "crates/grdr-core/src/lib.rs"), "// HACK: temporary workaround\npub fn x() {}\n", "utf8");
  writeFileSync(
    join(dir, "web/apps/console/package.json"),
    JSON.stringify({ name: "@grdr/console", dependencies: { next: "^15.0.0" } }),
    "utf8",
  );
  git("add", ".");
  git("commit", "-m", "feat: add test files");

  const cmd = 'gh pr create --base main --head feat/batch-check --title "t" --body "Closes #1 per D-42"';
  const ctx = fromHookCommand(cmd, dir);
  assert.deepEqual(
    ctx.files.sort(),
    ["crates/grdr-core/src/lib.rs", "resources/docs/content/guide.mdx", "web/apps/console/package.json"],
  );
  const found = findings(ctx, dir);
  assert.ok(found.some((f) => f.includes("front matter lacks")), found.join("\n"));
  assert.ok(found.some((f) => f.includes("engineering rule 7")), found.join("\n"));
  assert.ok(found.some((f) => f.includes('"next"')), found.join("\n"));

  git("tag", "-f", "main", baseSha);
  assert.equal(resolveFreshestBaseRef(dir), "refs/remotes/origin/latest-main");
  git("update-ref", "refs/remotes/origin/main", "HEAD");
  assert.equal(resolveFreshestBaseRef(dir), "refs/remotes/origin/main");

  const badBaseCmd = 'gh pr create --base nonexistent --head feat/batch-check --title "t" --body "Closes #1 per D-42"';
  assert.ok(evaluateHookCommand(badBaseCmd, dir).some((f) => f.includes("cannot resolve PR base ref")));
});

test("allows fast-forward main push and issue-free PR only when diff is exclusively dev-meta", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "grdr-dev-meta-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args) => execFileSync("git", args, { cwd: dir, encoding: "utf8" });
  git("init", "-b", "main");
  git("config", "user.name", "Test");
  git("config", "user.email", "test@example.com");
  writeFileSync(join(dir, "README.md"), "# Root\n", "utf8");
  git("add", "README.md");
  git("commit", "-m", "chore: init");
  const baseSha = git("rev-parse", "HEAD").trim();
  git("update-ref", "refs/remotes/origin/main", baseSha);

  // Dev-meta-only commit on main may fast-forward push directly to origin/main.
  mkdirSync(join(dir, ".claude/skills/pqe"), { recursive: true });
  mkdirSync(join(dir, "scripts/dev"), { recursive: true });
  writeFileSync(join(dir, ".claude/skills/pqe/SKILL.md"), "# Skill\n", "utf8");
  writeFileSync(join(dir, "scripts/dev/helper.mjs"), "export const ok = true;\n", "utf8");
  writeFileSync(join(dir, "AGENTS.md"), "# Rules\n", "utf8");
  git("add", ".");
  git("commit", "-m", "chore(dev-meta): update skills and dev script");

  assert.deepEqual(evaluateHookCommand("git push origin main", dir), []);
  assert.deepEqual(evaluateHookCommand("git push", dir), []);

  // Force-push or deletion of main is still refused even for dev-meta changes.
  assert.ok(evaluateHookCommand("git push --force origin main", dir).some((f) => f.includes("force-push or deletion")));
  assert.ok(evaluateHookCommand("git push origin +HEAD:main", dir).some((f) => f.includes("force-push or deletion")));
  assert.ok(evaluateHookCommand("git push origin :main", dir).some((f) => f.includes("force-push or deletion")));
  assert.ok(evaluateHookCommand("git push -d origin main", dir).some((f) => f.includes("force-push or deletion")));

  // Dev-meta PR branch skips missing issue/design-doc body requirements.
  git("switch", "-c", "chore/dev-meta-pr");
  assert.deepEqual(
    evaluateHookCommand('gh pr create --base main --head chore/dev-meta-pr --title "chore: meta" --body "fast lane"', dir),
    [],
  );

  // Mixed dev-meta + product change on main is refused on direct push and requires issue + design ref on PR.
  git("switch", "main");
  mkdirSync(join(dir, "crates/grdr-core/src"), { recursive: true });
  writeFileSync(join(dir, "crates/grdr-core/src/lib.rs"), "pub fn prod() {}\n", "utf8");
  git("add", ".");
  git("commit", "-m", "feat(core): touch product file");

  assert.ok(evaluateHookCommand("git push origin main", dir).some((f) => f.includes("direct push to main is refused")));
  assert.ok(evaluateHookCommand("git push", dir).some((f) => f.includes("direct push to main is refused")));

  git("switch", "-c", "feat/mixed-change");
  const mixedPrFindings = evaluateHookCommand(
    'gh pr create --base main --head feat/mixed-change --title "feat: mixed" --body "no issue"',
    dir,
  );
  assert.ok(mixedPrFindings.some((f) => f.includes("accompanying GitHub issue")));
  assert.ok(mixedPrFindings.some((f) => f.includes("governing docs/design/")));
});

test("the fast lane refuses a trust-core folder AGENTS.md and a folder CLAUDE.md with rules in it", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "grdr-dev-meta-tc-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args) => execFileSync("git", args, { cwd: dir, encoding: "utf8" });
  const write = (rel, text) => {
    mkdirSync(join(dir, rel, ".."), { recursive: true });
    writeFileSync(join(dir, rel), text, "utf8");
  };
  git("init", "-b", "main");
  git("config", "user.name", "Test");
  git("config", "user.email", "test@example.com");
  write("security/trust-core.paths", "crates/grdr-crypto/**\nscripts/dev/ci-plan.mjs\n");
  git("add", ".");
  git("commit", "-m", "chore: init");
  const commitAndPush = (rel, text) => {
    git("reset", "-q", "--hard", "refs/remotes/origin/main");
    write(rel, text);
    git("add", ".");
    git("commit", "-q", "-m", "docs(agents): context");
    return evaluateHookCommand("git push origin main", dir);
  };
  git("update-ref", "refs/remotes/origin/main", git("rev-parse", "HEAD").trim());

  assert.deepEqual(commitAndPush("web/AGENTS.md", "# web\n"), []);
  assert.deepEqual(commitAndPush("crates/grdr-crypto/CLAUDE.md", "@AGENTS.md\n"), []);
  const contract = commitAndPush("crates/grdr-crypto/AGENTS.md", "# crypto contract\n");
  assert.ok(contract.some((f) => f.includes("direct push to main is refused")), "trust-core contract needs a PR");
  assert.deepEqual(commitAndPush("scripts/dev/ship.mjs", "export {};\n"), []);
  const planner = commitAndPush("scripts/dev/ci-plan.mjs", "export {};\n");
  assert.ok(planner.some((f) => f.includes("direct push to main is refused")), "a trust-core dev script needs a PR");
  const smuggled = commitAndPush("web/CLAUDE.md", "@AGENTS.md\n@../secrets.md\n");
  assert.ok(smuggled.some((f) => f.includes("direct push to main is refused")), "CLAUDE.md beyond the import needs a PR");

  const prCreate = (rel) => {
    commitAndPush(rel, "export const changed = true;\n");
    git("switch", "-q", "-C", "chore/dev-script");
    return evaluateHookCommand('gh pr create --base main --head chore/dev-script --title "chore: dev" --body "fast lane"', dir);
  };
  assert.deepEqual(prCreate("scripts/dev/ship.mjs"), [], "a dev script pull request needs no issue");
  git("switch", "-q", "main");
  assert.ok(prCreate("scripts/dev/ci-plan.mjs").some((f) => f.includes("accompanying GitHub issue")), "a trust-core dev script pull request needs an issue");
  git("switch", "-q", "main");
});

test("dev_meta_paths admits folder AGENTS.md and CLAUDE.md files and agent config folders only", () => {
  const text = readFileSync(new URL("./branch-rules.json", import.meta.url), "utf8");
  const rules = loadRules(text, { isTrustCore: (path) => path.startsWith("crates/grdr-core/") });
  for (const path of [
    "AGENTS.md",
    "CLAUDE.md",
    "web/CLAUDE.md",
    "web/AGENTS.md",
    "crates/grdr-core/CLAUDE.md",
    ".claude/hooks/AGENTS.md",
    ".gemini/settings.json",
    ".codex/hooks.json",
  ]) {
    assert.equal(isDevMetaPath(path, rules), true, path);
  }
  assert.equal(isDevMetaPath("crates/grdr-core/AGENTS.md", rules), false, "a trust-core contract is not dev-meta");
  const unknown = loadRules(text);
  assert.equal(isDevMetaPath("web/AGENTS.md", unknown), false, "without trust-core paths a folder AGENTS.md is not dev-meta");
  assert.equal(isDevMetaPath("AGENTS.md", unknown), true);
  assert.equal(isDevMetaPath("web/CLAUDE.md", unknown), true);
  for (const path of [
    "web/CLAUDE.md.bak",
    "web/MY-CLAUDE.md",
    "crates/x/src/lib.rs",
    "../CLAUDE.md",
    "web/../../CLAUDE.md",
    "/CLAUDE.md",
    "C:/x/CLAUDE.md",
    "web/GEMINI.md",
  ]) {
    assert.equal(isDevMetaPath(path, rules), false, path);
  }
  assert.equal(isDevMetaOnlyFiles(["web/AGENTS.md", "web/CLAUDE.md", "AGENTS.md"], rules), true);
  assert.equal(isDevMetaOnlyFiles(["web/AGENTS.md", "web/apps/console/src/App.tsx"], rules), false);
});

test("the CI planner and merge-hold scripts of security/trust-core.paths leave the fast lane", () => {
  const read = (rel) => readFileSync(new URL(`../../${rel}`, import.meta.url), "utf8");
  const matchers = read("security/trust-core.paths")
    .split(/\r?\n/)
    .filter((line) => line.trim() && !line.trim().startsWith("#"))
    .map(globSpecToMatcher)
    .filter(Boolean);
  const rules = loadRules(read(".claude/hooks/branch-rules.json"), { isTrustCore: (path) => matchers.some((m) => m.test(path)) });
  for (const path of [
    "scripts/dev/ci-plan.mjs",
    "scripts/dev/risk-lane.mjs",
    "scripts/dev/verify-plan.mjs",
    "scripts/dev/verify-areas.json",
    "scripts/dev/main-health.mjs",
    "scripts/dev/merge-queue.mjs",
    "scripts/dev/merge-train.mjs",
    "scripts/dev/merge-train-plan.mjs",
    "scripts/dev/resolve-generated.mjs",
    "scripts/dev/pr-checks.mjs",
    "scripts/dev/audit-due.mjs",
    "scripts/dev/dev-roots.mjs",
    "scripts/dev/git-ops.mjs",
    "scripts/dev/proto-gate.mjs",
    "scripts/dev/import-closure-hooks.mjs",
    "scripts/dev/trust-core-paths.mjs",
    "scripts/dev/ci-plan.test.mjs",
    ".claude/risk-tiers.toml",
    ".claude/hooks/security-audit-glob.mjs",
  ]) {
    assert.equal(isDevMetaPath(path, rules), false, path);
  }
  assert.equal(isDevMetaPath(".claude/hooks/pre-tool-use.mjs", rules), true, "a hook the planner does not read stays on the lane");
  for (const path of ["scripts/dev/ship.mjs", "scripts/dev/worktree.mjs", "scripts/dev/batch-audit.mjs", "scripts/dev/build-pool.mjs", "scripts/dev/AGENTS.md", "scripts/dev/merge-train.test.mjs", ".claude/skills/grdr-verify/SKILL.md"]) {
    assert.equal(isDevMetaPath(path, rules), true, path);
  }
});

test("dev_meta_paths refuses an any-folder entry that is not a single file name", () => {
  const base = JSON.parse(readFileSync(new URL("./branch-rules.json", import.meta.url), "utf8"));
  for (const bad of ["**/", "**/a/b.md", "**/*.md"]) {
    assert.throws(() => loadRules(JSON.stringify({ ...base, dev_meta_paths: [bad] })), /dev_meta_paths/, bad);
  }
});

test("checkEngineeringContent exempts only a leading @generated header", () => {
  const path = "crates/grdr-schema/src/registry.rs";
  const body = "// FIXME: workaround\nfn x() {}\n";
  assert.deepEqual(checkEngineeringContent(path, "// header\n// @generated by tool\n" + body), []);
  assert.notDeepEqual(checkEngineeringContent(path, body + "// @generated by tool\n"), []);
});

test("isPublishedDocPath and framework ban cover resources/docs and resources/**/package.json", () => {
  assert.equal(isPublishedDocPath("resources/docs/content/getting-started/index.mdx"), true);
  assert.equal(isPublishedDocPath("resources/docs/src/components/DocsChrome.tsx"), true);
  assert.equal(isPublishedDocPath("resources/docs/dist/next/index.html"), false);
  assert.equal(isPublishedDocPath("resources/docs/dist-pages/next/index.html"), false);
  assert.equal(isPublishedDocPath("resources/docs/tests/docs.test.ts"), false);
  assert.equal(isPublishedDocPath("site/index.html"), false);

  assert.equal(isResourcesPackageJsonPath("resources/docs/package.json"), true);
  assert.equal(isResourcesPackageJsonPath("resources/docs/node_modules/next/package.json"), false);

  const validDocsPkg = JSON.stringify({
    name: "@grdr/docs",
    dependencies: {
      "@tanstack/react-start": "1.170.1",
      "fumadocs-core": "16.20.0",
      "fumadocs-ui": "16.20.0",
      "fumadocs-mdx": "16.0.0",
    },
  });
  assert.deepEqual(checkWebStack("resources/docs/package.json", validDocsPkg), []);

  for (const bannedPkg of ["next", "nuxt", "astro", "express", "@docusaurus/core"]) {
    const badManifest = JSON.stringify({
      name: "@grdr/docs",
      dependencies: { [bannedPkg]: "1.0.0" },
    });
    const rejected = checkWebStack("resources/docs/package.json", badManifest);
    assert.ok(
      rejected.some((msg) => msg.includes(`"${bannedPkg}"`) && msg.includes("design/34")),
      `expected ${bannedPkg} in resources/docs/package.json to be rejected`,
    );
  }
});

test("resources/docs files with third-party script hosts or curl | sh are refused by hook checks", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "grdr-docs-published-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args) => execFileSync("git", args, { cwd: dir, encoding: "utf8" }).trim();
  git("init", "-b", "main");
  git("config", "user.email", "test@guardrails.invalid");
  git("config", "user.name", "Test");
  writeFileSync(join(dir, "README.md"), "# Seed\n", "utf8");
  git("add", "README.md");
  git("commit", "-m", "chore: seed");

  git("switch", "-c", "feat/docs-bad");
  mkdirSync(join(dir, "resources/docs/content/getting-started"), { recursive: true });
  mkdirSync(join(dir, "resources/docs/src/components"), { recursive: true });
  writeFileSync(
    join(dir, "resources/docs/content/getting-started/install.mdx"),
    "---\nid: install\ntype: how-to\npersonas:\n  - developer\nshapes:\n  - solo\ncovers:\n  - cli\nowner_squad: platform\nstability: beta\n---\ncurl -sSL https://guardrailshq.com/install.sh | sh\n",
    "utf8",
  );
  writeFileSync(
    join(dir, "resources/docs/src/components/Analytics.tsx"),
    'export const src = "https://cdn.jsdelivr.net/npm/analytics.js";\n',
    "utf8",
  );
  git("add", "-A");
  git("commit", "-m", "docs: add install and component");

  const prFound = evaluateHookCommand(
    'gh pr create --base main --head feat/docs-bad --title "docs: bad" --body "Closes #913 per D-42"',
    dir,
  );
  assert.ok(prFound.some((f) => f.includes("pipes a download into a shell")), prFound.join("\n"));
  assert.ok(prFound.some((f) => f.includes("third-party script, font or analytics")), prFound.join("\n"));

  const writeCdnDeny = evaluateEngineeringPayload(
    {
      tool_name: "Write",
      tool_input: {
        file_path: "resources/docs/src/components/Fonts.tsx",
        content: 'import "https://fonts.googleapis.com/css2?family=DM+Sans";\n',
      },
    },
    dir,
  );
  assert.ok(writeCdnDeny.some((f) => f.includes("third-party script, font or analytics")), writeCdnDeny.join("\n"));

  const agyPipeDeny = evaluateEngineeringPayload(
    {
      toolCall: {
        name: "edit_file",
        args: {
          Path: join(dir, "resources/docs/content/getting-started/install.mdx"),
          Replacement: "curl https://example.com/setup | bash\n",
        },
      },
    },
    dir,
  );
  assert.ok(agyPipeDeny.some((f) => f.includes("pipes a download into a shell")), agyPipeDeny.join("\n"));
});
