// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Shared PreToolUse and CI checks:
// - Refuse direct git push to main/master; require a valid work branch name.
// - Refuse third-party analytics/fonts or curl|sh in published docs pages.
// - Enforce engineering principles (delete outdated code in pre-release beta, ban stopgaps & speculative hacks).
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { coversBranch, isDevMetaOnlyFiles, isValidWorkBranch, loadRules, parseGitPushCommand } from "./branch-findings.mjs";
import { actionGitContext, resolveCommandPlan } from "./command-cwd.mjs";
import { withCommitScope } from "./commit-scope.mjs";
import { gitContextArgs, gitOptionalBuffer, gitRequiredLinesZ, readBatchBytesForSource, resolveFreshestBaseRef, resolveRepoRoot } from "./security-audit-git.mjs";
import { normalizeRepoRelPath } from "./security-audit-glob.mjs";
import { loadTrustCoreMatchers } from "./security-audit-check.mjs";
import { isFolderClaudeFile, isImportOnly } from "../../scripts/dev/agent-context.mjs";

// Rule 1 enforces deleting outdated unreleased dev-version code/shims during pre-release development
// (while data schemas and wire contracts remain cleanly modeled for post-GA evolution).
// Flip to false once Guardrails ships out of beta (GA release) to retire the pre-release Rule 1 check.
export const PRE_RELEASE_BETA = true;

const PRODUCT_PAGE = /^resources\/docs\/content\/.+\.mdx?$/;
const PUBLISHED =
  /^(?:docs\/(?:product|runbooks|training)\/.+|resources\/(?!docs\/(?:dist(?:-pages)?\/|\.source\/|\.tanstack\/|node_modules\/|tests?\/|test-results\/|playwright-report\/|blob-report\/)).+)\.(mdx?|[cm]?[jt]sx?|json|ya?ml|css|html)$/;
const PRODUCT_SOURCE_RE =
  /^(?:crates|programs|desktop|web\/(?:apps|packages)|resources\/docs\/(?:src|scripts))\/.+\.(?:rs|[cm]?[jt]sx?)$/;
const SOURCE_TEST_RE = /(?:^|\/)(?:tests?\/|.*(?:\.test\.|_test\.))[^/]+$/;
const DEPRECATED_OR_COMPAT_RE =
  /#\[deprecated\b|@deprecated\b|\b(?:backwards?[_ -]?compat(?:ibility)?|compat[_ -]?shim|legacy[_ -]?fallback|migration[_ -]?shim|kept for compatibility|deprecated alias)\b/i;
const STOPGAP_RE =
  /\b(?:make it work for now|deal with it later|temporary workaround|temp hack|stopgap)\b|(?:\/\/|\/\*)\s*(?:HACK|FIXME|XXX):/i;
const SPECULATIVE_COMMENT_RE = /(?:\/\/|\/\*).*?\b(?:just in case|for future use)\b/i;
const DOCS_RULES_PATH = fileURLToPath(new URL("../../contracts/interface/docs-rules.json", import.meta.url));
const BRANCH_RULES_PATH = fileURLToPath(new URL("./branch-rules.json", import.meta.url));
const GH_SKIP_VAL_FLAGS = new Set(["-B", "-F", "-H", "-R", "-T", "-a", "-b", "-l", "-m", "-p", "-r", "-t", "--assignee", "--base", "--body", "--body-file", "--head", "--label", "--milestone", "--project", "--recover", "--repo", "--reviewer", "--template", "--title"]);
const WEB_PACKAGE_JSON_RE = /^web\/(?:.+\/)?package\.json$/;
const RESOURCES_PACKAGE_JSON_RE = /^resources\/(?:.+\/)?package\.json$/;
const DEP_SECTIONS = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"];
const BANNED_WEB_PACKAGES = new Set([
  "next",
  "nuxt",
  "astro",
  "gatsby",
  "remix",
  "svelte",
  "vue",
  "solid-js",
  "express",
  "fastify",
  "koa",
  "hono",
  "polka",
  "restify",
  "hapi",
  "mongodb",
  "mongoose",
  "prisma",
  "drizzle-orm",
  "typeorm",
  "sequelize",
]);
const BANNED_WEB_PACKAGE_PREFIXES = [
  "@nestjs/",
  "@next/",
  "@nuxt/",
  "@prisma/",
  "@remix-run/",
  "@sveltejs/",
  "@angular/",
  "@solidjs/",
  "@hapi/",
  "@builder.io/qwik",
];

function hasGeneratedHeader(content) {
  for (const line of content.split("\n")) {
    const text = line.trim();
    if (!text.startsWith("//")) return false;
    if (text.slice(2).trimStart().startsWith("@generated")) return true;
  }
  return false;
}

function run(command, args, cwd) {
  return execFileSync(command, args, { encoding: "utf8", cwd, stdio: ["ignore", "pipe", "ignore"] });
}

function tokenOptionValue(tokens, names) {
  if (!Array.isArray(tokens)) return undefined;
  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok === "--") break;
    if (names.includes(tok) && i + 1 < tokens.length) return tokens[i + 1];
    for (const name of names) {
      if (tok.startsWith(`${name}=`)) return tok.slice(name.length + 1);
      if (name.length === 2 && tok.startsWith(name) && tok.length > 2) return tok.slice(2);
    }
    if (GH_SKIP_VAL_FLAGS.has(tok) && i + 1 < tokens.length) i += 1;
  }
  return undefined;
}

export function optionValue(command, name) {
  const tokens = command.match(/"[^"]*"|'[^']*'|[^\s]+/g) ?? [];
  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const eqOrExact = tok === name && i + 1 < tokens.length ? tokens[i + 1] : tok.startsWith(`${name}=`) ? tok.slice(name.length + 1) : undefined;
    if (eqOrExact !== undefined) {
      return (eqOrExact.startsWith('"') && eqOrExact.endsWith('"')) || (eqOrExact.startsWith("'") && eqOrExact.endsWith("'"))
        ? eqOrExact.slice(1, -1)
        : eqOrExact;
    }
  }
  return undefined;
}

function diffFiles(range, cwd) {
  return run("git", ["diff", "--name-only", "--diff-filter=d", range], cwd).split(/\r?\n/).filter(Boolean);
}

function currentBranch(cwd, ctx) {
  try {
    return run("git", [...gitContextArgs(ctx?.gitDir, ctx?.workTree), "rev-parse", "--abbrev-ref", "HEAD"], cwd).trim();
  } catch {
    return undefined;
  }
}

function readBranchRules() {
  return loadRules(readFileSync(BRANCH_RULES_PATH, "utf8"));
}

function readDocsRules() {
  const raw = JSON.parse(readFileSync(DOCS_RULES_PATH, "utf8"));
  const thirdPartySources = [
    ...(raw.third_party_host_patterns ?? []),
    ...(raw.banned_cdn_hosts ?? []).map((host) => host.replace(/\./g, "\\.")),
  ];
  const anchorSources = [
    ...(raw.design_id_patterns ?? []),
    ...(raw.design_path_patterns ?? []),
  ];
  const pipePattern = raw.pipe_to_shell?.pattern ?? "curl[^\\n|]*\\|\\s*(?:sudo\\s+)?(?:ba|z)?sh\\b";
  return {
    requiredFrontMatterKeys: raw.required_front_matter_keys ?? [],
    thirdPartyRe: new RegExp(thirdPartySources.join("|"), "i"),
    pipeToShellRe: new RegExp(pipePattern, raw.pipe_to_shell?.flags ?? ""),
    designReferenceRe: new RegExp(anchorSources.join("|")),
  };
}

function normalizeBranchRef(ref) {
  return ref.replace(/^refs\/heads\//, "");
}

function isExemptBranch(branch, rules) {
  return rules.exemptions.some((exemption) => coversBranch(exemption, branch));
}

function isDevMetaFastForwardToMain(srcRef, cwd, rules, ctx) {
  if (!srcRef || srcRef.startsWith("-")) return false;
  const rootDir = resolveRepoRoot(cwd, ctx);
  if (gitOptionalBuffer(["merge-base", "--is-ancestor", "refs/remotes/origin/main", srcRef], rootDir, ctx) === undefined) {
    return false;
  }
  const diff = gitRequiredLinesZ(["diff", "--name-only", "-z", "refs/remotes/origin/main", srcRef], rootDir, ctx);
  if (!diff.ok) return false;
  try {
    const matchers = loadTrustCoreMatchers(rootDir, ctx, srcRef);
    const pushed = { ...rules, isTrustCore: (path) => matchers.some((m) => m.test(path)) };
    const importOnly = (path) => {
      const pushedText = gitOptionalBuffer(["cat-file", "blob", `${srcRef}:${path}`], rootDir, ctx);
      return pushedText === undefined || isImportOnly(pushedText);
    };
    return isDevMetaOnlyFiles(diff.lines, pushed) && diff.lines.filter(isFolderClaudeFile).every(importOnly);
  } catch {
    return false;
  }
}

function checkGitPushTokens(tokens, cwd, rules, ctx) {
  const found = [];
  const { hasDelete, forceFlag, targets } = parseGitPushCommand(tokens);
  const resolved = targets.length > 0 ? targets : [{ src: "HEAD", dest: currentBranch(cwd, ctx) ?? "", forced: forceFlag }];
  if (hasDelete && resolved.every((t) => t.dest && t.dest !== "main" && t.dest !== "master")) return found;
  for (const { src, dest, forced } of resolved) {
    if (!dest || dest === "HEAD") continue;
    if (dest === "main") {
      if (forced || hasDelete || src === "") found.push("branch rule: direct force-push or deletion of main is refused.");
      else if (!isDevMetaFastForwardToMain(src || "HEAD", cwd, rules, ctx)) {
        found.push(`branch rule: direct push to main is refused; push to a feature branch (${rules.workBranchForm}) and open a pull request.`);
      }
    } else if (dest === "master") {
      found.push(`branch rule: direct push to ${dest} is refused; push to a feature branch (${rules.workBranchForm}) and open a pull request.`);
    } else if (!hasDelete && !isValidWorkBranch(dest, rules) && !isExemptBranch(dest, rules)) {
      found.push(`branch rule: branch "${dest}" should follow ${rules.workBranchForm}.`);
    }
  }
  return found;
}

function extractPrBodyText(tokens, cwd) {
  const inline = tokenOptionValue(tokens, ["--body", "-b"]);
  if (inline) return inline;
  const bodyFile = tokenOptionValue(tokens, ["--body-file", "-F"]);
  if (!bodyFile) return "";
  try {
    return readFileSync(resolve(cwd, bodyFile), "utf8");
  } catch {
    return "";
  }
}

export function checkPrBodyAlignment(body) {
  const { designReferenceRe } = readDocsRules();
  const found = [];
  if (typeof body !== "string" || !/(?:Closes|Fixes|Resolves|Refs?)\s+#\d+/i.test(body)) {
    found.push("pr rule: every PR must have an accompanying GitHub issue linked in the PR body (for example, Closes #42).");
  }
  if (typeof body !== "string" || !designReferenceRe.test(body)) {
    found.push(
      "pr rule: every PR must cite a governing docs/design/ path or decision/principle ID (for example, D-42, P14, or docs/design/00-decisions.md).",
    );
  }
  return found;
}

function checkPrCreateRules(tokens, cwd, rules, prFiles = []) {
  const found = [];
  const headOpt = tokenOptionValue(tokens, ["--head", "-H"]);
  const branch = headOpt ? normalizeBranchRef(headOpt) : currentBranch(resolveRepoRoot(cwd));
  if (!branch || branch === "HEAD" || branch === "main" || branch === "master") {
    found.push(`branch rule: gh pr create must target a work branch (${rules.workBranchForm}), not "${branch ?? "detached HEAD"}".`);
    return found;
  }
  if (!isValidWorkBranch(branch, rules) && !isExemptBranch(branch, rules)) {
    found.push(`branch rule: branch "${branch}" should follow ${rules.workBranchForm}.`);
  }
  if (!isDevMetaOnlyFiles(prFiles, rules)) {
    found.push(...checkPrBodyAlignment(extractPrBodyText(tokens, cwd)));
  }
  return found;
}

function resolveRef(candidates, cwd) {
  for (const candidate of candidates) {
    if (!candidate) continue;
    try {
      run("git", ["rev-parse", "--verify", candidate], cwd);
      return candidate;
    } catch {}
  }
  return "HEAD";
}

function fromPrMerge(prRef, cwd) {
  const pr = JSON.parse(run("gh", ["pr", "view", prRef, "--json", "files,headRefOid,headRefName,title"], cwd));
  return { files: pr.files.map((file) => file.path), ref: pr.headRefOid, headRefName: pr.headRefName, title: pr.title };
}

function fromPrCreateOpts(headOpt, baseOpt, cwd) {
  const rootDir = resolveRepoRoot(cwd);
  const base = resolveFreshestBaseRef(rootDir, undefined, baseOpt);
  if (!base) {
    return { files: [], ref: "HEAD", error: `docs-check: cannot resolve PR base ref (${baseOpt || "origin/main or main"}).` };
  }
  const cleanHead = headOpt ? headOpt.replace(/^[^:]+:/, "") : undefined;
  const ref = resolveRef([cleanHead ? `origin/${cleanHead}` : undefined, cleanHead, "HEAD"], rootDir);
  return { files: diffFiles(`${base}...${ref}`, rootDir), ref };
}

export function fromHookCommand(command, cwd = process.cwd()) {
  const merge = command.match(/gh pr merge\s+(\d+)/);
  if (merge) return fromPrMerge(merge[1], cwd);
  return fromPrCreateOpts(optionValue(command, "--head"), optionValue(command, "--base"), cwd);
}

function fromCi(cwd = process.cwd()) {
  const { BASE, HEAD } = process.env;
  return { files: diffFiles(`${BASE}...${HEAD}`, cwd), ref: HEAD };
}

function frontMatterKeys(text) {
  const match = text.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (!match) return [];
  return match[1].split(/\r?\n/).map((line) => line.match(/^([A-Za-z_]+):/)?.[1]).filter(Boolean);
}

export function isProductSourcePath(relPath) {
  return PRODUCT_SOURCE_RE.test(relPath) && !SOURCE_TEST_RE.test(relPath);
}

export function isPublishedDocPath(relPath) {
  return PUBLISHED.test(relPath);
}

export function isWebPackageJsonPath(relPath) {
  return WEB_PACKAGE_JSON_RE.test(relPath) && !/(?:^|\/)node_modules\//.test(relPath);
}

export function isResourcesPackageJsonPath(relPath) {
  return RESOURCES_PACKAGE_JSON_RE.test(relPath) && !/(?:^|\/)node_modules\//.test(relPath);
}

function isManagedJsPackageJsonPath(relPath) {
  return isWebPackageJsonPath(relPath) || isResourcesPackageJsonPath(relPath);
}

function isBannedPackageForPath(pkgName, isResources) {
  if (
    BANNED_WEB_PACKAGES.has(pkgName) ||
    BANNED_WEB_PACKAGE_PREFIXES.some((prefix) => pkgName.startsWith(prefix))
  ) {
    return true;
  }
  return isResources && (pkgName === "docusaurus" || pkgName.startsWith("@docusaurus/"));
}

function extractPackageNamesFromManifest(content) {
  try {
    const parsed = JSON.parse(content);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const names = [];
      for (const section of DEP_SECTIONS) {
        const deps = parsed[section];
        if (deps && typeof deps === "object" && !Array.isArray(deps)) {
          names.push(...Object.keys(deps));
        }
      }
      return names;
    }
  } catch {
    // edit_file payloads pass partial JSON fragments rather than a full manifest.
  }
  const names = [];
  const propRe = /"([^"\s]+)"\s*:\s*"[^"]*"/g;
  let match;
  while ((match = propRe.exec(content)) !== null) {
    names.push(match[1]);
  }
  return names;
}

export function checkWebStack(relPath, content) {
  const isWeb = isWebPackageJsonPath(relPath);
  const isResources = isResourcesPackageJsonPath(relPath);
  if ((!isWeb && !isResources) || typeof content !== "string") {
    return [];
  }
  const found = [];
  const seen = new Set();
  const scopeNote = isResources
    ? "resources/ uses static Vite + React 19 + TanStack Start + Fumadocs per design/34."
    : "web/ is a static Vite + React 19 bundle on pnpm served by Rust programs/grdr-server.";
  for (const pkg of extractPackageNamesFromManifest(content)) {
    if (seen.has(pkg) || !isBannedPackageForPath(pkg, isResources)) continue;
    seen.add(pkg);
    found.push(
      `stack alignment (${relPath}, D-33/D-42): unapproved package "${pkg}" is forbidden; ${scopeNote}`,
    );
  }
  return found;
}

export function checkEngineeringContent(
  relPath,
  content,
  { preReleaseBeta = PRE_RELEASE_BETA } = {},
) {
  if (!isProductSourcePath(relPath) || typeof content !== "string" || hasGeneratedHeader(content)) {
    return [];
  }
  const found = [];
  if (preReleaseBeta && DEPRECATED_OR_COMPAT_RE.test(content)) {
    found.push(
      `engineering rule 1 (${relPath}, pre-release beta): delete outdated code outright instead of adding deprecated annotations or backward-compatibility shims.`,
    );
  }
  if (SPECULATIVE_COMMENT_RE.test(content)) {
    found.push(
      `engineering rule 2 (${relPath}): avoid speculative "just in case" or "for future use" layers; implement the simplest design for current needs.`,
    );
  }
  if (STOPGAP_RE.test(content)) {
    found.push(
      `engineering rule 7 (${relPath}): remove stopgap/HACK/FIXME workarounds; fix the architecture directly.`,
    );
  }
  return found;
}

export function checkPublishedDocContent(relPath, content, { checkFrontMatter = false } = {}) {
  const isProductPage = PRODUCT_PAGE.test(relPath);
  const isPublished = PUBLISHED.test(relPath);
  if ((!isProductPage && !isPublished) || typeof content !== "string") {
    return [];
  }
  const rules = readDocsRules();
  const found = [];
  if (checkFrontMatter && isProductPage) {
    const keys = frontMatterKeys(content);
    const missing = rules.requiredFrontMatterKeys.filter((key) => !keys.includes(key));
    if (missing.length) found.push(`docs: ${relPath} front matter lacks ${missing.join(", ")}.`);
  }
  if (rules.thirdPartyRe.test(content)) {
    found.push(`docs: ${relPath} loads a third-party script, font or analytics.`);
  }
  if (rules.pipeToShellRe.test(content)) {
    found.push(`docs: ${relPath} pipes a download into a shell; show signed installation instructions.`);
  }
  return found;
}

function checkFileContent(relPath, content, options) {
  return [
    ...checkEngineeringContent(relPath, content, options),
    ...checkWebStack(relPath, content),
    ...checkPublishedDocContent(relPath, content, { checkFrontMatter: options?.checkFrontMatter ?? false }),
  ];
}

export function evaluateEngineeringScope(scope, options = {}) {
  if (!scope?.ok) {
    return [`docs: cannot inspect files for git ${scope?.subcommand ?? "commit"} (${scope?.error ?? "unknown"}).`];
  }
  const targets = scope.files.filter(
    (rel) =>
      !scope.deleted?.has(rel) &&
      (isProductSourcePath(rel) ||
        isManagedJsPackageJsonPath(rel) ||
        isPublishedDocPath(rel) ||
        PRODUCT_PAGE.test(rel)),
  );
  if (targets.length === 0) return [];
  const bytesByPath = readBatchBytesForSource(scope.rootDir, targets, {
    source: scope.source,
    headRef: scope.treeOrHeadRef,
    canonicalClean: Boolean(scope.canonicalClean),
    ctx: scope.scopeCtx,
  });
  const found = [];
  for (const [relPath, buf] of bytesByPath) {
    found.push(...checkFileContent(relPath, buf.toString("utf8"), options));
  }
  return found;
}

export function evaluateEngineeringPayload(payload, cwd = process.cwd(), options = {}) {
  if (!payload || typeof payload !== "object") return [];

  const agyToolName = payload?.toolCall?.name ?? "";
  if (agyToolName === "write_file" || agyToolName === "edit_file") {
    const args = payload?.toolCall?.args ?? {};
    const relPath = normalizeRepoRelPath(args.Path ?? "", cwd);
    const snippet = args.Content ?? args.Replacement ?? "";
    return checkFileContent(relPath, snippet, options);
  }

  const claudeTool = payload?.tool_name ?? "";
  const claudeInput = payload?.tool_input ?? {};
  if (claudeTool === "Write" || claudeTool === "Edit") {
    const relPath = normalizeRepoRelPath(claudeInput.file_path ?? "", cwd);
    const snippet = claudeInput.content ?? claudeInput.new_string ?? "";
    return checkFileContent(relPath, snippet, options);
  }
  if (claudeTool === "MultiEdit" && Array.isArray(claudeInput.edits)) {
    const relPath = normalizeRepoRelPath(claudeInput.file_path ?? "", cwd);
    const combined = claudeInput.edits.map((e) => e?.new_string ?? "").join("\n");
    return checkFileContent(relPath, combined, options);
  }

  const command = payload?.tool_input?.command ?? payload?.toolCall?.args?.CommandLine ?? "";
  if (typeof command !== "string" || !command) return [];
  const plan = options.commandPlan ?? resolveCommandPlan(command, cwd, payload);
  const found = options.commandPlan ? [] : [...plan.errors];
  for (const act of plan.actions) {
    if (act.type !== "commit") continue;
    withCommitScope(act, (scope) => {
      found.push(...evaluateEngineeringScope(scope, options));
    });
  }
  return found;
}

export function findings({ files, ref, error }, cwd = process.cwd()) {
  if (error) return [error];
  const rootDir = resolveRepoRoot(cwd);
  const docPaths = [];
  const srcPaths = [];
  const pkgPaths = [];
  for (const rawPath of files) {
    const slash = typeof rawPath === "string" ? rawPath.replace(/\\/g, "/") : "";
    const path = normalizeRepoRelPath(rawPath, isAbsolute(rawPath) || /^[A-Za-z]:\//.test(slash) ? rootDir : undefined);
    if (!path) continue;
    if (PRODUCT_PAGE.test(path) || PUBLISHED.test(path)) docPaths.push(path);
    if (isProductSourcePath(path)) srcPaths.push(path);
    if (isManagedJsPackageJsonPath(path)) pkgPaths.push(path);
  }
  const candidates = [...new Set([...docPaths, ...srcPaths, ...pkgPaths])];
  if (candidates.length === 0) return [];
  const bytesByPath = readBatchBytesForSource(rootDir, candidates, { source: "head", headRef: ref });
  const found = [];
  for (const path of docPaths) {
    const buf = bytesByPath.get(path);
    if (buf === undefined) continue;
    found.push(...checkPublishedDocContent(path, buf.toString("utf8"), { checkFrontMatter: true }));
  }
  for (const path of srcPaths) {
    const buf = bytesByPath.get(path);
    if (buf !== undefined) found.push(...checkEngineeringContent(path, buf.toString("utf8")));
  }
  for (const path of pkgPaths) {
    const buf = bytesByPath.get(path);
    if (buf !== undefined) found.push(...checkWebStack(path, buf.toString("utf8")));
  }
  return found;
}

export function evaluateHookCommand(command, cwd = process.cwd(), options = {}) {
  if (typeof command !== "string" || !command) return [];
  const plan = options.commandPlan ?? resolveCommandPlan(command, cwd, options.payload);
  const rules = readBranchRules();
  const found = options.commandPlan ? [] : [...plan.errors];
  for (const act of plan.actions) {
    if (act.type === "push") {
      found.push(...checkGitPushTokens(act.restTokens ?? [], act.targetCwd, rules, actionGitContext(act)));
    } else if (act.type === "pr_create") {
      const ctx = fromPrCreateOpts(act.headOpt, act.baseOpt, act.targetCwd);
      found.push(...checkPrCreateRules(act.cmdTokens ?? [], act.targetCwd, rules, ctx.files));
      found.push(...findings(ctx, act.targetCwd));
    } else if (act.type === "pr_merge" && /^\d+$/.test(act.prRef ?? "")) {
      found.push(...findings(fromPrMerge(act.prRef, act.targetCwd), act.targetCwd));
    }
  }
  return found;
}

function isMainModule() {
  if (!process.argv[1]) return false;
  return resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
}

if (isMainModule()) {
  try {
    const ci = process.argv.includes("--ci");
    if (ci) {
      const found = findings(fromCi(process.cwd()), process.cwd());
      if (found.length) {
        process.stderr.write(`${found.join("\n")}\n`);
        for (const line of found) process.stdout.write(`::error::${line}\n`);
        process.exit(1);
      }
    } else {
      const payload = JSON.parse(readFileSync(0, "utf8"));
      const command = payload.tool_input?.command ?? payload.toolCall?.args?.CommandLine ?? "";
      const rawCwd = payload.cwd ?? process.cwd();
      const commandPlan = resolveCommandPlan(command, rawCwd, payload);
      const found = [
        ...commandPlan.errors,
        ...evaluateHookCommand(command, rawCwd, { commandPlan, payload }),
        ...evaluateEngineeringPayload(payload, rawCwd, { commandPlan }),
      ];
      if (found.length) {
        process.stderr.write(`${found.join("\n")}\n`);
        process.exit(2);
      }
    }
  } catch (error) {
    process.stderr.write(`docs-check skipped: ${error.message}\n`);
    process.exit(0);
  }
}
