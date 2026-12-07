// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Resolves changed files and fail-closed byte sources for every commit-creating git subcommand.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { actionGitContext, resolveCommandPlan } from "./command-cwd.mjs";
import { scopeStagedToMerge, scopeTreeDiffToBaseMerge } from "./merge-scope.mjs";
import {
  GIT_MAX_BUFFER_BYTES,
  gitContextArgs,
  gitOptionalBuffer,
  gitOptionalLine,
  gitRequiredBuffer,
  gitRequiredLinesZ,
  isGitRepository,
  parseRequiredNameStatusZ,
  printableText,
  resolveFreshestBaseRef,
  resolveGitRef,
  resolveGitRecordPath,
  resolveParentHead,
  resolveRepoRoot,
} from "./security-audit-git.mjs";

const OID_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

function getEmptyTreeOid(rootDir, ctx) {
  const out = gitOptionalBuffer(["hash-object", "-t", "tree", "--stdin"], rootDir, {
    ...ctx,
    inputBuf: Buffer.alloc(0),
  });
  return out ? out.toString("utf8").trim() : "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
}

function resolveBaseContext(action) {
  let effectiveGitDir = action?.gitDir;
  if (!effectiveGitDir && action?.hasExplicitWorkTree && action?.gitDiscoveryCwd) {
    resolveGitRecordPath("grdr-security-audit.json", action.gitDiscoveryCwd);
    const discovered = gitOptionalLine(["rev-parse", "--git-dir"], action.gitDiscoveryCwd);
    if (!discovered) {
      return { ok: false, error: `cannot inspect git state at "${printableText(action.gitDiscoveryCwd, 80)}"; failing closed.` };
    }
    effectiveGitDir = resolve(action.gitDiscoveryCwd, discovered);
  }
  const ctx = effectiveGitDir ? actionGitContext({ ...action, gitDir: effectiveGitDir }) : undefined;
  const targetCwd = action?.targetCwd ?? action?.gitDiscoveryCwd ?? process.cwd();
  if (!isGitRepository(targetCwd, ctx)) {
    return { ok: false, inRepo: false, error: `cannot inspect git state at "${printableText(targetCwd, 80)}"; failing closed.` };
  }
  const rootDir = resolveRepoRoot(targetCwd, ctx);
  return { ok: true, inRepo: true, rootDir, effectiveGitDir, ctx, targetCwd };
}

function createGitSandbox(rootDir, baseCtx) {
  const relObj = gitOptionalLine(["rev-parse", "--git-path", "objects"], rootDir, baseCtx);
  const commonObjDir = relObj ? resolve(rootDir, relObj) : resolve(rootDir, ".git", "objects");
  const sandboxDir = mkdtempSync(join(tmpdir(), "grdr-scope-"));
  const objDir = join(sandboxDir, "objects");
  mkdirSync(objDir, { recursive: true });
  const altEnv = [commonObjDir, process.env.GIT_ALTERNATE_OBJECT_DIRECTORIES].filter(Boolean).join(delimiter);
  const env = {
    ...process.env,
    GIT_OBJECT_DIRECTORY: objDir,
    GIT_ALTERNATE_OBJECT_DIRECTORIES: altEnv,
    GIT_INDEX_FILE: join(sandboxDir, "index"),
  };
  return {
    sandboxDir,
    sandboxCtx: { ...(baseCtx ?? {}), env },
    cleanup: () => rmSync(sandboxDir, { recursive: true, force: true }),
  };
}

function runMergeTree(args, rootDir, sandboxCtx) {
  try {
    const out = execFileSync(
      "git",
      [...gitContextArgs(sandboxCtx?.gitDir, sandboxCtx?.workTree), "merge-tree", "--write-tree", "--no-messages", ...args],
      {
        cwd: rootDir,
        env: sandboxCtx?.env,
        encoding: "utf8",
        maxBuffer: GIT_MAX_BUFFER_BYTES,
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    const firstLine = (out.split(/\r?\n/)[0] ?? "").trim();
    if (!OID_RE.test(firstLine)) {
      return { ok: false, error: `unexpected merge-tree output: ${printableText(firstLine, 60)}` };
    }
    return { ok: true, conflict: false, treeOid: firstLine };
  } catch (error) {
    if (error?.status === 1) return { ok: true, conflict: true };
    return { ok: false, error: printableText(error?.message ?? "git merge-tree failed", 140) };
  }
}

function verifyCommitOid(rev, rootDir, ctx) {
  const oid = gitOptionalLine(["rev-parse", "--verify", "--quiet", "--end-of-options", `${rev}^{commit}`], rootDir, ctx);
  return OID_RE.test(oid) ? oid : undefined;
}

function verifyTreeOid(rev, rootDir, ctx) {
  const oid = gitOptionalLine(["rev-parse", "--verify", "--quiet", "--end-of-options", `${rev}^{tree}`], rootDir, ctx);
  return OID_RE.test(oid) ? oid : undefined;
}

function resolveCommitParentOid(oid, mainlineOpt, rootDir, ctx) {
  const res = gitRequiredBuffer(["rev-list", "--parents", "-n", "1", oid], rootDir, ctx);
  if (!res.ok) return { ok: false, error: res.error };
  const parts = res.data.toString("utf8").trim().split(/\s+/).filter(Boolean);
  const parents = parts.slice(1);
  if (parents.length === 0) return { ok: true, parentOid: getEmptyTreeOid(rootDir, ctx) };
  if (parents.length === 1) return { ok: true, parentOid: parents[0] };
  const idx = Number.parseInt(mainlineOpt ?? "", 10);
  if (!Number.isInteger(idx) || idx < 1 || idx > parents.length) {
    return { ok: false, error: `commit ${oid.slice(0, 12)} is a merge; specify -m mainline parent` };
  }
  return { ok: true, parentOid: parents[idx - 1] };
}

function collectStagedCommitScope(act, base) {
  const { rootDir, ctx } = base;
  const useDisk = Boolean(act?.chainedAdd || act?.hasAll || act?.hasPathspecOrPartial);
  const stagedAll = parseRequiredNameStatusZ(["diff", "--no-ext-diff", "--cached", "--name-status", "-z"], rootDir, ctx);
  const staged = scopeStagedToMerge(stagedAll, rootDir, ctx);
  if (!staged.ok) return { ok: false, error: `failed reading staged git diff (${staged.error}).` };

  const files = [...staged.files];
  const deleted = new Set(staged.deleted);
  if (act?.hasAmend) {
    const hasParent = resolveParentHead(rootDir, ctx);
    const amendDiff = hasParent
      ? parseRequiredNameStatusZ(["diff", "--no-ext-diff", "--cached", "--name-status", "-z", "HEAD~1"], rootDir, ctx)
      : parseRequiredNameStatusZ(["diff-tree", "--no-ext-diff", "-r", "--root", "--no-commit-id", "--name-status", "-z", "HEAD"], rootDir, ctx);
    if (!amendDiff.ok) return { ok: false, error: `failed reading amended git diff (${amendDiff.error}).` };
    files.push(...amendDiff.files);
    for (const d of amendDiff.deleted) deleted.add(d);
  }
  if (useDisk) {
    const unstaged = parseRequiredNameStatusZ(["diff", "--no-ext-diff", "--name-status", "-z"], rootDir, ctx);
    if (!unstaged.ok) return { ok: false, error: `failed reading working tree diff (${unstaged.error}).` };
    files.push(...unstaged.files);
    for (const d of unstaged.deleted) deleted.add(d);
    if (act.chainedAdd) {
      const untracked = gitRequiredLinesZ(["ls-files", "--others", "--exclude-standard", "-z"], rootDir, ctx);
      if (!untracked.ok) return { ok: false, error: `failed listing untracked files (${untracked.error}).` };
      files.push(...untracked.lines);
    }
    for (const d of [...deleted]) {
      if ((act.chainedAdd || !staged.deleted.has(d)) && existsSync(resolve(rootDir, d))) deleted.delete(d);
    }
  }
  return {
    ok: true,
    files: [...new Set(files)].sort(),
    deleted,
    source: useDisk ? "disk" : "staged",
    treeOrHeadRef: undefined,
    canonicalClean: useDisk,
    chainedAddPaths: act?.chainedAddPaths ?? [],
    scopeCtx: ctx,
  };
}

function collectMergeScope(act, base, sandbox) {
  const { rootDir, ctx } = base;
  if (verifyCommitOid("MERGE_HEAD", rootDir, ctx)) {
    return collectStagedCommitScope(act, base);
  }
  const headOid = verifyCommitOid("HEAD", rootDir, ctx);
  if (!headOid) return { ok: false, error: "cannot merge without an initial HEAD commit." };

  const args = act?.positionalArgs ?? [];
  if (args.length > 1) {
    return { ok: false, error: "cannot pre-check multi-head octopus merge before commit; pass --no-commit first." };
  }
  const targetRev = args[0] ?? gitOptionalLine(["rev-parse", "--verify", "--quiet", "@{u}"], rootDir, ctx);
  if (!targetRev) return { ok: false, error: "cannot resolve merge target ref." };
  const targetOid = verifyCommitOid(targetRev, rootDir, ctx);
  if (!targetOid) return { ok: false, error: `cannot resolve merge target commit "${printableText(targetRev, 48)}".` };
  if (targetOid === headOid) {
    return { ok: true, files: [], deleted: new Set(), source: "tree", treeOrHeadRef: verifyTreeOid(headOid, rootDir, ctx), scopeCtx: ctx };
  }

  const isAncestor = gitOptionalBuffer(["merge-base", "--is-ancestor", headOid, targetOid], rootDir, ctx) !== undefined;
  const mergeFf = gitOptionalLine(["config", "--get", "merge.ff"], rootDir, ctx).toLowerCase();
  if (isAncestor && !act?.hasNoFf && mergeFf !== "false") {
    return { ok: true, files: [], deleted: new Set(), source: "staged", scopeCtx: ctx };
  }

  const sim = runMergeTree([headOid, targetOid], rootDir, sandbox.sandboxCtx);
  if (!sim.ok) return { ok: false, error: `failed simulating merge (${sim.error}).` };
  if (sim.conflict) return { ok: true, files: [], deleted: new Set(), source: "staged", scopeCtx: sandbox.sandboxCtx };

  const diffRes = parseRequiredNameStatusZ(
    ["diff-tree", "--no-ext-diff", "-r", "--name-status", "-z", headOid, sim.treeOid],
    rootDir,
    sandbox.sandboxCtx,
  );
  const scoped = scopeTreeDiffToBaseMerge(diffRes, targetOid, sim.treeOid, rootDir, sandbox.sandboxCtx);
  if (!scoped.ok) return { ok: false, error: `failed scoping simulated merge (${scoped.error}).` };
  return {
    ok: true,
    files: [...new Set(scoped.files)].sort(),
    deleted: scoped.deleted,
    source: "tree",
    treeOrHeadRef: sim.treeOid,
    scopeCtx: sandbox.sandboxCtx,
  };
}

function resolveCommitSequence(positionalArgs, rootDir, ctx) {
  if (!Array.isArray(positionalArgs) || positionalArgs.length === 0) {
    return { ok: false, error: "missing commit reference." };
  }
  const commits = [];
  for (const tok of positionalArgs) {
    if (tok.includes("..") || tok.startsWith("^")) {
      const revList = gitRequiredBuffer(["rev-list", "--reverse", "--topo-order", "--end-of-options", tok], rootDir, ctx);
      if (!revList.ok) return { ok: false, error: `cannot resolve commit range "${printableText(tok, 48)}".` };
      for (const line of revList.data.toString("utf8").split(/\r?\n/)) {
        if (OID_RE.test(line.trim())) commits.push(line.trim());
      }
    } else {
      const oid = verifyCommitOid(tok, rootDir, ctx);
      if (!oid) return { ok: false, error: `cannot resolve commit "${printableText(tok, 48)}".` };
      commits.push(oid);
    }
  }
  return { ok: true, commits };
}

function collectReplaySequenceScope(act, base, sandbox, isRevert) {
  const { rootDir, ctx } = base;
  const sentinelRef = isRevert ? "REVERT_HEAD" : "CHERRY_PICK_HEAD";
  if (verifyCommitOid(sentinelRef, rootDir, ctx)) {
    return collectStagedCommitScope(act, base);
  }
  const headTree = verifyTreeOid("HEAD", rootDir, ctx) ?? getEmptyTreeOid(rootDir, ctx);
  const seq = resolveCommitSequence(act?.positionalArgs, rootDir, ctx);
  if (!seq.ok) return { ok: false, error: `cannot inspect git ${act.subcommand}: ${seq.error}` };
  if (seq.commits.length === 0) {
    return { ok: true, files: [], deleted: new Set(), source: "staged", scopeCtx: ctx };
  }

  let currentTree = headTree;
  const intermediateTouched = new Set();
  for (const oid of seq.commits) {
    const pRes = resolveCommitParentOid(oid, act?.mainlineOpt, rootDir, ctx);
    if (!pRes.ok) return pRes;
    const mergeBase = isRevert ? oid : pRes.parentOid;
    const branch2 = isRevert ? pRes.parentOid : oid;
    const sim = runMergeTree([`--merge-base=${mergeBase}`, currentTree, branch2], rootDir, sandbox.sandboxCtx);
    if (!sim.ok) return { ok: false, error: `failed simulating ${act.subcommand} (${sim.error}).` };
    if (sim.conflict) break;
    const stepDiff = parseRequiredNameStatusZ(
      ["diff-tree", "--no-ext-diff", "-r", "--name-status", "-z", currentTree, sim.treeOid],
      rootDir,
      sandbox.sandboxCtx,
    );
    if (!stepDiff.ok) return { ok: false, error: `failed diffing simulated ${act.subcommand} (${stepDiff.error}).` };
    for (const f of stepDiff.files) intermediateTouched.add(f);
    currentTree = sim.treeOid;
  }

  if (currentTree === headTree && intermediateTouched.size === 0) {
    return { ok: true, files: [], deleted: new Set(), source: "staged", scopeCtx: sandbox.sandboxCtx };
  }
  const totalDiff = parseRequiredNameStatusZ(
    ["diff-tree", "--no-ext-diff", "-r", "--name-status", "-z", headTree, currentTree],
    rootDir,
    sandbox.sandboxCtx,
  );
  if (!totalDiff.ok) return { ok: false, error: `failed diffing simulated ${act.subcommand} (${totalDiff.error}).` };
  return {
    ok: true,
    files: [...new Set([...totalDiff.files, ...intermediateTouched])].sort(),
    deleted: totalDiff.deleted,
    source: "tree",
    treeOrHeadRef: currentTree,
    scopeCtx: sandbox.sandboxCtx,
  };
}

function collectCommitTreeScope(act, base) {
  const { rootDir, ctx } = base;
  const rawTree = act?.positionalArgs?.[0];
  if (!rawTree) return { ok: false, error: "missing tree object for git commit-tree." };
  const treeOid = verifyTreeOid(rawTree, rootDir, ctx);
  if (!treeOid) return { ok: false, error: `cannot inspect tree object "${printableText(rawTree, 48)}" for git commit-tree.` };

  const parents = act?.parentRefs ?? [];
  const baseRev = parents.length > 0 ? verifyCommitOid(parents[0], rootDir, ctx) : getEmptyTreeOid(rootDir, ctx);
  if (!baseRev) return { ok: false, error: `cannot resolve parent "${printableText(parents[0], 48)}" for git commit-tree.` };

  let diffRes = parseRequiredNameStatusZ(
    ["diff-tree", "--no-ext-diff", "-r", "--root", "--name-status", "-z", baseRev, treeOid],
    rootDir,
    ctx,
  );
  if (!diffRes.ok) return { ok: false, error: `failed diffing git commit-tree (${diffRes.error}).` };
  if (parents.length > 1) {
    diffRes = scopeTreeDiffToBaseMerge(diffRes, parents[1], treeOid, rootDir, ctx);
    if (!diffRes.ok) return { ok: false, error: `failed scoping merge commit-tree (${diffRes.error}).` };
  }
  return {
    ok: true,
    files: [...new Set(diffRes.files)].sort(),
    deleted: diffRes.deleted,
    source: "tree",
    treeOrHeadRef: treeOid,
    scopeCtx: ctx,
  };
}

function collectAmScope(act, base, sandbox) {
  const { rootDir, ctx, targetCwd } = base;
  if (act?.hasContinue) {
    return collectStagedCommitScope(act, base);
  }
  const args = act?.positionalArgs ?? [];
  if (args.length === 0) {
    return {
      ok: false,
      error: "cannot inspect stdin patch for git am before commit; pass a patch file path or stage with git apply --index first.",
    };
  }
  const inputPaths = [];
  for (const arg of args) {
    const abs = resolve(targetCwd ?? rootDir, arg);
    try {
      statSync(abs);
    } catch {
      return { ok: false, error: `cannot read patch input "${printableText(arg, 64)}" for git am.` };
    }
    inputPaths.push(abs);
  }

  const splitsDir = join(sandbox.sandboxDir, "splits");
  mkdirSync(splitsDir, { recursive: true });
  try {
    execFileSync(
      "git",
      [...gitContextArgs(sandbox.sandboxCtx?.gitDir, sandbox.sandboxCtx?.workTree), "mailsplit", `-o${splitsDir}`, "--", ...inputPaths],
      { cwd: rootDir, env: sandbox.sandboxCtx?.env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
  } catch (error) {
    return { ok: false, error: `failed parsing git am mailbox (${printableText(error?.message ?? "mailsplit failed", 120)}).` };
  }

  const splitFiles = readdirSync(splitsDir).sort().map((f) => join(splitsDir, f));
  if (splitFiles.length === 0) return { ok: false, error: "no mailbox patches found for git am." };

  const headTree = verifyTreeOid("HEAD", rootDir, ctx) ?? getEmptyTreeOid(rootDir, ctx);
  if (verifyCommitOid("HEAD", rootDir, ctx)) {
    const readRes = gitRequiredBuffer(["read-tree", headTree], rootDir, sandbox.sandboxCtx);
    if (!readRes.ok) return { ok: false, error: `failed seeding git am sandbox (${readRes.error}).` };
  }

  const applyFlags = ["--cached"];
  if (act?.stripLevelOpt !== undefined) applyFlags.push(`-p${act.stripLevelOpt}`);
  if (act?.patchDirOpt !== undefined) applyFlags.push(`--directory=${act.patchDirOpt}`);
  if (act?.whitespaceOpt !== undefined) applyFlags.push(`--whitespace=${act.whitespaceOpt}`);

  let appliedAny = false;
  for (const patchFile of splitFiles) {
    try {
      execFileSync(
        "git",
        [...gitContextArgs(sandbox.sandboxCtx?.gitDir, sandbox.sandboxCtx?.workTree), "apply", ...applyFlags, "--", patchFile],
        { cwd: rootDir, env: sandbox.sandboxCtx?.env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
      );
      appliedAny = true;
    } catch (error) {
      if (error?.status === 1) break;
      return { ok: false, error: `failed simulating git am patch (${printableText(error?.message ?? "git apply failed", 120)}).` };
    }
  }
  if (!appliedAny) return { ok: true, files: [], deleted: new Set(), source: "staged", scopeCtx: sandbox.sandboxCtx };

  const newTreeOid = gitOptionalLine(["write-tree"], rootDir, sandbox.sandboxCtx);
  if (!OID_RE.test(newTreeOid)) return { ok: false, error: "failed writing simulated git am tree." };
  const diffRes = parseRequiredNameStatusZ(
    ["diff-tree", "--no-ext-diff", "-r", "--name-status", "-z", headTree, newTreeOid],
    rootDir,
    sandbox.sandboxCtx,
  );
  if (!diffRes.ok) return { ok: false, error: `failed diffing simulated git am (${diffRes.error}).` };
  return {
    ok: true,
    files: [...new Set(diffRes.files)].sort(),
    deleted: diffRes.deleted,
    source: "tree",
    treeOrHeadRef: newTreeOid,
    scopeCtx: sandbox.sandboxCtx,
  };
}

function collectRebaseScope(act, base) {
  const { rootDir, ctx } = base;
  if (act?.hasContinue) {
    return collectStagedCommitScope(act, base);
  }
  const args = act?.positionalArgs ?? [];
  const upstreamRev = args[0] || gitOptionalLine(["rev-parse", "--verify", "--quiet", "@{u}"], rootDir, ctx) || resolveFreshestBaseRef(rootDir, ctx);
  const branchRev = args[1] || "HEAD";
  const branchOid = verifyCommitOid(branchRev, rootDir, ctx);
  const upstreamOid = upstreamRev ? verifyCommitOid(upstreamRev, rootDir, ctx) : undefined;
  if (!branchOid || !upstreamOid) {
    return { ok: false, error: "cannot resolve upstream/branch commits for git rebase." };
  }
  const diffRes = parseRequiredNameStatusZ(
    ["diff", "--no-ext-diff", "--name-status", "-z", `${upstreamOid}...${branchOid}`],
    rootDir,
    ctx,
  );
  if (!diffRes.ok) return { ok: false, error: `failed diffing git rebase range (${diffRes.error}).` };
  return {
    ok: true,
    files: [...new Set(diffRes.files)].sort(),
    deleted: diffRes.deleted,
    source: "head",
    treeOrHeadRef: branchOid,
    scopeCtx: ctx,
  };
}

export function withCommitScope(act, fn) {
  const base = resolveBaseContext(act);
  if (!base.ok) return fn(base);
  const subcommand = act?.subcommand ?? "commit";
  const needsSandbox = subcommand === "merge" || subcommand === "cherry-pick" || subcommand === "revert" || subcommand === "am";
  const sandbox = needsSandbox ? createGitSandbox(base.rootDir, base.ctx) : undefined;
  try {
    let result;
    if (subcommand === "merge") result = collectMergeScope(act, base, sandbox);
    else if (subcommand === "cherry-pick") result = collectReplaySequenceScope(act, base, sandbox, false);
    else if (subcommand === "revert") result = collectReplaySequenceScope(act, base, sandbox, true);
    else if (subcommand === "commit-tree") result = collectCommitTreeScope(act, base);
    else if (subcommand === "am") result = collectAmScope(act, base, sandbox);
    else if (subcommand === "rebase") result = collectRebaseScope(act, base);
    else result = collectStagedCommitScope(act, base);

    return fn({
      inRepo: true,
      subcommand,
      rootDir: base.rootDir,
      effectiveGitDir: base.effectiveGitDir,
      targetCwd: base.targetCwd,
      ...result,
    });
  } finally {
    sandbox?.cleanup();
  }
}

export function withCommitCommandScope(command, cwd, fn) {
  const plan = resolveCommandPlan(command, cwd);
  const act = plan.actions.find((a) => a.type === "commit");
  if (plan.errors.length > 0 || !act) {
    throw new Error(`GRDR-HOOK-0001 cannot resolve commit command scope: ${plan.errors[0] ?? "no commit action"}`);
  }
  return withCommitScope(act, fn);
}
