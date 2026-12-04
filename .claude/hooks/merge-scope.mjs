// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Narrows a merge commit's staged paths to those the branch itself changes when it merges in the base branch.
import { gitOptionalLine, gitRequiredLinesZ, resolveFreshestBaseRef } from "./security-audit-git.mjs";
import { normalizeRepoRelPath } from "./security-audit-glob.mjs";

const OBJECT_ID_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

export const MergeScope = Object.freeze({
  NotMerging: "not-merging",
  BaseMerge: "base-merge",
});

function resolveCommit(rev, rootDir, ctx) {
  const oid = gitOptionalLine(["rev-parse", "--verify", "--quiet", "--end-of-options", `${rev}^{commit}`], rootDir, ctx);
  return OBJECT_ID_RE.test(oid) ? oid : undefined;
}

// Narrowing applies only when MERGE_HEAD is the current tip of the base ref (its content was
// reviewed there) and is not already part of HEAD. Any other merge keeps every staged path.
function resolveBaseMergeTip(candidateRev, rootDir, ctx) {
  const mergeHead = resolveCommit(candidateRev, rootDir, ctx);
  if (!mergeHead) return undefined;
  const base = resolveFreshestBaseRef(rootDir, ctx);
  if (!base || resolveCommit(base, rootDir, ctx) !== mergeHead) return undefined;
  const forkPoint = gitOptionalLine(["merge-base", "HEAD", mergeHead], rootDir, ctx);
  return OBJECT_ID_RE.test(forkPoint) && forkPoint !== mergeHead ? mergeHead : undefined;
}

export function resolveMergeScope(rootDir, ctx) {
  const mergeHead = resolveBaseMergeTip("MERGE_HEAD", rootDir, ctx);
  if (!mergeHead) return { ok: true, kind: MergeScope.NotMerging };
  const differing = gitRequiredLinesZ(["diff", "--no-ext-diff", "--cached", "--name-only", "-z", mergeHead], rootDir, ctx);
  if (!differing.ok) return differing;
  const ownPaths = new Set(differing.lines.map((p) => normalizeRepoRelPath(p)).filter(Boolean));
  return { ok: true, kind: MergeScope.BaseMerge, ownPaths };
}

export function scopeTreeDiffToBaseMerge(diffResult, candidateRev, newTreeOid, rootDir, ctx) {
  if (!diffResult.ok || !candidateRev || !OBJECT_ID_RE.test(newTreeOid ?? "")) return diffResult;
  const mergeHead = resolveBaseMergeTip(candidateRev, rootDir, ctx);
  if (!mergeHead) return diffResult;
  const differing = gitRequiredLinesZ(
    ["diff-tree", "--no-ext-diff", "-r", "--name-only", "-z", mergeHead, newTreeOid],
    rootDir,
    ctx,
  );
  if (!differing.ok) return differing;
  const ownPaths = new Set(differing.lines.map((p) => normalizeRepoRelPath(p)).filter(Boolean));
  const scope = { kind: MergeScope.BaseMerge, ownPaths };
  return {
    ok: true,
    files: filterToMergeScope(diffResult.files, scope),
    deleted: new Set(filterToMergeScope([...diffResult.deleted], scope)),
  };
}

export function filterToMergeScope(paths, scope) {
  if (scope.kind !== MergeScope.BaseMerge) return paths;
  return paths.filter((p) => scope.ownPaths.has(normalizeRepoRelPath(p)));
}

export function scopeStagedToMerge(staged, rootDir, ctx) {
  if (!staged.ok) return staged;
  const scope = resolveMergeScope(rootDir, ctx);
  if (!scope.ok) return scope;
  return {
    ok: true,
    files: filterToMergeScope(staged.files, scope),
    deleted: new Set(filterToMergeScope([...staged.deleted], scope)),
  };
}
