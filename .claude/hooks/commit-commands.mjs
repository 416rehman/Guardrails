// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Shared data-driven registry and parser for all commit-creating git subcommands.
import { basename } from "node:path";

export const MAX_COMMIT_SUBJECT = 72;
export const CONVENTIONAL_COMMIT_RE =
  /^(feat|fix|chore|docs|refactor|test|ci|build|perf|style)(\([a-z0-9._-]+\))?:\s+\S/;
export const AI_TRAILER_RE = /(?:`n|[\r\n]|\b)Co-Authored-By\s*:|\bGenerated with\b|\u{1F916}/iu;
export const GIT_MERGE_AUTO_SUBJECT_RE = /^Merge (?:branch|remote-tracking branch|tag|pull request|commit)\b/;
export const GIT_REVERT_AUTO_SUBJECT_RE = /^Revert "/;
const GIT_REVERT_BODY_RE = /^(?:This reverts commit [0-9a-f]{7,64}(?:\.|, reversing)|changes made to [0-9a-f]{7,64}\.)$/i;

const GIT_GLOBAL_TWO_ARG_FLAGS = new Set([
  "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--attr-source", "--super-prefix", "--exec-path",
]);
const GIT_COMMIT_SHORT_VALUE_CHARS = new Set(["C", "c", "F", "m", "t"]);

export const COMMIT_CREATING_GIT_COMMANDS = Object.freeze([
  {
    subcommand: "commit",
    description: "Create a commit from staged, -a/--all, pathspec, or --amend changes",
    defaultCommits: true,
    strictFlags: true,
    deferFlags: [],
    commitFlags: [],
    commitTriggers: [],
    valueFlags: [],
    optionalValueFlags: [],
    shortValueChars: GIT_COMMIT_SHORT_VALUE_CHARS,
    shortDeferChars: new Set(),
    shortCommitTriggerChars: new Set(),
    shortRoleMap: { m: "message", F: "messageFile" },
    longRoleMap: {},
  },
  {
    subcommand: "merge",
    description: "Auto-commit a merge unless --no-commit, --squash, --ff-only, --abort, or --quit is passed",
    defaultCommits: true,
    deferFlags: [
      { flag: "--no-commit", minPrefix: 8 },
      { flag: "--squash", minPrefix: 4 },
      { flag: "--ff-only", minPrefix: 6, suppressedByNoFf: true },
      { flag: "--abort", minPrefix: 4 },
      { flag: "--quit", minPrefix: 4 },
    ],
    commitFlags: [
      { flag: "--commit", minPrefix: 5 },
      { flag: "--continue", minPrefix: 6 },
      { flag: "--no-squash", minPrefix: 7 },
    ],
    commitTriggers: [],
    valueFlags: [
      "-s", { flag: "--strategy", minPrefix: 5 },
      "-X", { flag: "--strategy-option", minPrefix: 12 },
      "-m", { flag: "--message", minPrefix: 4 },
      "-F", { flag: "--file", minPrefix: 4 },
      { flag: "--cleanup", minPrefix: 4 },
      { flag: "--into-name", minPrefix: 5 },
    ],
    optionalValueFlags: ["--log", "--no-log", "-S", "--gpg-sign", "--no-gpg-sign"],
    shortValueChars: new Set(["s", "X", "m", "F"]),
    shortDeferChars: new Set(),
    shortCommitTriggerChars: new Set(),
    shortRoleMap: { m: "message", F: "messageFile" },
    longRoleMap: { "--message": "message", "--file": "messageFile" },
  },
  {
    subcommand: "revert",
    description: "Create revert commit(s) unless -n/--no-commit, --abort, --quit, or --skip is passed",
    defaultCommits: true,
    deferFlags: [
      "-n", { flag: "--no-commit", minPrefix: 6 },
      { flag: "--abort", minPrefix: 4 }, { flag: "--quit", minPrefix: 4 }, { flag: "--skip", minPrefix: 4 },
    ],
    commitFlags: [{ flag: "--commit", minPrefix: 5 }, { flag: "--continue", minPrefix: 6 }],
    commitTriggers: [],
    valueFlags: [
      "-m", { flag: "--mainline", minPrefix: 4 }, { flag: "--cleanup", minPrefix: 4 },
      "-s", { flag: "--strategy", minPrefix: 5 }, "-X", { flag: "--strategy-option", minPrefix: 12 },
    ],
    optionalValueFlags: ["-S", "--gpg-sign", "--no-gpg-sign"],
    shortValueChars: new Set(["m", "s", "X"]),
    shortDeferChars: new Set(["n"]),
    shortCommitTriggerChars: new Set(),
    shortRoleMap: { m: "mainline" },
    longRoleMap: { "--mainline": "mainline" },
  },
  {
    subcommand: "cherry-pick",
    description: "Create cherry-pick commit(s) unless -n/--no-commit, --abort, --quit, or --skip is passed",
    defaultCommits: true,
    deferFlags: [
      "-n", { flag: "--no-commit", minPrefix: 6 },
      { flag: "--abort", minPrefix: 4 }, { flag: "--quit", minPrefix: 4 }, { flag: "--skip", minPrefix: 4 },
    ],
    commitFlags: [{ flag: "--commit", minPrefix: 5 }, { flag: "--continue", minPrefix: 6 }],
    commitTriggers: [],
    valueFlags: [
      "-m", { flag: "--mainline", minPrefix: 4 }, { flag: "--cleanup", minPrefix: 4 },
      "-s", { flag: "--strategy", minPrefix: 5 }, "-X", { flag: "--strategy-option", minPrefix: 12 },
    ],
    optionalValueFlags: ["-S", "--gpg-sign", "--no-gpg-sign"],
    shortValueChars: new Set(["m", "s", "X"]),
    shortDeferChars: new Set(["n"]),
    shortCommitTriggerChars: new Set(),
    shortRoleMap: { m: "mainline" },
    longRoleMap: { "--mainline": "mainline" },
  },
  {
    subcommand: "commit-tree",
    description: "Create a commit object directly from a tree object",
    defaultCommits: true,
    deferFlags: [],
    commitFlags: [],
    commitTriggers: [],
    valueFlags: ["-p", "-m", "-F"],
    optionalValueFlags: ["-S", "--gpg-sign", "--no-gpg-sign"],
    shortValueChars: new Set(["p", "m", "F"]),
    shortDeferChars: new Set(),
    shortCommitTriggerChars: new Set(),
    shortRoleMap: { p: "parentRef", m: "message", F: "messageFile" },
    longRoleMap: {},
  },
  {
    subcommand: "am",
    description: "Apply mailbox patches and create commits unless --abort, --quit, --skip, or --show-current-patch is passed",
    defaultCommits: true,
    deferFlags: [
      { flag: "--abort", minPrefix: 4 }, { flag: "--quit", minPrefix: 4 },
      { flag: "--skip", minPrefix: 4 }, { flag: "--show-current-patch", minPrefix: 6 },
    ],
    commitFlags: [
      { flag: "--continue", minPrefix: 6 }, "-r", { flag: "--resolved", minPrefix: 6 }, { flag: "--retry", minPrefix: 5 },
    ],
    commitTriggers: [],
    valueFlags: [
      "-p", { flag: "--directory", minPrefix: 5 }, { flag: "--exclude", minPrefix: 4 }, { flag: "--include", minPrefix: 4 },
      "-C", { flag: "--whitespace", minPrefix: 4 }, { flag: "--patch-format", minPrefix: 7 },
      { flag: "--empty", minPrefix: 4 }, { flag: "--resolvemsg", minPrefix: 10 }, { flag: "--quoted-cr", minPrefix: 4 },
    ],
    optionalValueFlags: ["-S", "--gpg-sign", "--no-gpg-sign"],
    shortValueChars: new Set(["p", "C"]),
    shortDeferChars: new Set(),
    shortCommitTriggerChars: new Set(["r"]),
    shortRoleMap: { p: "stripLevel" },
    longRoleMap: { "--directory": "patchDir", "--whitespace": "whitespace" },
  },
  {
    subcommand: "rebase",
    description: "Rewrite or edit commits via rebase (-i/--interactive, -x/--exec, --continue, or replayed edits)",
    defaultCommits: false,
    deferFlags: [
      { flag: "--abort", minPrefix: 4 }, { flag: "--quit", minPrefix: 4 },
      { flag: "--skip", minPrefix: 4 }, { flag: "--show-current-patch", minPrefix: 6 }, { flag: "--edit-todo", minPrefix: 6 },
    ],
    commitFlags: [{ flag: "--continue", minPrefix: 6 }],
    commitTriggers: [
      "-i", { flag: "--interactive", minPrefix: 5 }, "-x", { flag: "--exec", minPrefix: 4 },
      { flag: "--continue", minPrefix: 6 }, { flag: "--autosquash", minPrefix: 7 }, "-r", "-p",
      { flag: "--preserve-merges", minPrefix: 6 }, { flag: "--signoff", minPrefix: 6 },
      { flag: "--committer-date-is-author-date", minPrefix: 12 }, { flag: "--reset-author-date", minPrefix: 8 },
      "-f", { flag: "--force-rebase", minPrefix: 7 }, "--no-ff",
    ],
    valueFlags: [
      { flag: "--onto", minPrefix: 4 }, "-x", { flag: "--exec", minPrefix: 4 }, "-C",
      { flag: "--whitespace", minPrefix: 4 }, { flag: "--empty", minPrefix: 4 },
      "-s", { flag: "--strategy", minPrefix: 5 }, "-X", { flag: "--strategy-option", minPrefix: 12 },
    ],
    optionalValueFlags: ["-r", "--rebase-merges", "-S", "--gpg-sign", "--no-gpg-sign"],
    shortValueChars: new Set(["x", "C", "s", "X"]),
    shortDeferChars: new Set(),
    shortCommitTriggerChars: new Set(["i", "x", "r", "p", "f"]),
    shortRoleMap: { x: "execCmd" },
    longRoleMap: { "--onto": "onto", "--exec": "execCmd" },
  },
]);

const SPEC_BY_SUBCOMMAND = new Map(COMMIT_CREATING_GIT_COMMANDS.map((spec) => [spec.subcommand, spec]));
export const COMMIT_CREATING_SUBCOMMANDS = new Set(COMMIT_CREATING_GIT_COMMANDS.map((spec) => spec.subcommand));

function matchFlagSpec(flagName, specs) {
  for (const spec of specs) {
    if (typeof spec === "string") {
      if (flagName === spec) return spec;
    } else if (flagName.startsWith("--") && flagName.length >= spec.minPrefix && spec.flag.startsWith(flagName)) {
      return spec.flag;
    }
  }
  return undefined;
}

function classifyGitCommitLongFlag(flag) {
  if (/^--al(?:l)?$/.test(flag)) return "all";
  if (/^--am(?:e(?:n(?:d)?)?)?$/.test(flag)) return "amend";
  if (/^--in(?:c(?:l(?:u(?:d(?:e)?)?)?)?|t(?:e(?:r(?:a(?:c(?:t(?:i(?:ve?)?)?)?)?)?)?)?)?$/.test(flag)) return "partial";
  if (/^--on(?:l(?:y)?)?$/.test(flag)) return "partial";
  if (/^--pa(?:t(?:c(?:h)?)?)?$/.test(flag) && flag !== "--pa") return "partial";
  if (/^--pathspec-fi(?:l(?:e(?:-n(?:u(?:l)?)?)?)?)?$/.test(flag)) return "partial";
  if (/^--pathspec-fr(?:o(?:m(?:-f(?:i(?:l(?:e)?)?)?)?)?)?$/.test(flag)) return "partial_value";
  if (
    /^--(?:au(?:t(?:h(?:or?)?)?)?|cl(?:e(?:a(?:n(?:up?)?)?)?)?|da(?:te?)?|fi(?:le?)?|fix(?:up?)?|me(?:s(?:s(?:a(?:ge?)?)?)?)?|ree(?:d(?:i(?:t(?:-m(?:e(?:s(?:s(?:a(?:ge?)?)?)?)?)?)?)?)?)?|reu(?:s(?:e(?:-m(?:e(?:s(?:s(?:a(?:ge?)?)?)?)?)?)?)?)?|sq(?:u(?:a(?:sh?)?)?)?|te(?:m(?:p(?:l(?:a(?:te?)?)?)?)?)?|tr(?:a(?:i(?:l(?:er?)?)?)?)?)$/.test(
      flag,
    )
  ) {
    return "value";
  }
  if (
    /^--(?:no-(?:ed(?:it?)?|veri(?:fy?)?|post-r(?:e(?:w(?:r(?:i(?:te?)?)?)?)?)?|st(?:a(?:t(?:us?)?)?)?|sig(?:n(?:o(?:ff?)?)?)?|gpg-s(?:i(?:gn?)?)?|res(?:e(?:t(?:-a(?:u(?:t(?:h(?:or?)?)?)?)?)?)?)?|ahead-b(?:e(?:h(?:i(?:nd?)?)?)?)?)|allow-e(?:m(?:p(?:t(?:y(?:-m(?:e(?:s(?:s(?:a(?:ge?)?)?)?)?)?)?)?)?)?)?|ahead-b(?:e(?:h(?:i(?:nd?)?)?)?)?|br(?:a(?:n(?:ch?)?)?)?|dry(?:-r(?:u(?:n)?)?)?|ed(?:it?)?|gp(?:g(?:-s(?:i(?:gn?)?)?)?)?|lo(?:ng?)?|nu(?:ll?)?|por(?:c(?:e(?:l(?:a(?:in?)?)?)?)?)?|qu(?:i(?:et?)?)?|res(?:e(?:t(?:-a(?:u(?:t(?:h(?:or?)?)?)?)?)?)?)?|sh(?:o(?:rt?)?)?|sig(?:n(?:o(?:ff?)?)?)?|st(?:a(?:t(?:us?)?)?)?|untr(?:a(?:c(?:k(?:e(?:d(?:-f(?:i(?:l(?:es?)?)?)?)?)?)?)?)?)?|verb(?:o(?:se?)?)?|veri(?:fy?)?|ze(?:ro?)?)$/.test(
      flag,
    )
  ) {
    return "safe";
  }
  return "unknown";
}

export function parseGitCommitArgs(restTokens) {
  let hasAll = false;
  let hasAmend = false;
  let hasPathspecOrPartial = false;
  let unknownOption;
  const messages = [];
  const messageFiles = [];
  const positionalArgs = [];
  for (let i = 0; i < restTokens.length; i += 1) {
    const tok = restTokens[i];
    if (tok === "--") {
      if (i + 1 < restTokens.length) {
        hasPathspecOrPartial = true;
        positionalArgs.push(...restTokens.slice(i + 1));
      }
      break;
    }
    if (tok.startsWith("--")) {
      const eq = tok.indexOf("=");
      const flag = eq >= 0 ? tok.slice(0, eq) : tok;
      const eqVal = eq >= 0 ? tok.slice(eq + 1) : undefined;
      const kind = classifyGitCommitLongFlag(flag);
      if (kind === "all") hasAll = true;
      else if (kind === "amend") hasAmend = true;
      else if (kind === "partial") hasPathspecOrPartial = true;
      else if (kind === "partial_value") {
        hasPathspecOrPartial = true;
        if (eq < 0) i += 1;
      } else if (kind === "value") {
        const val = eqVal !== undefined ? eqVal : i + 1 < restTokens.length ? restTokens[++i] : "";
        if (/^--me/.test(flag)) messages.push(val);
        else if (/^--fi(?:le?)?$/.test(flag)) messageFiles.push(val);
      } else if (kind === "unknown") unknownOption = flag;
      continue;
    }
    if (tok.startsWith("-") && tok.length > 1) {
      for (let k = 1; k < tok.length; k += 1) {
        const ch = tok[k];
        if (ch === "a") hasAll = true;
        else if (ch === "p") hasPathspecOrPartial = true;
        else if (GIT_COMMIT_SHORT_VALUE_CHARS.has(ch)) {
          const tail = tok.slice(k + 1);
          const val = tail || (i + 1 < restTokens.length ? restTokens[++i] : "");
          if (ch === "m") messages.push(val);
          else if (ch === "F") messageFiles.push(val);
          break;
        }
      }
      continue;
    }
    hasPathspecOrPartial = true;
    positionalArgs.push(tok);
  }
  return { hasAll, hasAmend, hasPathspecOrPartial, unknownOption, messages, messageFiles, positionalArgs };
}

function recordRoleValue(state, role, value) {
  if (!role || value === undefined) return;
  if (role === "message") state.messages.push(value);
  else if (role === "messageFile") state.messageFiles.push(value);
  else if (role === "parentRef") state.parentRefs.push(value);
  else if (role === "mainline") state.mainlineOpt = value;
  else if (role === "onto") state.ontoOpt = value;
  else if (role === "execCmd") state.hasEditTrigger = true;
  else if (role === "patchDir") state.patchDirOpt = value;
  else if (role === "stripLevel") state.stripLevelOpt = value;
  else if (role === "whitespace") state.whitespaceOpt = value;
}

export function classifyCommitCreatingGitCommand(subcommand, restTokens = []) {
  const spec = SPEC_BY_SUBCOMMAND.get(subcommand);
  if (!spec) return { matched: false, createsCommit: false };

  if (spec.strictFlags) {
    const parsed = parseGitCommitArgs(restTokens);
    return {
      matched: true,
      subcommand,
      createsCommit: true,
      mutatesRepo: true,
      ...parsed,
      parentRefs: [],
      hasContinue: false,
      hasNoFf: false,
    };
  }

  const state = {
    messages: [], messageFiles: [], positionalArgs: [], parentRefs: [],
    mainlineOpt: undefined, ontoOpt: undefined, patchDirOpt: undefined, stripLevelOpt: undefined, whitespaceOpt: undefined,
    hasNoCommit: false, hasSquash: false, hasFfOnly: false, hasNoFf: false,
    hasAbortOrSkip: false, hasContinue: false, hasEditTrigger: false,
  };

  for (let i = 0; i < restTokens.length; i += 1) {
    const tok = restTokens[i];
    if (tok === "--") {
      state.positionalArgs.push(...restTokens.slice(i + 1));
      break;
    }
    if (tok.startsWith("--")) {
      const eq = tok.indexOf("=");
      const flagName = eq >= 0 ? tok.slice(0, eq) : tok;
      const eqVal = eq >= 0 ? tok.slice(eq + 1) : undefined;
      if (flagName === "--no-ff") state.hasNoFf = true;

      const deferCanonical = matchFlagSpec(flagName, spec.deferFlags);
      if (deferCanonical) {
        if (deferCanonical === "--no-commit") state.hasNoCommit = true;
        else if (deferCanonical === "--squash") state.hasSquash = true;
        else if (deferCanonical === "--ff-only") state.hasFfOnly = true;
        else state.hasAbortOrSkip = true;
      }

      const commitCanonical = matchFlagSpec(flagName, spec.commitFlags);
      if (commitCanonical) {
        if (commitCanonical === "--commit") state.hasNoCommit = false;
        else if (commitCanonical === "--no-squash") state.hasSquash = false;
        else {
          state.hasContinue = true;
          state.hasNoCommit = false;
        }
      }

      if (matchFlagSpec(flagName, spec.commitTriggers)) state.hasEditTrigger = true;

      const optCanonical = matchFlagSpec(flagName, spec.optionalValueFlags);
      if (optCanonical) {
        if (optCanonical === "--rebase-merges") state.hasEditTrigger = true;
        continue;
      }

      const valCanonical = matchFlagSpec(flagName, spec.valueFlags);
      if (valCanonical) {
        const val = eqVal !== undefined ? eqVal : i + 1 < restTokens.length ? restTokens[++i] : undefined;
        recordRoleValue(state, spec.longRoleMap[valCanonical], val);
      }
      continue;
    }

    if (tok.startsWith("-") && tok.length > 1) {
      for (let k = 1; k < tok.length; k += 1) {
        const ch = tok[k];
        if (spec.shortDeferChars.has(ch)) state.hasNoCommit = true;
        if (spec.shortCommitTriggerChars.has(ch)) {
          state.hasEditTrigger = true;
          if (subcommand === "am" && ch === "r") state.hasContinue = true;
        }
        if (spec.shortValueChars.has(ch)) {
          const tail = tok.slice(k + 1);
          const val = tail || (i + 1 < restTokens.length ? restTokens[++i] : undefined);
          recordRoleValue(state, spec.shortRoleMap[ch], val);
          break;
        }
      }
      continue;
    }
    state.positionalArgs.push(tok);
  }

  let createsCommit = spec.defaultCommits;
  if (subcommand === "rebase") {
    createsCommit = state.hasEditTrigger && !state.hasAbortOrSkip;
  } else {
    const ffOnlyDefers = state.hasFfOnly && !state.hasNoFf;
    if (state.hasAbortOrSkip || state.hasNoCommit || state.hasSquash || ffOnlyDefers) createsCommit = false;
    if (state.hasContinue && !state.hasAbortOrSkip) createsCommit = true;
  }

  return {
    matched: true,
    subcommand,
    createsCommit,
    mutatesRepo: true,
    hasAll: false,
    hasAmend: false,
    hasPathspecOrPartial: false,
    unknownOption: undefined,
    ...state,
  };
}

export function extractGitInvocationTokens(tokens, startIdx = 0) {
  if (!Array.isArray(tokens) || startIdx >= tokens.length) return undefined;
  const head = basename(tokens[startIdx] ?? "").toLowerCase().replace(/\.(?:exe|cmd|bat|ps1)$/i, "");
  if (head !== "git") return undefined;

  let i = startIdx + 1;
  while (i < tokens.length && tokens[i].startsWith("-")) {
    const tok = tokens[i];
    const eq = tok.indexOf("=");
    const flagName = eq >= 0 ? tok.slice(0, eq) : tok;
    if (eq < 0 && GIT_GLOBAL_TWO_ARG_FLAGS.has(flagName) && i + 1 < tokens.length) i += 2;
    else i += 1;
  }
  if (i >= tokens.length) return undefined;
  return { subcommand: tokens[i], subIdx: i, restTokens: tokens.slice(i + 1) };
}

export function matchCommitCreatingGitCommand(tokens, startIdx = 0) {
  const gitInv = extractGitInvocationTokens(tokens, startIdx);
  if (!gitInv) return undefined;
  const classified = classifyCommitCreatingGitCommand(gitInv.subcommand, gitInv.restTokens);
  if (!classified.matched) return undefined;
  return { ...gitInv, ...classified };
}

function isAutoRevertBody(raw) {
  const lines = raw.split(/\r?\n/);
  const first = (lines[0] ?? "").trim();
  if (!GIT_REVERT_AUTO_SUBJECT_RE.test(first)) return false;
  return lines.slice(1).every((line) => !line.trim() || GIT_REVERT_BODY_RE.test(line.trim()));
}

export function evaluateCommitMessages(
  messages,
  { allowGitMergeSubject = false, allowGitRevertSubject = false, allowMultipleMessages = false, checkPsNewline = false } = {},
) {
  if (!Array.isArray(messages) || messages.length === 0) return [];
  const findings = [];
  if (!allowMultipleMessages && messages.length > 1) {
    findings.push("commit rule: use a single-line Conventional Commit message with no body (multiple -m flags rejected).");
  }
  const toCheck = allowMultipleMessages ? messages : [messages[0]];
  for (const rawMsg of toCheck) {
    const msg = String(rawMsg ?? "").replace(/\r?\n$/, "");
    if (AI_TRAILER_RE.test(msg)) {
      findings.push("commit rule: AI trailers (Co-Authored-By, Generated with, robot emoji) are forbidden.");
    }
    const trimmed = msg.trim();
    if (!trimmed) {
      findings.push("commit rule: commit message must not be empty.");
      continue;
    }
    const hasMultiline = /[\r\n]/.test(msg) || (checkPsNewline && /`n/.test(msg));
    if (allowGitMergeSubject && !hasMultiline && GIT_MERGE_AUTO_SUBJECT_RE.test(trimmed)) continue;
    if (allowGitRevertSubject && !(checkPsNewline && /`n/.test(msg)) && isAutoRevertBody(msg)) continue;
    if (hasMultiline) {
      findings.push("commit rule: commit message must be a single line with no body or newlines.");
    }
    if (msg.length > MAX_COMMIT_SUBJECT) {
      findings.push(`commit rule: subject is ${msg.length} chars (max ${MAX_COMMIT_SUBJECT}).`);
    }
    if (!CONVENTIONAL_COMMIT_RE.test(trimmed)) {
      findings.push(
        "commit rule: commit message must follow Conventional Commits (feat|fix|chore|docs|refactor|test|ci|build|perf|style).",
      );
    }
  }
  return findings;
}
