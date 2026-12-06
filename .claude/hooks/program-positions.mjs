// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Tells whether the program in every command position of a shell command is
// written out, so the PreToolUse gate knows when git or gh cannot be assembled
// at run time.
import { commandBaseName, NESTED_SHELL_NAMES, SHELL_CONTROL_WORDS, WRAPPER_SPECS } from "./security-audit-flags.mjs";

// A program word the shell runs as written: no expansion, quoting or globbing.
const LITERAL_PROGRAM_RE = /^(?:[\w./:+-]+|\[\[?)$/;
const SEGMENT_SPLIT_RE = /[;&|\n(){}]+/;
// A backtick substitution. Escaped backslashes, then escaped backticks, are text
// and are removed first.
const BACKTICK_RE = /`([^`]*)`/g;
const ESCAPED_BACKSLASH_RE = /\\\\/g;
const ESCAPED_BACKTICK_RE = /\\`/g;
// xargs' default replace string `{}` becomes a word before the split on braces.
const BRACE_PAIR_RE = /\{\}/g;
const DEFAULT_REPLACE = "__xargs_replace__";
const ASSIGNMENT_RE = /^[A-Za-z_]\w*=/;
const NUMERIC_OPERAND_RE = /^(?:0x)?[0-9a-f]+$/i;
// Wrappers the parser reads, from its one table; each runs a later word as the program.
const PROGRAM_WRAPPERS = new Map(Object.entries(WRAPPER_SPECS).filter(([name]) => name !== "&"));
// Programs that put words read from their input into the command they run.
const INPUT_RUNNERS = new Set(["xargs"]);
// `command -v` and `command -V` look a name up without running it.
const LOOKUP_ONLY_RE = /^-[vV]+$/;
// A redirection word; one that is only an operator takes its target as the next word.
const REDIRECT_RE = /^\d*[<>]/;
const REDIRECT_ONLY_RE = /^\d*(?:<<-?|<<<|<>|>&|>\||>>?|<)$/;
const HERESTRING_RE = /^\d*<<</;
const HEREDOC_RE = /^\d*<<-?/;
const HEREDOC_ONLY_RE = /^\d*<<-?$/;
const SHELL_SET_OPTION = new Set(["-o", "+o"]);
const SHELL_FLAGS_RE = /^[-+][A-Za-z]+$/;
const QUOTES = new Set(['"', "'"]);
// What skipWrapperArgs returns for a wrapper the parser reads itself.
const RUNS_COMMAND_STRING = -1;
const SPLITS_STRING = -2;

// Index of the word after a wrapper's options and operands, using the parser's
// option table so values such as `timeout 5` or `nice -n 5` are never taken for
// the program. Returns RUNS_COMMAND_STRING for a -c command string, which the
// parser reads as a command of its own, and SPLITS_STRING for a string split
// into the command (env -S), which only the parser can read.
function skipWrapperArgs(words, start, spec) {
  let i = start;
  let operands = spec.positionalOperands ?? 0;
  let numeric = Boolean(spec.optionalNumericOperand || spec.positionalIfNoFlag);
  let options = true;
  const takesValue = (flag) => [spec.valueFlags, spec.dirFlags, spec.chrootFlags, spec.splitFlags]
    .some((list) => list?.some((re) => re.test(flag)));
  const shortValue = (ch) => spec.shortValueChars?.has(ch) || spec.shortDirChars?.has(ch) || spec.shortChrootChars?.has(ch);
  while (i < words.length) {
    const word = words[i];
    if (options && word === "--") { options = false; i += 1; continue; }
    if (options && word.startsWith("--")) {
      const flag = word.split("=")[0];
      if (spec.supportsDashC && /^--command\b/.test(flag)) return RUNS_COMMAND_STRING;
      if (spec.splitFlags?.some((re) => re.test(flag))) return SPLITS_STRING;
      i += !word.includes("=") && takesValue(word) ? 2 : 1;
      continue;
    }
    if (options && word.startsWith("-") && word.length > 1) {
      const cluster = [...word.slice(1)];
      if (spec.supportsDashC && cluster.includes("c")) return RUNS_COMMAND_STRING;
      if (cluster.some((ch) => spec.shortSplitChars?.has(ch))) return SPLITS_STRING;
      const at = cluster.findIndex(shortValue);
      i += at >= 0 && at === cluster.length - 1 ? 2 : 1;
      continue;
    }
    if (operands > 0) { operands -= 1; i += 1; continue; }
    if (numeric && NUMERIC_OPERAND_RE.test(word)) { numeric = false; i += 1; continue; }
    return i;
  }
  return i;
}

// Index of the word after a redirection and its target, a quoted target
// spanning several of the split words included.
function skipRedirect(words, start) {
  if (!REDIRECT_ONLY_RE.test(words[start])) return start + 1;
  const first = start + 1;
  const quote = words[first]?.[0];
  if (!QUOTES.has(quote)) return first + 1;
  if (words[first].length > 1 && words[first].endsWith(quote)) return first + 1;
  let i = first + 1;
  while (i < words.length && !words[i].endsWith(quote)) i += 1;
  return i + 1;
}

// A shell reads its commands from input when given -s, a here-string, or no
// script operand and no here-doc. A here-doc body is written in the command and
// is checked line by line like the rest of it.
function shellReadsInput(words, start) {
  let readsStdin = false;
  let heredoc = false;
  let i = start;
  while (i < words.length) {
    const word = words[i];
    if (HERESTRING_RE.test(word)) return true;
    if (HEREDOC_RE.test(word)) { heredoc = true; i += HEREDOC_ONLY_RE.test(word) ? 2 : 1; continue; }
    if (REDIRECT_RE.test(word)) { i = skipRedirect(words, i); continue; }
    if (SHELL_SET_OPTION.has(word)) { i += 2; continue; }
    if (word === "--") return readsStdin || i + 1 >= words.length;
    if (SHELL_FLAGS_RE.test(word)) {
      if (word.includes("s")) readsStdin = true;
      i += 1;
      continue;
    }
    return readsStdin;
  }
  return readsStdin || !heredoc;
}

// The replace string an xargs option sets, or "" when it sets none.
function xargsReplaceString(words) {
  for (let k = 0; k < words.length; k += 1) {
    const word = words[k];
    if (word === "-i" || word === "--replace") return DEFAULT_REPLACE;
    if (word.startsWith("--replace=")) return word.slice("--replace=".length) || DEFAULT_REPLACE;
    if (/^-i./.test(word)) return word.slice(2);
    const cluster = word.match(/^-[^-]*I(.*)$/);
    if (cluster) return cluster[1] || words[k + 1] || "";
  }
  return "";
}

// "literal", "dynamic" or "input" for one command's words (see programPositions).
function segmentPositions(words) {
  let i = 0;
  let afterXargs = false;
  let replace = "";
  let wrappedAfterXargs = false;
  for (;;) {
    while (i < words.length) {
      const word = words[i];
      if (ASSIGNMENT_RE.test(word)) {
        // `X=a\ b` is one assignment: the next split word is not the program.
        if (word.endsWith("\\")) return "dynamic";
        i += 1;
      } else if (SHELL_CONTROL_WORDS.has(word.toLowerCase())) {
        // A case subject and its patterns are not programs.
        if (word.toLowerCase() === "case") return "literal";
        i += 1;
      } else if (REDIRECT_RE.test(word)) {
        i = skipRedirect(words, i);
      } else {
        break;
      }
    }
    if (i >= words.length) return wrappedAfterXargs ? "input" : "literal";
    const word = words[i];
    const name = commandBaseName(word);
    const spec = PROGRAM_WRAPPERS.get(name);
    if (!spec) {
      if (!LITERAL_PROGRAM_RE.test(word)) return afterXargs ? "input" : "dynamic";
      if (NESTED_SHELL_NAMES.has(name) && shellReadsInput(words, i + 1)) return "dynamic";
      return "literal";
    }
    if (name === "command" && LOOKUP_ONLY_RE.test(words[i + 1] ?? "")) return "literal";
    if (afterXargs) wrappedAfterXargs = true;
    const end = skipWrapperArgs(words, i + 1, spec);
    if (end === SPLITS_STRING) return "dynamic";
    const upTo = end < 0 ? words.length : end + 1;
    if (INPUT_RUNNERS.has(name)) {
      afterXargs = true;
      replace = xargsReplaceString(words.slice(i + 1, upTo - 1));
    } else if (replace && words.slice(i, upTo).some((w) => w.includes(replace))) {
      // The wrapper's options or the program it runs come from xargs' input.
      return "input";
    }
    if (end === RUNS_COMMAND_STRING) return "literal";
    i = end;
  }
}

// How the program in each command position is known. "literal": every one is
// written out, so the shell cannot assemble git or gh at run time. "dynamic":
// one is expanded at run time, or a shell reads its commands from input.
// "input": a wrapper after xargs runs a program built from xargs' input, which
// no parse of the command can see. Keywords and redirections pass to the next
// word; wrappers pass, past their own options, to the program they run.
export function programPositions(command) {
  const substitutions = [];
  const text = command
    .replace(ESCAPED_BACKSLASH_RE, "")
    .replace(ESCAPED_BACKTICK_RE, "")
    .replace(BRACE_PAIR_RE, ` ${DEFAULT_REPLACE} `);
  const outer = text.replace(BACKTICK_RE, (_, inner) => {
    substitutions.push(inner);
    return " sub ";
  });
  let result = "literal";
  for (const part of [outer, ...substitutions]) {
    for (const segment of part.split(SEGMENT_SPLIT_RE)) {
      const state = segmentPositions(segment.trim().split(/\s+/).filter(Boolean));
      if (state === "input") return "input";
      if (state === "dynamic") result = "dynamic";
    }
  }
  return result;
}
