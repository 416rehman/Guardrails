// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { evaluateShellPayload } from "./pre-tool-use.mjs";
import { reconsiderReviewApproach, recordReviewRound } from "./review-check.mjs";

const HOOK = join(dirname(fileURLToPath(import.meta.url)), "pre-tool-use.mjs");
const shell = (command) => ({ hook_event_name: "PreToolUse", tool_name: "Bash", cwd: process.cwd(), tool_input: { command } });

test("allows harmless commands", () => {
  assert.deepEqual(evaluateShellPayload(shell("ls -la")).findings, []);
  assert.deepEqual(evaluateShellPayload(shell("echo $HOME")).findings, []);
});

test("refuses git spelled at run time and long commit subjects", () => {
  assert.notEqual(evaluateShellPayload({ ...shell('&("gi" + "t") push'), tool_name: "PowerShell" }).findings.length, 0);
  const long = `git commit -m "fix(hooks): ${"x".repeat(80)}"`;
  assert.ok(evaluateShellPayload(shell(long)).findings.some((f) => /max 72/.test(f)));
});

test("refuses git or gh assembled from shell variables", () => {
  for (const command of [
    "a=gi; b=t; $a$b push origin HEAD:master",
    "a=gi; b=t; $a$b commit --no-verify -m x",
    "a=g; b=h; $a$b pr merge 5 --admin",
    'p=gi; "${p}t" push origin HEAD:master',
    "env X=1 $p push origin HEAD:master",
    "echo push | xargs -I% $p %",
    "$(printf gi)t push origin HEAD:master",
    "a=gi; b=t; timeout 5 $a$b push origin HEAD:main",
    "a=gi; b=t; nice -n 5 $a$b commit --no-verify -m x",
    "a=g; b=h; sudo -u root $a$b pr merge 5 --admin",
    "echo push | xargs -n 1 $p",
    "a=gi; b=t; env -u X $a$b push origin HEAD:main",
    "X=gi; stdbuf -o L ${X}t push origin HEAD:main",
    "X=gi; time -p ${X}t push origin HEAD:main",
    "a=gi; b=t; setsid $a$b push origin HEAD:main",
    "a=gi; b=t; ionice -c 3 $a$b push origin HEAD:main",
    "a=gi; b=t; taskset 0x1 $a$b push origin HEAD:main",
    "a=gi; b=t; flock /tmp/l $a$b push origin HEAD:main",
    "a=gi; b=t; coproc $a$b push origin HEAD:main",
    "a=gi; b=t; echo `$a$b push origin HEAD:main`",
    "a=gi; b=t; X=a\\ b $a$b push origin HEAD:main",
    'a=gi; b=t; eval "$a$b push origin HEAD:main"',
    "printf '%s%s push origin HEAD:main' gi t | xargs env",
    "echo gi | xargs -I% env %t push origin HEAD:main",
    'a=gi; b=t; xargs env <<< "$a$b push origin HEAD:main"',
    "a=gi; b=t; timeout -- 5 $a$b push origin HEAD:main",
    "a=gi; b=t; flock -- /tmp/l $a$b push origin HEAD:main",
    "{g..g}it push origin HEAD:main",
    "{g..g}h pr merge 5 --admin",
    "printf 'g%st push origin HEAD:main' i | bash",
    "X=i; printf \"g${X}t push origin HEAD:main\" | timeout 5 bash -s",
    "printf '%s%s' gi t | xargs -IX env X push origin HEAD:main",
    "printf '%s%s push' gi t | /usr/bin/xargs env",
    "a=gi; b=t; env -S \"$a$b push origin HEAD:main\"",
    "printf '%s%s' gi t | xargs -I{} env {} push origin HEAD:main",
    "printf gi | xargs -I {} timeout 60 {}t push origin HEAD:main",
    "a=gi; b=t; echo \\\\`$a$b push origin HEAD:main`",
    "printf 'g%st push origin HEAD:main' i | bash -s x",
    "printf 'g%st push origin HEAD:main' i | bash -o pipefail",
    "a=gi; b=t; bash <<< \"$a$b push origin HEAD:main\"",
    "g{i..i}t push origin HEAD:main",
    "a=gi; b=t; eval \" $a$b push origin HEAD:main\"",
    "a=gi; b=t; eval -- \"$a$b push origin HEAD:main\"",
  ]) {
    assert.notEqual(evaluateShellPayload(shell(command)).findings.length, 0, command);
  }
  const ps = (command) => ({ ...shell(command), tool_name: "PowerShell" });
  const startProcess = "sv a gi; sv b t; Start-Process -FilePath \"$a$b\" -ArgumentList 'push','origin','HEAD:main' -NoNewWindow -Wait";
  for (const command of [startProcess, "sv a gi; sv b t; Start-Process -Wait -NoNewWindow -FilePath \"$a$b\" -ArgumentList 'push','origin','HEAD:main'", "sv a gi; sv b t; start -File \"$a$b\" -ArgumentList 'push'"]) {
    assert.notEqual(evaluateShellPayload(ps(command)).findings.length, 0, command);
  }
  for (const command of ["Start-Process -FilePath node -ArgumentList 'x.mjs' -WorkingDirectory (Get-Location) -Wait", "Start-Process notepad $env:TEMP\\a.txt"]) {
    assert.deepEqual(evaluateShellPayload(ps(command)).findings, [], command);
  }
});

test("allows variables in arguments of literal programs", () => {
  for (const command of [
    "S=/tmp/x; ls $S; cat $S/log | tail -n 3",
    "timeout 600 cargo test -p grdr-daemon",
    'for d in crates/*/; do cd "$d" && cargo check; cd -; done',
    'for f in scripts/*.sh; do bash -n "$f"; done',
    'while read -r f; do printf \'%s\\n\' "$f"; done < list.txt',
    'if cd "$WT"; then cargo test; fi',
    'for f in $(ls); do echo "$f"; done',
    'if ! printf \'%s\' "$X" | grep -q y; then echo n; fi',
    'timeout 600 bash scripts/dev/run.sh "$ARG"',
    "env RUST_LOG=$LVL cargo test -p grdr-daemon",
    "F=$(mktemp); timeout 30 curl -s http://localhost:3000 -o $F",
    'OUT=$(mktemp -d); nice cargo build --target-dir "$OUT"',
    "TMP=$(mktemp -d); env HOME=$TMP timeout 60 node scripts/dev/x.mjs",
    "F=$(mktemp); sudo -u postgres psql -c 'select 1'",
    'if [ -d "$D" ]; then cd "$D"; fi',
    "X=$(mktemp -d); cargo test \\\n  -p grdr-daemon --target-dir \"$X\"",
    "X=$(pwd); grep -rn \"foo\\ bar\" \"$X\"",
    "X=$(pwd); ls My\\ Documents",
    "X=$(uname); case $X in Linux) echo l;; Darwin) echo d;; esac",
    "flock -x /tmp/l -c \"cargo test -p x\"; D=$(pwd)",
    "D=$(pwd); script -qc \"cargo test\" /dev/null",
    "T=$(mktemp); echo \"use `x`\" > \"$T\"",
    "C=$(docker ps -q | head -1); docker exec \"$C\" ls /app",
    "export PATH=\"$HOME/.cargo/bin:$PATH\"; source \"$HOME/.cargo/env\"",
    "printf '%s\n' cargo rustc node | xargs -n1 command -v",
    "ls | xargs -r sudo kill -9",
    "find . -name '*.log' | xargs -I % nice gzip %",
    "cat urls.txt | xargs -I@ timeout 10 curl -sS @",
    "find . -name '*.go' | xargs -i timeout 10 gofmt -l {}",
    "find . -name '*.py' | xargs --replace=F timeout 10 python -m py_compile F",
    "X=$(pwd); bash <<'EOF'\ncargo test\nEOF",
    "D=$(pwd); sudo bash <<'EOF'\napt-get update\nEOF",
    "for i in {1..10}; do curl -s localhost:8080/health; sleep 1; done",
  ]) {
    assert.deepEqual(evaluateShellPayload(shell(command)).findings, [], command);
  }
});

test("fails closed on malformed payloads", () => {
  assert.equal(evaluateShellPayload({ tool_name: "Bash", tool_input: {} }).findings.length, 1);
  const r = spawnSync(process.execPath, [HOOK], { input: "not json", encoding: "utf8" });
  assert.equal(r.status, 2);
});

test("runs as one process with exit 2 on findings", () => {
  const r = spawnSync(process.execPath, [HOOK], { input: JSON.stringify(shell('"g""it" push origin HEAD:master')), encoding: "utf8" });
  assert.equal(r.status, 2);
  const ok = spawnSync(process.execPath, [HOOK], { input: JSON.stringify(shell("ls")), encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stderr);
});

test("blocks git commit, git push, and gh pr ready after 3 failed review rounds until reconsider is recorded", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "grdr-ptu-review-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args) => spawnSync("git", args, { cwd: dir, encoding: "utf8" });
  git("init", "-b", "main");
  git("config", "user.name", "Test");
  git("config", "user.email", "test@example.com");
  writeFileSync(join(dir, "README.md"), "# Test\n", "utf8");
  git("add", ".");
  git("commit", "-m", "chore: init");
  git("switch", "-c", "feat/review-gate");
  writeFileSync(join(dir, "a.rs"), "pub fn a() {}\n", "utf8");
  git("add", ".");
  git("commit", "-m", "feat: a");

  recordReviewRound({ cwd: dir, verdict: "fail", blocking: 1 });
  recordReviewRound({ cwd: dir, verdict: "fail", blocking: 1 });
  recordReviewRound({ cwd: dir, verdict: "fail", blocking: 1 });

  for (const cmd of ['git commit -m "fix: r4"', "git push origin feat/review-gate", "gh pr ready 99"]) {
    const blocked = evaluateShellPayload({ ...shell(cmd), cwd: dir });
    assert.ok(blocked.findings.some((f) => f.includes("3/3 failed review rounds")), `expected block for ${cmd}`);
  }
  assert.deepEqual(
    evaluateShellPayload({
      ...shell('node .claude/hooks/review-check.mjs --reconsider --reason "state enum"'),
      cwd: dir,
    }).findings,
    [],
  );
  reconsiderReviewApproach({ cwd: dir, reason: "state enum" });
  assert.deepEqual(evaluateShellPayload({ ...shell("git push origin feat/review-gate"), cwd: dir }).findings, []);
});
