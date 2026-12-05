// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Configures local git core.hooksPath to use .claude/hooks/githooks and links .agents/skills.
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { linkAgentSkills } from "../../scripts/dev/agent-context.mjs";
import { gitOptionalLine, printableText, resolveRepoRoot } from "./security-audit-git.mjs";

export const REPO_GITHOOKS_REL = ".claude/hooks/githooks";

export function installGitHooks({ cwd = process.cwd(), unset = false, hooksPath } = {}) {
  const gitDir = gitOptionalLine(["rev-parse", "--git-dir"], cwd);
  if (!gitDir) throw new Error(`GRDR-HOOK-0001 "${printableText(cwd, 80)}" is not a git repository`);
  const rootDir = resolveRepoRoot(cwd);

  if (unset) {
    try {
      execFileSync("git", ["config", "--local", "--unset", "core.hooksPath"], { cwd: rootDir, stdio: "ignore" });
    } catch {}
    return { rootDir, configuredPath: undefined, unset: true };
  }

  const targetPath = hooksPath ? resolve(cwd, hooksPath) : resolve(rootDir, REPO_GITHOOKS_REL);
  if (!existsSync(targetPath)) {
    throw new Error(`GRDR-HOOK-0001 hooks directory not found at "${printableText(targetPath, 80)}"`);
  }
  for (const name of readdirSync(targetPath)) {
    if (name === "package.json") continue;
    try {
      chmodSync(resolve(targetPath, name), 0o755);
    } catch {}
  }
  const configValue = hooksPath ? targetPath.replace(/\\/g, "/") : REPO_GITHOOKS_REL;
  execFileSync("git", ["config", "--local", "core.hooksPath", configValue], { cwd: rootDir, stdio: "ignore" });
  let skillsLink;
  try {
    skillsLink = linkAgentSkills(rootDir);
  } catch (error) {
    skillsLink = `not linked: ${printableText(error?.message ?? String(error), 120)}`;
  }
  return { rootDir, configuredPath: configValue, unset: false, skillsLink };
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  try {
    const argv = process.argv.slice(2);
    const getFlag = (name) => {
      const idx = argv.indexOf(name);
      return idx !== -1 && idx + 1 < argv.length ? argv[idx + 1] : undefined;
    };
    const cwd = getFlag("--cwd") ?? getFlag("--repo") ?? process.cwd();
    const hooksPath = getFlag("--hooks-path");
    const unset = argv.includes("--unset");
    if (argv.includes("--print")) {
      const current = gitOptionalLine(["config", "--local", "--get", "core.hooksPath"], cwd);
      console.log(current || "(unset)");
      process.exit(0);
    }
    const res = installGitHooks({ cwd, unset, hooksPath });
    console.log(
      res.unset
        ? `Unset core.hooksPath in ${res.rootDir}`
        : `Configured core.hooksPath=${res.configuredPath} in ${res.rootDir}; .agents/skills ${res.skillsLink}`,
    );
  } catch (error) {
    process.stderr.write(`install-githooks failed: ${printableText(error?.message ?? String(error), 160)}\n`);
    process.exit(2);
  }
}
