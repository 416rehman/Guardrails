// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { dirname, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { assertSafeVersionId } from "../src/lib/contracts.mjs";
import {
  resolveDocsRuntimeConfig,
  resolveRepoRoot,
} from "../src/lib/repo-contracts.server.mjs";
import {
  collectDocsCorpus,
  emitStaticDocsArtifacts,
  promoteAndVerifyPrerenderedClient,
} from "./emit-static.mjs";

const docsRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function parseCliArgs(argv) {
  let command = "build";
  let version = "next";
  let includePseudoLocales = false;
  let customOutDir = null;
  let basePath;
  const positional = [];

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === "--") continue;
    if (token === "--pseudo-locales") {
      includePseudoLocales = true;
      continue;
    }
    if (token === "--outDir") {
      const next = argv[i + 1];
      if (!next) throw new Error("--outDir requires a value");
      customOutDir = next;
      i++;
      continue;
    }
    if (token.startsWith("--outDir=")) {
      customOutDir = token.slice("--outDir=".length);
      continue;
    }
    if (token === "--base-path") {
      const next = argv[i + 1];
      if (next === undefined) throw new Error("--base-path requires a value");
      basePath = next;
      i++;
      continue;
    }
    if (token.startsWith("--base-path=")) {
      basePath = token.slice("--base-path=".length);
      continue;
    }
    if (token === "--version") {
      const next = argv[i + 1];
      if (!next) throw new Error("--version requires a value");
      version = next;
      i++;
      continue;
    }
    if (token.startsWith("--version=")) {
      version = token.slice("--version=".length);
      continue;
    }
    positional.push(token);
  }

  if (positional[0] === "build" || positional[0] === "dev") {
    command = positional[0];
  } else if (positional.length > 0) {
    throw new Error(`Unknown docs CLI command: ${positional[0]}`);
  }

  return {
    command,
    version: assertSafeVersionId(version),
    includePseudoLocales,
    customOutDir,
    basePath,
  };
}

async function main() {
  const parsed = parseCliArgs(process.argv.slice(2));
  const repoRoot = resolveRepoRoot(docsRoot);
  const config = resolveDocsRuntimeConfig({
    repoRoot,
    version: parsed.version,
    includePseudoLocales: parsed.includePseudoLocales,
    basePath: parsed.basePath,
  });

  const stageDir = resolve(docsRoot, ".tanstack", `build-${parsed.version}`);
  const env = {
    ...process.env,
    GRDR_DOCS_VERSION: parsed.version,
    GRDR_DOCS_PSEUDO_LOCALES: parsed.includePseudoLocales ? "1" : "0",
    GRDR_DOCS_STAGE_DIR: stageDir,
  };
  if (parsed.basePath !== undefined) {
    env.GRDR_DOCS_BASE_PATH = config.basePath;
  }

  const viteBin = resolve(docsRoot, "node_modules", "vite", "bin", "vite.js");
  if (parsed.command === "dev") {
    const res = spawnSync(
      process.execPath,
      [viteBin, "--config", resolve(docsRoot, "vite.config.ts")],
      { cwd: docsRoot, env, stdio: "inherit" },
    );
    process.exit(res.status ?? 1);
  }

  const buildRes = spawnSync(
    process.execPath,
    [viteBin, "build", "--config", resolve(docsRoot, "vite.config.ts")],
    { cwd: docsRoot, env: { ...env, NODE_ENV: "production" }, stdio: "inherit" },
  );
  if (buildRes.status !== 0) {
    process.exit(buildRes.status ?? 1);
  }

  const contentDir = resolve(docsRoot, "content");
  const distRoot = parsed.customOutDir ? resolve(parsed.customOutDir) : resolve(docsRoot, "dist");
  const distVersionDir = resolve(distRoot, parsed.version);
  const stageClientDir = resolve(stageDir, "client");
  const { entries } = collectDocsCorpus(contentDir, config);

  promoteAndVerifyPrerenderedClient({
    stageClientDir,
    distVersionDir,
    entries,
    config,
  });

  await emitStaticDocsArtifacts({
    docsRoot,
    repoRoot,
    distRoot,
    distVersionDir,
    config,
  });

  console.log(
    `Built static documentation version "${parsed.version}" (${entries.length} localized routes) into ${distVersionDir}`,
  );
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
