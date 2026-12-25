// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Loaded with `node --import` by ci-plan.test.mjs: Node's own resolver then refuses every module
// that is not trust core, and the module loaders a file could reach around it. The tree is
// GRDR_TRUST_CORE_ROOT (the repository by default); GRDR_CLOSURE_REPORT names the file that
// receives, at exit, the trust-core files this process loaded.
import { realpathSync, writeFileSync } from "node:fs";
import module from "node:module";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { trustCoreMatcher } from "./trust-core-paths.mjs";

const REFUSED_BUILTINS = new Set(["node:vm", "node:module", "node:worker_threads"]);

if (typeof module.registerHooks !== "function") {
  throw new Error(`GRDR-DEV-0055 the import closure check needs Node >= 22.15 for module.registerHooks (running ${process.version})`);
}
const root = realpathSync(resolve(process.env.GRDR_TRUST_CORE_ROOT || fileURLToPath(new URL("../..", import.meta.url))));
const isTrustCore = trustCoreMatcher(root);
const loaded = new Set();

function refuse(specifier, context, target) {
  const parent = context.parentURL?.startsWith("file:") ? relative(root, fileURLToPath(context.parentURL)).split(sep).join("/") : "the entry";
  return new Error(`GRDR-DEV-0055 ${parent} loads ${JSON.stringify(specifier)} (${target}), which is not trust core`);
}

module.registerHooks({
  resolve(specifier, context, nextResolve) {
    const resolved = nextResolve(specifier, context);
    if (resolved.url.startsWith("node:")) {
      if (REFUSED_BUILTINS.has(resolved.url)) throw refuse(specifier, context, resolved.url);
      return resolved;
    }
    if (!resolved.url.startsWith("file:")) throw refuse(specifier, context, resolved.url);
    const rel = relative(root, fileURLToPath(resolved.url)).split(sep).join("/");
    if (rel.startsWith("../") || isAbsolute(rel) || !isTrustCore(rel)) throw refuse(specifier, context, rel);
    loaded.add(rel);
    return resolved;
  },
});

process.on("exit", () => {
  if (process.env.GRDR_CLOSURE_REPORT) writeFileSync(process.env.GRDR_CLOSURE_REPORT, JSON.stringify([...loaded]), "utf8");
});
