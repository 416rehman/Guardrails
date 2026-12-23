// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Enforces 5-layer workspace architecture, ARCH-006 sole crypto crate, error code registry,
// unsafe register consistency, trust-core privileged boundary, P11 plans-lint, the D-72
// Rust-only rule for native sources, ARCH-009 brand literals and ARCH-026 operator-no-content.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { posix, resolve } from "node:path";
import { pathToFileURL } from "node:url";

import { BRAND_ALLOW_FILE, BRAND_LITERALS_FILE, isScannedSource, loadBrandScan, validateBrandLiterals } from "./brand-literals.mjs";
import { validateTier0NoPort } from "./arch-tier0.mjs";
import { loadOperatorNoContentInputs, validateOperatorNoContent } from "./check-operator-no-content.mjs";
import { stripTestItems } from "./rust-scan.mjs";
import { parseSimpleToml } from "./toml-parse.mjs";
import { planUnsafeRegister, rewriteUnsafeRanges } from "./unsafe-register.mjs";

const ROOT = resolve(import.meta.dirname, "..");

const EXTENSION_ROOT = "platform/browser-ext/";
const EXTENSION_SOURCE = /^platform\/browser-ext\/(?:(?:src|scripts|mdm|tests)\/.+\.(?:ts|mjs)|wasm-core\/src\/.+\.rs)$/;

const UI_DECISION_TAG_ALLOWLIST = new Map([
  ["GRDR-DEC-ALLOW", new Set(["programs/grdr-server/src/store/surfaces_why.rs"])],
  ["GRDR-DEC-DEFER", new Set(["programs/grdr-server/src/store/surfaces_why.rs"])],
  [
    "GRDR-DEC-DENY",
    new Set([
      "crates/grdr-messages/src/lib.rs",
      "crates/grdr-ui-model/src/demo.rs",
      "desktop/grdr-desktop/src/screens/why_card.rs",
      "programs/grdr-server/src/store/surfaces_why.rs",
    ]),
  ],
  ["GRDR-DEC-MODIFY", new Set(["programs/grdr-server/src/store/surfaces_why.rs"])],
  [
    "GRDR-DEC-STEPUP",
    new Set([
      "crates/grdr-messages/src/lib.rs",
      "programs/grdr-server/src/store/surfaces_why.rs",
    ]),
  ],
  ["GRDR-UPDATER-NNNN", new Set(["programs/grdr-updater/src/error.rs"])],
]);

const NATIVE_SOURCE_EXTENSIONS = new Set([".c", ".h", ".cc", ".cpp", ".hpp", ".m", ".mm"]);
// Headers generated from Rust crates by `GRDR_WRITE_ABI=1`, each beside its `.abi.json`.
const GENERATED_ABI_DIR = "contracts/abi";
const ALLOWED_PLAN_BOOL_KEYS = new Set(["shown_by_default"]);
const FORBIDDEN_PLAN_KEY_PREFIXES = ["enable_", "disable_", "feature_", "allow_", "has_", "use_", "unlock_"];
const PRIVILEGED_FORBIDDEN_PARSERS = new Set([
  "cedar-policy",
  "yara-x",
  "rsigma",
  "rsigma-parser",
  "rsigma-eval",
  "grdr-llm-proto",
  "grdr-mcp-proto",
]);

function buildLayerIndex(archCfg) {
  const pkgToLayer = new Map();
  for (const [layerKey, names] of Object.entries(archCfg.layers || {})) {
    for (const name of names) {
      if (pkgToLayer.has(name)) {
        throw new Error(`Duplicate crate ${name} in architecture.toml [layers]`);
      }
      pkgToLayer.set(name, layerKey === "tool" ? "tool" : Number.parseInt(layerKey, 10));
    }
  }
  const sameLayer = new Map();
  for (const [pkg, allowed] of Object.entries(archCfg.same_layer_edges || {})) {
    sameLayer.set(pkg, new Set(allowed));
  }
  return { pkgToLayer, sameLayer };
}

export function validateArchitectureGraph(packages, archCfg, trustCoreText) {
  const errors = [];
  const { pkgToLayer, sameLayer } = buildLayerIndex(archCfg);
  const pkgNames = new Set(packages.map((p) => p.name));
  for (const declared of pkgToLayer.keys()) {
    if (!pkgNames.has(declared)) {
      errors.push(`ARCH-CFG-0001: architecture.toml lists unknown package ${declared}`);
    }
  }

  const soleCrypto = archCfg.crypto_boundary?.sole_crypto_crate || "grdr-crypto";
  const restrictedCrypto = new Set(archCfg.crypto_boundary?.restricted_crates || ["sha2"]);
  const trustCoreLines = trustCoreText
    .split(/\r?\n/)
    .map((l) => l.trim().toLowerCase())
    .filter((l) => l && !l.startsWith("#"));

  for (const pkg of packages) {
    const metaLayer = pkg.metadata?.grdr?.layer;
    const expectedLayer = pkgToLayer.get(pkg.name);
    if (expectedLayer === undefined) {
      errors.push(`ARCH-001: workspace package ${pkg.name} is missing from contracts/architecture.toml [layers]`);
      continue;
    }
    if (metaLayer !== expectedLayer) {
      errors.push(
        `ARCH-001: ${pkg.name} [package.metadata.grdr].layer=${String(metaLayer)} disagrees with architecture.toml (${String(expectedLayer)})`,
      );
    }

    const normalDeps = (pkg.dependencies || []).filter((d) => !d.kind || d.kind === "normal");
    for (const dep of pkg.dependencies || []) {
      if (restrictedCrypto.has(dep.name) && pkg.name !== soleCrypto) {
        errors.push(
          `ARCH-006: ${pkg.name} directly depends on cryptography crate ${dep.name} (${dep.kind || "normal"}); only ${soleCrypto} may link cryptography`,
        );
      }
    }

    for (const dep of normalDeps) {
      const depLayer = pkgToLayer.get(dep.name);
      if (depLayer === undefined) continue;
      if (expectedLayer !== "tool" && depLayer === "tool") {
        errors.push(`ARCH-001: non-tool crate ${pkg.name} (layer ${expectedLayer}) depends normally on tool crate ${dep.name}`);
        continue;
      }
      if (expectedLayer === "tool") continue;

      if (depLayer > expectedLayer) {
        errors.push(`ARCH-001: ${pkg.name} (layer ${expectedLayer}) depends upward on ${dep.name} (layer ${depLayer})`);
      } else if (depLayer === expectedLayer) {
        const allowed = sameLayer.get(pkg.name);
        if (!allowed || !allowed.has(dep.name)) {
          const code = expectedLayer === 3 ? "ARCH-002" : "ARCH-001";
          errors.push(`${code}: unlisted same-layer dependency ${pkg.name} -> ${dep.name} at layer ${expectedLayer}`);
        }
      }
    }

    if (pkg.metadata?.grdr?.privilege === "privileged") {
      const dirRoot = expectedLayer === 4 ? "programs" : "crates";
      const expectedPrefix = `${dirRoot}/${pkg.name.toLowerCase()}/**`;
      if (!trustCoreLines.includes(expectedPrefix)) {
        errors.push(`ARCH-004: privileged package ${pkg.name} is not covered by ${expectedPrefix} in security/trust-core.paths`);
      }
      for (const dep of normalDeps) {
        if (PRIVILEGED_FORBIDDEN_PARSERS.has(dep.name)) {
          errors.push(`ARCH-004: privileged package ${pkg.name} directly links disallowed parser ${dep.name}`);
        }
      }
    }
  }
  return errors;
}

function matchesForbiddenKitPattern(name, pattern) {
  if (typeof pattern !== "string" || !pattern) return false;
  if (pattern.endsWith("*")) {
    return name.startsWith(pattern.slice(0, -1));
  }
  return name === pattern;
}

function loadKitTreeGraph(root) {
  const output = execFileSync(
    "cargo",
    ["tree", "--locked", "-p", root, "-e", "normal,build", "--target", "all", "--all-features", "--prefix", "depth", "--format", "{p}"],
    { cwd: ROOT, encoding: "utf8", maxBuffer: 32 * 1024 * 1024 },
  );
  const pkgMap = new Map();
  const depsById = new Map();
  const stack = [];
  for (const rawLine of output.split(/\r?\n/)) {
    const m = /^(\d+)([A-Za-z0-9_-]+)\s+v/.exec(rawLine.trim());
    if (!m) continue;
    const depth = Number(m[1]);
    const name = m[2];
    if (!pkgMap.has(name)) {
      pkgMap.set(name, { id: name, name });
      depsById.set(name, new Set());
    }
    stack.length = depth;
    if (depth > 0 && stack[depth - 1]) {
      depsById.get(stack[depth - 1]).add(name);
    }
    stack[depth] = name;
  }
  const resolveNodes = [...depsById.entries()].map(([id, set]) => ({
    id,
    deps: [...set].map((pkg) => ({ pkg, dep_kinds: [{ kind: null }] })),
  }));
  return { packages: [...pkgMap.values()], resolveNodes };
}

export function validateKitClosure(packages, archCfg, resolveNodes = null) {
  const errors = [];
  const kitCfg = archCfg?.kit;
  const roots = Array.isArray(kitCfg?.roots) ? kitCfg.roots : [];
  const forbidden = Array.isArray(kitCfg?.forbidden) ? kitCfg.forbidden : [];
  if (roots.length === 0) {
    errors.push("ARCH-KIT-0002: contracts/architecture.toml [kit] must define non-empty roots");
    return errors;
  }

  const pkgByName = new Map(packages.map((p) => [p.name, p]));
  const pkgById = new Map(packages.filter((p) => p.id).map((p) => [p.id, p]));
  const nodeById = resolveNodes ? new Map(resolveNodes.map((n) => [n.id, n])) : null;
  const neighborsOf = (nodeKey) => {
    if (nodeById) {
      const node = nodeById.get(nodeKey);
      if (!node) return [];
      const out = [];
      for (const dep of node.deps || []) {
        const kinds = Array.isArray(dep.dep_kinds) ? dep.dep_kinds : [];
        const active =
          kinds.length === 0 || kinds.some((dk) => !dk.kind || dk.kind === "normal" || dk.kind === "build");
        if (!active) continue;
        const depPkg = pkgById.get(dep.pkg);
        if (depPkg) out.push({ key: depPkg.id, name: depPkg.name });
      }
      return out;
    }
    const pkg = pkgByName.get(nodeKey);
    if (!pkg) return [];
    return (pkg.dependencies || [])
      .filter((d) => !d.kind || d.kind === "normal" || d.kind === "build")
      .map((d) => ({ key: d.name, name: d.name }));
  };

  for (const root of roots) {
    const rootPkg = pkgByName.get(root);
    if (!rootPkg) {
      errors.push(`ARCH-KIT-0002: [kit].roots references unknown workspace package ${root}`);
      continue;
    }
    if (forbidden.some((pat) => matchesForbiddenKitPattern(root, pat))) {
      errors.push(`ARCH-KIT-0001: kit root ${root} is itself listed in [kit].forbidden via ${root}`);
      continue;
    }

    const startKey = nodeById ? rootPkg.id : root;
    const visited = new Set([startKey]);
    const queue = [{ key: startKey, path: [root] }];
    while (queue.length > 0) {
      const { key, path } = queue.shift();
      for (const dep of neighborsOf(key)) {
        const nextPath = [...path, dep.name];
        if (forbidden.some((pat) => matchesForbiddenKitPattern(dep.name, pat))) {
          errors.push(
            `ARCH-KIT-0001: kit root ${root} reaches forbidden crate ${dep.name} via ${nextPath.join(" -> ")}`,
          );
          continue;
        }
        if (!visited.has(dep.key)) {
          visited.add(dep.key);
          queue.push({ key: dep.key, path: nextPath });
        }
      }
    }
  }
  return errors;
}

export function validatePlansConfig(plansCfg) {
  const errors = [];
  const plans = plansCfg.plans || {};
  const planEntries = Object.entries(plans);
  if (planEntries.length === 0) {
    errors.push("P11-PLANS-0001: contracts/plans.toml defines no [plans.*] tables");
    return errors;
  }
  for (const [planName, cfg] of planEntries) {
    if (!cfg || typeof cfg !== "object") {
      errors.push(`P11-PLANS-0002: [plans.${planName}] must be a table`);
      continue;
    }
    for (const [key, val] of Object.entries(cfg)) {
      if (FORBIDDEN_PLAN_KEY_PREFIXES.some((prefix) => key.startsWith(prefix))) {
        errors.push(`P11-PLANS-0003: [plans.${planName}] contains forbidden feature-toggle key ${key}`);
      }
      if (typeof val === "boolean" && !ALLOWED_PLAN_BOOL_KEYS.has(key)) {
        errors.push(`P11-PLANS-0004: [plans.${planName}] contains disallowed boolean flag ${key}=${val}`);
      }
    }
    if (Object.hasOwn(cfg, "audit_retention_days") && cfg.audit_retention_days !== 0) {
      errors.push(`P11-PLANS-0005: [plans.${planName}].audit_retention_days must be 0 (audit logs are never truncated)`);
    }
  }
  return errors;
}

export function validateErrorCodes(sourceEntries, registryCfg) {
  const errors = [];
  const registryCodes = registryCfg.codes || {};
  const known = new Map();

  for (const [code, meta] of Object.entries(registryCodes)) {
    if (!/^GRDR-[A-Z0-9]+-\d{4}$/.test(code)) {
      errors.push(`ARCH-017: invalid error code format in registry.toml: ${code}`);
    }
    const owners = new Set([meta.owner, ...(Array.isArray(meta.shared_with) ? meta.shared_with : [])].filter(Boolean));
    known.set(code, owners);
  }

  for (const entry of sourceEntries) {
    const lines = stripTestItems(entry.content).prod.split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx];

      for (const m of line.matchAll(/\bGRDR-[A-Z0-9]+-\d{4}\b/g)) {
        const code = m[0];
        if (!known.has(code)) {
          errors.push(`ARCH-017: unregistered code ${code} in ${entry.file}:${idx + 1}`);
        } else if (entry.pkg && !known.get(code).has(entry.pkg)) {
          errors.push(
            `ARCH-017: code ${code} used in ${entry.pkg} (${entry.file}:${idx + 1}) without registration in owner/shared_with`,
          );
        }
      }

      for (const m of line.matchAll(/\bGRDR-[A-Z0-9]+-[A-Z]{2,}\b/g)) {
        const tag = m[0];
        const allowedFiles = UI_DECISION_TAG_ALLOWLIST.get(tag);
        if (!allowedFiles || !allowedFiles.has(entry.file)) {
          errors.push(`ARCH-017: non-numeric status/error code ${tag} forbidden in ${entry.file}:${idx + 1}`);
        }
      }
    }
  }

  const contentByFile = new Map(sourceEntries.map((entry) => [entry.file, entry.content]));
  for (const [code, meta] of Object.entries(registryCodes)) {
    const content = contentByFile.get(meta.file);
    if (typeof meta.file === "string" && meta.file.startsWith(EXTENSION_ROOT) && !content?.includes(code)) {
      errors.push(`ARCH-017: registered code ${code} is no longer emitted by ${meta.file}; retire it from registry.toml`);
    }
  }
  return errors;
}

export function validateSurfacesAndUnsafe(packages, surfacesCfg, unsafeCfg, sourceEntries) {
  const errors = [];
  const surfaceCrates = surfacesCfg.crates || {};
  for (const pkg of packages) {
    if (pkg.metadata?.grdr?.surface === "public" && !Object.hasOwn(surfaceCrates, pkg.name)) {
      errors.push(`ARCH-007: public crate ${pkg.name} is missing from contracts/surfaces.toml`);
    }
  }

  errors.push(...planUnsafeRegister(unsafeCfg.entry || [], sourceEntries).errors);
  return errors;
}

export function validateNativeSources(trackedFiles) {
  const tracked = new Set(trackedFiles);
  const errors = [];
  for (const file of trackedFiles) {
    const ext = posix.extname(file).toLowerCase();
    if (!NATIVE_SOURCE_EXTENSIONS.has(ext)) continue;
    const generatedAbiHeader =
      ext === ".h" &&
      posix.dirname(file) === GENERATED_ABI_DIR &&
      tracked.has(`${file.slice(0, -ext.length)}.abi.json`);
    if (!generatedAbiHeader) {
      errors.push(
        `ARCH-018: ${file} is a C, C++ or Objective-C source; native code is Rust only (D-72). Only headers generated into ${GENERATED_ABI_DIR}/ beside their .abi.json are allowed`,
      );
    }
  }
  return errors;
}

export function checkDesktopCryptoDeps(desktopPkg, restrictedCrypto) {
  const errors = [];
  for (const dep of desktopPkg?.dependencies || []) {
    if (restrictedCrypto.has(dep.name)) {
      errors.push(`ARCH-006: grdr-desktop cannot directly depend on cryptography crate ${dep.name}`);
    }
  }
  return errors;
}

function runNegativeSelfTests(archCfg, registryCfg, brandScan) {
  const brokenUpward = validateArchitectureGraph(
    [
      { name: "grdr-core", metadata: { grdr: { layer: 1, privilege: "none" } }, dependencies: [{ name: "grdr-blob", kind: null }] },
      { name: "grdr-blob", metadata: { grdr: { layer: 3, privilege: "none" } }, dependencies: [] },
    ],
    archCfg,
    "",
  );
  assert.ok(brokenUpward.some((e) => e.includes("ARCH-001")), "self-test must reject upward layer edge");

  const brokenSameLayer = validateArchitectureGraph(
    [
      { name: "grdr-agents", metadata: { grdr: { layer: 3, privilege: "none" } }, dependencies: [{ name: "grdr-blob", kind: null }] },
      { name: "grdr-blob", metadata: { grdr: { layer: 3, privilege: "none" } }, dependencies: [] },
    ],
    archCfg,
    "",
  );
  assert.ok(brokenSameLayer.some((e) => e.includes("ARCH-002")), "self-test must reject unlisted L3->L3 edge");

  const brokenPrivL3 = validateArchitectureGraph(
    [{ name: "grdr-export", metadata: { grdr: { layer: 3, privilege: "privileged" } }, dependencies: [] }],
    archCfg,
    "",
  );
  assert.ok(brokenPrivL3.some((e) => e.includes("ARCH-004")), "self-test must reject privileged L3 crate outside trust-core");

  const brokenCrypto = validateArchitectureGraph(
    [{ name: "grdr-agents", metadata: { grdr: { layer: 3, privilege: "none" } }, dependencies: [{ name: "sha2", kind: null }] }],
    archCfg,
    "",
  );
  assert.ok(brokenCrypto.some((e) => e.includes("ARCH-006")), "self-test must reject sha2 outside grdr-crypto");

  const brokenDesktopCrypto = checkDesktopCryptoDeps(
    { name: "grdr-desktop", dependencies: [{ name: "ed25519-dalek" }] },
    new Set(archCfg.crypto_boundary.restricted_crates),
  );
  assert.ok(brokenDesktopCrypto.some((e) => e.includes("ARCH-006")), "self-test must reject all restricted crypto crates in desktop");

  const brokenUnsafe = validateSurfacesAndUnsafe(
    [],
    { crates: {} },
    { entry: [{ file: "crates/grdr-ipc-os/src/windows_pipe.rs", symbol: "stale_nonexistent" }] },
    [{ file: "crates/grdr-ipc-os/src/lib.rs", pkg: "grdr-ipc-os", content: "unsafe fn rogue() {}" }],
  );
  assert.ok(brokenUnsafe.some((e) => e.includes("rogue")), "self-test must inspect grdr-ipc-os unsafe");
  assert.ok(brokenUnsafe.some((e) => e.includes("stale_nonexistent")), "self-test must reject stale unsafe-register entries");

  const brokenCodes = validateErrorCodes(
    [{ file: "crates/grdr-broker/src/lib.rs", pkg: "grdr-broker", content: 'let c = "GRDR-DEC-STEPUP"; let u = "GRDR-FAKE-9999";' }],
    registryCfg,
  );
  assert.ok(brokenCodes.some((e) => e.includes("GRDR-DEC-STEPUP")), "self-test must reject non-numeric GRDR-DEC-STEPUP");
  assert.ok(brokenCodes.some((e) => e.includes("GRDR-FAKE-9999")), "self-test must reject unregistered error code");

  const brokenExt = validateErrorCodes(
    [{ file: "platform/browser-ext/src/rogue.ts", pkg: "browser-ext", content: 'throw new Error("GRDR-EXT-9998 rogue");' }],
    {
      codes: {
        "GRDR-EXT-9997": { owner: "browser-ext", file: "platform/browser-ext/src/rogue.ts" },
      },
    },
  );
  assert.ok(brokenExt.some((e) => e.includes("unregistered code GRDR-EXT-9998")), "self-test must reject unregistered extension code");
  assert.ok(brokenExt.some((e) => e.includes("GRDR-EXT-9997") && e.includes("no longer emitted")), "self-test must reject retired extension code");

  const brokenPlans = validatePlansConfig({
    plans: { pro: { enable_sso: true, audit_retention_days: 30 } },
  });
  assert.ok(brokenPlans.some((e) => e.includes("P11-PLANS-0003")), "self-test must reject plan feature toggle");
  assert.ok(brokenPlans.some((e) => e.includes("P11-PLANS-0005")), "self-test must reject audit truncation");

  const brokenNative = validateNativeSources(["platform/windows/rogue.c", "contracts/abi/orphan.h"]);
  assert.equal(brokenNative.length, 2, "self-test must reject C sources and headers without an ABI description");

  const planted = `pub const NAME: &str = "${brandScan.literals[0].value}";\n`;
  const brokenBrand = validateBrandLiterals([{ file: "programs/rogue/src/main.rs", content: planted }], brandScan);
  assert.ok(brokenBrand.some((e) => e.includes("ARCH-009")), "self-test must reject a planted brand literal");

  const brokenKitTransitive = validateKitClosure(
    [
      { name: "grdr-kit", dependencies: [{ name: "grdr-discover", kind: null }] },
      { name: "grdr-discover", dependencies: [{ name: "grdr-core", kind: null }] },
      { name: "grdr-core", dependencies: [] },
    ],
    archCfg,
  );
  assert.ok(
    brokenKitTransitive.some((e) => e.includes("ARCH-KIT-0001") && e.includes("grdr-kit -> grdr-discover -> grdr-core")),
    "self-test must reject transitive [kit] forbidden dependency with full path",
  );

  const brokenKitGlob = validateKitClosure(
    [
      { name: "grdr-kit", dependencies: [{ name: "grdr-bus-nats", kind: null }] },
      { name: "grdr-bus-nats", dependencies: [] },
    ],
    archCfg,
  );
  assert.ok(
    brokenKitGlob.some((e) => e.includes("ARCH-KIT-0001") && e.includes("grdr-kit -> grdr-bus-nats")),
    "self-test must reject prefix glob match in [kit].forbidden",
  );

  const brokenKitExternal = validateKitClosure(
    [
      { id: "id-kit", name: "grdr-kit" },
      { id: "id-schema", name: "grdr-schema" },
      { id: "id-cedar", name: "cedar-policy" },
    ],
    archCfg,
    [
      { id: "id-kit", deps: [{ pkg: "id-schema", dep_kinds: [{ kind: null }] }] },
      { id: "id-schema", deps: [{ pkg: "id-cedar", dep_kinds: [{ kind: null }] }] },
      { id: "id-cedar", deps: [] },
    ],
  );
  assert.ok(
    brokenKitExternal.some((e) => e.includes("ARCH-KIT-0001") && e.includes("grdr-kit -> grdr-schema -> cedar-policy")),
    "self-test must reject transitive external forbidden crate via resolve graph",
  );

  const brokenKitBuildDep = validateKitClosure(
    [
      { id: "id-kit", name: "grdr-kit" },
      { id: "id-core", name: "cedar-policy-core" },
    ],
    archCfg,
    [
      { id: "id-kit", deps: [{ pkg: "id-core", dep_kinds: [{ kind: "build" }] }] },
      { id: "id-core", deps: [] },
    ],
  );
  assert.ok(
    brokenKitBuildDep.some((e) => e.includes("ARCH-KIT-0001") && e.includes("cedar-policy-core")),
    "self-test must reject forbidden build dependency via resolve graph",
  );

  const brokenTier0 = validateTier0NoPort(
    { forbidden: ["grdr_lake"], handler: [{ file: "programs/rogue/src/decide.rs", name: "decide" }] },
    [{ file: "programs/rogue/src/decide.rs", content: "fn decide() {\n    grdr_lake::open();\n}\n" }],
  );
  assert.ok(brokenTier0.some((e) => e.includes("ARCH-014")), "self-test must reject a tier 0 handler that names a port");
}

function loadExtensionSources() {
  const files = execFileSync("git", ["ls-files", "platform/browser-ext/"], { cwd: ROOT, encoding: "utf8" })
    .trim()
    .split(/[\r\n]+/)
    .filter((f) => EXTENSION_SOURCE.test(f) && !f.endsWith(".d.ts"));
  return files.map((file) => ({ file, pkg: "browser-ext", content: readFileSync(resolve(ROOT, file), "utf8") }));
}

function loadRepoSources() {
  const files = execFileSync("git", ["ls-files", "crates/", "programs/", "desktop/", "platform/windows/"], {
    cwd: ROOT,
    encoding: "utf8",
  })
    .trim()
    .split(/\r?\n/)
    .filter((f) => f && f.endsWith(".rs") && !f.includes("/tests/"));
  return files.map((file) => {
    const parts = file.split("/");
    const pkg = parts[0] === "platform" ? parts[2] : parts[1];
    return { file, pkg, content: readFileSync(resolve(ROOT, file), "utf8") };
  });
}

function main() {
  const archCfg = parseSimpleToml(readFileSync(resolve(ROOT, "contracts/architecture.toml"), "utf8"));
  const plansCfg = parseSimpleToml(readFileSync(resolve(ROOT, "contracts/plans.toml"), "utf8"));
  const surfacesCfg = parseSimpleToml(readFileSync(resolve(ROOT, "contracts/surfaces.toml"), "utf8"));
  const registryCfg = parseSimpleToml(readFileSync(resolve(ROOT, "contracts/codes/registry.toml"), "utf8"));
  const unsafePath = resolve(ROOT, "security/unsafe-register.toml");
  const unsafeText = readFileSync(unsafePath, "utf8");
  const unsafeCfg = parseSimpleToml(unsafeText);
  const trustCoreText = readFileSync(resolve(ROOT, "security/trust-core.paths"), "utf8");

  const brandScan = loadBrandScan(
    JSON.parse(readFileSync(resolve(ROOT, BRAND_LITERALS_FILE), "utf8")),
    parseSimpleToml(readFileSync(resolve(ROOT, BRAND_ALLOW_FILE), "utf8")),
  );

  runNegativeSelfTests(archCfg, registryCfg, brandScan);
  if (process.argv.includes("--self-test")) {
    console.log("check-architecture self-tests: OK (20 assertions)");
    return;
  }

  if (process.argv.includes("--write-unsafe-ranges")) {
    const { expected } = planUnsafeRegister(unsafeCfg.entry || [], loadRepoSources());
    writeFileSync(unsafePath, rewriteUnsafeRanges(unsafeText, expected));
    console.log(`check-architecture: refreshed lines for ${expected.filter(Boolean).length} unsafe-register entries`);
    return;
  }

  const meta = JSON.parse(
    execFileSync("cargo", ["metadata", "--locked", "--no-deps", "--format-version", "1"], {
      cwd: ROOT,
      encoding: "utf8",
      maxBuffer: 32 * 1024 * 1024,
    }),
  );
  const wsSet = new Set(meta.workspace_members);
  const wsPackages = meta.packages.filter((p) => wsSet.has(p.id));
  const sources = loadRepoSources();
  const trackedFiles = execFileSync("git", ["ls-files"], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
    .split(/\r?\n/)
    .filter(Boolean);

  const kitErrors = [];
  for (const root of Array.isArray(archCfg.kit?.roots) ? archCfg.kit.roots : []) {
    if (!wsPackages.some((p) => p.name === root)) {
      kitErrors.push(`ARCH-KIT-0002: [kit].roots references unknown workspace package ${root}`);
      continue;
    }
    const { packages: treePkgs, resolveNodes } = loadKitTreeGraph(root);
    kitErrors.push(...validateKitClosure(treePkgs, { kit: { ...archCfg.kit, roots: [root] } }, resolveNodes));
  }
  const operatorInputs = loadOperatorNoContentInputs(ROOT, trackedFiles);
  const errors = [
    ...validateArchitectureGraph(wsPackages, archCfg, trustCoreText),
    ...kitErrors,
    ...validateOperatorNoContent(operatorInputs.protoFiles, operatorInputs.sourceFiles, archCfg.operator_no_content),
    ...validatePlansConfig(plansCfg),
    ...validateErrorCodes([...sources, ...loadExtensionSources()], registryCfg),
    ...validateSurfacesAndUnsafe(wsPackages, surfacesCfg, unsafeCfg, sources),
    ...validateNativeSources(trackedFiles),
    ...validateTier0NoPort(archCfg.tier0_no_port, sources, archCfg.server_target),
    ...validateBrandLiterals(
      trackedFiles
        .filter((file) => isScannedSource(file, brandScan))
        .map((file) => ({ file, content: readFileSync(resolve(ROOT, file), "utf8") })),
      brandScan,
    ),
  ];

  const desktopToml = resolve(ROOT, "desktop/grdr-desktop/Cargo.toml");
  if (existsSync(desktopToml)) {
    const desktopMeta = JSON.parse(
      execFileSync(
        "cargo",
        ["metadata", "--manifest-path", desktopToml, "--locked", "--no-deps", "--format-version", "1"],
        { cwd: ROOT, encoding: "utf8", maxBuffer: 16 * 1024 * 1024 },
      ),
    );
    const deskPkg = desktopMeta.packages.find((p) => p.name === "grdr-desktop");
    const restrictedCrypto = new Set(archCfg.crypto_boundary?.restricted_crates || ["sha2"]);
    errors.push(...checkDesktopCryptoDeps(deskPkg, restrictedCrypto));
  }

  if (errors.length > 0) {
    console.error("check-architecture FAILED:\n" + errors.map((e) => `  - ${e}`).join("\n"));
    process.exit(1);
  }
  console.log(
    `check-architecture PASS: ${wsPackages.length} workspace packages, ${Object.keys(registryCfg.codes || {}).length} registered codes, ${Object.keys(plansCfg.plans || {}).length} plans verified.`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main();
}
