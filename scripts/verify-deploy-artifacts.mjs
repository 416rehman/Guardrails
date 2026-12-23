// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Verifies Issue #87 deployment, packaging, Helm, Terraform, Compose, and config registries.

import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";

import { BRAND_LITERALS_FILE } from "./brand-literals.mjs";
import { parseSimpleToml } from "./toml-parse.mjs";
import {
  checkContainersAndCompose,
  checkImageBuildContext,
  checkKernelObjectHandoff,
} from "./verify-deploy-containers.mjs";
import { checkHelmCharts, checkReplicaSafety } from "./verify-deploy-helm.mjs";
import { checkPackagingUnits } from "./verify-deploy-packaging.mjs";

const ROOT = resolve(import.meta.dirname, "..");
const TEST_DIGEST = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const ZERO_DIGEST = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const VERIFIER_SCRIPTS = [
  "scripts/verify-deploy-artifacts.mjs",
  "scripts/verify-deploy-containers.mjs",
  "scripts/verify-deploy-helm.mjs",
  "scripts/verify-deploy-packaging.mjs",
];

const PLAN_PATHS = {
  buildOrder: "contracts/plan/build-order.toml",
  spikes: "contracts/plan/spikes.toml",
  preconditions: "contracts/plan/preconditions.toml",
  risks: "contracts/plan/risks.toml",
};

const REQUIRED_TOMLS = [
  "contracts/interface/brand/brand.toml",
  "contracts/limits.toml",
  "deploy/release/dist.toml",
  "contracts/support.toml",
  ...Object.values(PLAN_PATHS),
];

const BRAND = parseSimpleToml(readFileSync(join(ROOT, "contracts/interface/brand/brand.toml"), "utf8"));
const BRAND_PATHS = {
  domain: BRAND.identity.domain,
  productName: BRAND.identity.product_name,
  vendor: BRAND.display?.vendor ?? BRAND.identity.publisher,
  linuxRuntimeDir: BRAND.os_identity.linux_runtime_dir,
  macosBundleId: BRAND.os_identity.macos_bundle_id,
  macosDaemonPlist: `deploy/packaging/launchd/${BRAND.os_identity.macos_daemon_label}.plist`,
  macosAgentPlist: `deploy/packaging/launchd/${BRAND.os_identity.macos_agent_label}.plist`,
  macosServerPlist: `deploy/packaging/launchd/${BRAND.os_identity.macos_server_label}.plist`,
  macosMobileconfig: `deploy/packaging/macos-pkg/mobileconfig/${BRAND.os_identity.macos_bundle_id}.mobileconfig`,
  admxPath: `deploy/packaging/windows/${BRAND.identity.short_name.toLowerCase()}.admx`,
  admlPath: `deploy/packaging/windows/en-US/${BRAND.identity.short_name.toLowerCase()}.adml`,
};

const REQUIRED_FILES = [
  ...REQUIRED_TOMLS,
  ".dockerignore",
  "deploy/release/release-manifest.schema.json",
  "deploy/docker/Containerfile.server",
  "deploy/docker/Containerfile.node-sensor",
  "deploy/compose/embedded.yml",
  "deploy/compose/ha.yml",
  "deploy/helm/grdr-server/Chart.yaml",
  "deploy/helm/grdr-server/values.yaml",
  "deploy/helm/grdr-server/values.schema.json",
  "deploy/helm/grdr-server/templates/service-operator.yaml",
  "deploy/helm/grdr-server/templates/ingress-operator.yaml",
  "deploy/helm/grdr-node-sensor/Chart.yaml",
  "deploy/helm/grdr-node-sensor/values.yaml",
  "deploy/helm/grdr-node-sensor/values.schema.json",
  "deploy/packaging/install.toml",
  "deploy/packaging/systemd/sysusers.d/grdr.conf",
  "deploy/packaging/systemd/sysusers.d/grdr-server.conf",
  "deploy/packaging/systemd/grdr-daemon.service",
  "deploy/packaging/systemd/grdr-decide.socket",
  "deploy/packaging/systemd/grdr-local.socket",
  "deploy/packaging/systemd/grdr-server.service",
  "deploy/packaging/systemd/user/grdr-daemon.service",
  "deploy/packaging/homebrew/grdr.rb.in",
  BRAND_PATHS.macosDaemonPlist,
  BRAND_PATHS.macosAgentPlist,
  BRAND_PATHS.macosServerPlist,
  "deploy/packaging/windows/grdr-services.json",
  BRAND_PATHS.admxPath,
  BRAND_PATHS.admlPath,
  "deploy/packaging/deb/nfpm.yaml",
  "deploy/packaging/deb/scripts/postinstall.sh",
  "deploy/packaging/deb/scripts/preremove.sh",
  "deploy/packaging/deb/scripts/postrm.sh",
  "deploy/packaging/uninstall.toml",
  "deploy/packaging/rpm/nfpm.yaml",
  "deploy/packaging/rpm/scripts/postinstall.sh",
  "deploy/packaging/rpm/scripts/preremove.sh",
  "deploy/packaging/macos-pkg/distribution.xml",
  "deploy/packaging/macos-pkg/entitlements/grdr.entitlements.plist",
  BRAND_PATHS.macosMobileconfig,
  "deploy/packaging/macos-pkg/scripts/preinstall",
  "deploy/packaging/macos-pkg/scripts/postinstall",
  "deploy/packaging/wix/Package.wxs",
  "deploy/packaging/wix/Package.wixproj",
  "platform/macos/ContainerApp/GuardrailsADR.entitlements",
  "platform/macos/NetworkExtension/NetworkExtension.entitlements",
  "platform/macos/EndpointSecurityExtension/EndpointSecurity.entitlements",
];

const SECRET_PATTERNS = [
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
  /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
];

function walkFiles(dir) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out;
}

function readRel(rel, renderedDir = null) {
  if (renderedDir && isRenderedRoot(rel)) {
    const candidate = join(renderedDir, rel);
    if (existsSync(candidate)) return readFileSync(candidate, "utf8");
  }
  return readFileSync(join(ROOT, rel), "utf8");
}

function isRenderedRoot(rel) {
  return rel.startsWith("deploy/packaging/") || rel.startsWith("deploy/helm/");
}

function resolveRenderedDir() {
  const idx = process.argv.indexOf("--rendered-dir");
  if (idx >= 0 && process.argv[idx + 1]) {
    return { dir: resolve(process.argv[idx + 1]), cleanup: false };
  }
  const dir = mkdtempSync(join(tmpdir(), "grdr-rendered-"));
  try {
    execFileSync(
      "cargo",
      ["run", "--locked", "--quiet", "-p", "grdr-interface-gen", "--", "--render-packaging", dir],
      { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"] },
    );
    return { dir, cleanup: true };
  } catch (err) {
    rmSync(dir, { recursive: true, force: true });
    throw new Error(`failed rendering packaging templates: ${err.stderr?.toString() || err.message}`);
  }
}

function tryCommand(cmd, args, extraEnv = {}) {
  try {
    return execFileSync(cmd, args, {
      cwd: ROOT,
      encoding: "utf8",
      env: { ...process.env, ...extraEnv },
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    if (err.code === "ENOENT") return null;
    throw new Error(`${cmd} ${args.join(" ")} failed: ${err.stderr || err.message}`);
  }
}

function mustCommand(cmd, args, extraEnv = {}) {
  const out = tryCommand(cmd, args, extraEnv);
  if (out === null) {
    throw new Error(`required CLI "${cmd}" not found on PATH`);
  }
  return out;
}

function assertCommandFails(cmd, args, desc, errors, expectedError) {
  try {
    execFileSync(cmd, args, { cwd: ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    errors.push(`negative test failed (${desc}): expected failure but succeeded`);
  } catch (err) {
    if (err.code === "ENOENT") {
      errors.push(`required CLI "${cmd}" missing for ${desc}`);
    } else if (expectedError) {
      const stderr = err.stderr || "";
      const matched = expectedError instanceof RegExp ? expectedError.test(stderr) : stderr.includes(expectedError);
      if (!matched) {
        errors.push(`negative test failed (${desc}): ${stderr || err.message}`);
      }
    }
  }
}

function findPython() {
  for (const bin of ["python", "python3"]) {
    try {
      const out = execFileSync(bin, ["--version"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
      if (out.includes("Python 3.")) return bin;
    } catch {
      // Try next Python binary name on PATH.
    }
  }
  return null;
}

function readBrandDomain() {
  const brandTxt = readRel("contracts/interface/brand/brand.toml");
  const match = brandTxt.match(/^\s*domain\s*=\s*"([^"]+)"/m);
  return match ? match[1] : "";
}

function checkHygiene(errors, targetFiles, renderedDir) {
  const domainAllowed = new Set(["contracts/interface/brand/brand.toml", "deploy/release/dist.toml"]);
  const appleIdAllowedPrefix = ["deploy/packaging/launchd/", "deploy/packaging/macos-pkg/"];
  const brandDomain = readBrandDomain();
  const brandReversePrefix = brandDomain.split(".").reverse().join(".");
  for (const rel of targetFiles) {
    const isRenderedOutput = isRenderedRoot(rel) && !existsSync(join(ROOT, rel));
    const content = readRel(rel, renderedDir);
    if (content.includes("\u2014")) errors.push(`hygiene (${rel}): contains forbidden em dash`);
    if (brandDomain && !domainAllowed.has(rel) && !isRenderedOutput) {
      const allowAppleReverse = appleIdAllowedPrefix.some((p) => rel.startsWith(p));
      let sanitized = content;
      if (allowAppleReverse && brandReversePrefix) {
        const revBase = brandReversePrefix.split(".").slice(0, 2).join(".");
        sanitized = sanitized
          .replaceAll(brandReversePrefix + ".grdr", "")
          .replaceAll("<organization>" + revBase + "</organization>", "");
      }
      if (sanitized.toLowerCase().includes(brandDomain.toLowerCase())) {
        errors.push(`brand (${rel}): hardcoded ${brandDomain} outside contracts/interface/brand/ and deploy/release/dist.toml`);
      }
    }
    for (const pat of SECRET_PATTERNS) {
      if (pat.test(content)) errors.push(`security (${rel}): matched credential pattern ${pat}`);
    }
    const checkSpdx =
      rel.startsWith("deploy/packaging/") || VERIFIER_SCRIPTS.includes(rel);
    if (checkSpdx && (/\.(sh|mjs)$/.test(rel) || rel.endsWith("preinstall") || rel.endsWith("postinstall"))) {
      if (!content.includes("SPDX-License-Identifier: Apache-2.0")) {
        errors.push(`licence (${rel}): missing SPDX-License-Identifier header`);
      }
      if (!content.includes("SPDX-FileCopyrightText: The Guardrails ADR Authors")) {
        errors.push(`licence (${rel}): missing SPDX-FileCopyrightText header`);
      }
    }
  }
}

function checkPackagingTemplatesClean(errors) {
  const literalsDoc = JSON.parse(readFileSync(join(ROOT, BRAND_LITERALS_FILE), "utf8"));
  const brandTerms = (Array.isArray(literalsDoc.literals) ? literalsDoc.literals : [])
    .map((entry) => String(entry.value ?? ""))
    .filter(Boolean);
  for (const base of ["deploy/packaging", "deploy/helm"]) {
    for (const full of walkFiles(join(ROOT, base))) {
      const rel = relative(ROOT, full).replace(/\\/g, "/");
      if (
        rel.endsWith("/README.md") ||
        rel === "deploy/packaging/install.toml" ||
        rel.startsWith("deploy/packaging/browser-native-hosts/")
      ) continue;
      const lines = readFileSync(full, "utf8").split(/\r?\n/);
      lines.forEach((line, idx) => {
        if (line.includes("SPDX-FileCopyrightText:")) return;
        for (const term of brandTerms) {
          if (line.toLowerCase().includes(term.toLowerCase())) {
            errors.push(`brand template (${rel}:${idx + 1}): hardcoded "${term}" in source template`);
          }
        }
      });
    }
  }
}

function checkTomlAndSchemas(errors, pythonBin, renderedDir) {
  if (!pythonBin) {
    errors.push("registry check: Python 3 interpreter with tomllib not found on PATH");
    return;
  }
  const pyCheck = `
import json, plistlib, sys, tomllib, xml.etree.ElementTree as ET
from pathlib import Path

rendered = Path(sys.argv[3])
tomls = {}
for p in json.loads(sys.argv[1]):
    tomls[p] = tomllib.loads(Path(p).read_text("utf-8"))

brand = tomls["contracts/interface/brand/brand.toml"]
assert brand["schema"] == "grdr.brand.v1alpha1"
assert brand["identity"]["namespace"] == "grdr"
assert brand["legal"]["copyright_holder"] == "The Guardrails ADR Authors"
assert "$(var.WindowsMsiUpgradeCode)" in (rendered / "deploy/packaging/wix/Package.wxs").read_text("utf-8")

limits = tomls["contracts/limits.toml"]
for sec in ["endpoint", "packs", "uplink", "retry", "server"]:
    assert sec in limits, f"missing {sec} in contracts/limits.toml"

dist = tomls["deploy/release/dist.toml"]
assert dist["phone_home"] is False
assert len(dist["updates"]["sources"]) >= 2
sys.path.insert(0, str(Path("deploy/release").resolve()))
from dist_tools import FORBIDDEN_ENDPOINT_UPDATE_KEYS
dup_endpoint_keys = set(FORBIDDEN_ENDPOINT_UPDATE_KEYS) & set(dist.get("endpoints", {}))
assert not dup_endpoint_keys, f"dist.toml [endpoints] duplicates update origins: {sorted(dup_endpoint_keys)}"
for trust_key in ("initial_root_path", "trusted_root_path"):
    trust_file = Path(dist["trust"][trust_key])
    assert trust_file.is_file(), f"dist.toml trust.{trust_key} names {trust_file}, which does not exist"
    json.loads(trust_file.read_text("utf-8"))
from template_tools import render_default_install_config
expected_install = render_default_install_config(Path("deploy/release/dist.toml"))
actual_install = Path("deploy/packaging/install.toml").read_text("utf-8").replace("\\r\\n", "\\n")
assert actual_install == expected_install, "deploy/packaging/install.toml is stale; run release_tools.py render-default-install-config --out deploy/packaging/install.toml"
install_schema = json.loads(Path("contracts/install.schema.json").read_text("utf-8"))
install_doc = tomllib.loads(actual_install)
assert install_doc.get("schema") == install_schema["properties"]["schema"]["const"]
allowed_top = set(install_schema["properties"].keys())
assert set(install_doc.keys()) <= allowed_top, f"unexpected install.toml top-level keys: {sorted(set(install_doc.keys()) - allowed_top)}"
for k, v in install_doc.items():
    if isinstance(v, dict):
        sec_props = install_schema["properties"][k]["properties"]
        assert set(v.keys()) <= set(sec_props.keys()), f"unexpected install.toml [{k}] keys: {sorted(set(v.keys()) - set(sec_props.keys()))}"
        for sk, sv in v.items():
            expected_t = sec_props[sk].get("type")
            if expected_t == "string":
                assert isinstance(sv, str), f"install.toml {k}.{sk} must be string"
            elif expected_t == "array":
                assert isinstance(sv, list) and all(isinstance(x, str) for x in sv), f"install.toml {k}.{sk} must be string array"

support = tomls["contracts/support.toml"]
assert support["platform"]["databases"]["postgresql_major"] == 18

plan_paths = json.loads(sys.argv[2])
slices = {s["id"] for s in tomls[plan_paths["buildOrder"]]["slice"]}
assert len(slices) == 11, f"expected 11 slices, got {len(slices)}"
spikes = {s["id"] for s in tomls[plan_paths["spikes"]]["spike"]}
assert len(spikes) == 31, f"expected 31 spikes, got {len(spikes)}"
risks = {r["id"] for r in tomls[plan_paths["risks"]]["risk"]}
assert len(risks) == 30, f"expected 30 risks, got {len(risks)}"

schema = json.loads(Path("deploy/release/release-manifest.schema.json").read_text("utf-8"))
for req in ["bundle_version", "commit", "channel", "components", "artefacts", "compat", "wire_major", "schema_rev", "trusted_root", "oidc"]:
    assert req in schema["required"], f"missing {req} in release-manifest.schema.json"

for chart in ["grdr-server", "grdr-node-sensor"]:
    vs = json.loads((rendered / f"deploy/helm/{chart}/values.schema.json").read_text("utf-8"))
    assert vs.get("additionalProperties") is False, f"{chart} values.schema.json must set additionalProperties=false"
    assert vs["properties"]["image"]["properties"]["digest"]["not"]["const"] == "${ZERO_DIGEST}"

for plist in (rendered / "deploy/packaging").rglob("*.plist"):
    with plist.open("rb") as fh:
        plistlib.load(fh)
expected_group = f"$(TeamIdentifierPrefix){brand['os_identity']['macos_bundle_id']}"
for ent in sorted(Path("platform/macos").rglob("*.entitlements")):
    with ent.open("rb") as fh:
        plist_data = plistlib.load(fh)
    groups = plist_data.get("com.apple.security.application-groups")
    assert groups == [expected_group], (
        f"{ent}: must declare {expected_group} app group, got {groups!r}"
    )
for ne_ent in [
    Path("platform/macos/ContainerApp/GuardrailsADR.entitlements"),
    Path("platform/macos/NetworkExtension/NetworkExtension.entitlements"),
]:
    with ne_ent.open("rb") as fh:
        ne_data = plistlib.load(fh)
    assert ne_data.get("com.apple.developer.networking.networkextension") == [
        "content-filter-provider-systemextension",
        "dns-proxy-systemextension",
        "app-proxy-provider-systemextension",
    ], f"{ne_ent}: NetworkExtension entitlements must use -systemextension suffixes"

wxs_root = ET.parse(rendered / "deploy/packaging/wix/Package.wxs").getroot()
features = {f.attrib.get("Id"): f for f in wxs_root.iter() if f.tag.endswith("}Feature") or f.tag == "Feature"}
assert "Core" in features and features["Core"].attrib.get("Level") == "1" and features["Core"].attrib.get("AllowAbsent") == "no"
for opt_id in ["Proxy", "Tray", "Desktop", "Wsl", "Amsi"]:
    assert opt_id in features, f"missing WiX Feature {opt_id}"
    lvl = int(features[opt_id].attrib.get("Level", "0"))
    assert lvl > 1, f"Package.wxs: optional feature {opt_id} must be opt-in (Level > 1), got Level={lvl}"

for mc in (rendered / "deploy/packaging").rglob("*.mobileconfig"):
    with mc.open("rb") as fh:
        plistlib.load(fh)
short_lower = brand["identity"]["short_name"].lower()
for xml_path in [f"deploy/packaging/windows/{short_lower}.admx", f"deploy/packaging/windows/en-US/{short_lower}.adml", "deploy/packaging/macos-pkg/distribution.xml", "deploy/packaging/wix/Package.wxs", "deploy/packaging/wix/Package.wixproj"]:
    ET.parse(rendered / xml_path)
json.loads((rendered / "deploy/packaging/windows/grdr-services.json").read_text("utf-8"))
`;
  try {
    execFileSync(pythonBin, ["-c", pyCheck, JSON.stringify(REQUIRED_TOMLS), JSON.stringify(PLAN_PATHS), renderedDir], {
      cwd: ROOT,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    errors.push(`python validation failed: ${err.stderr || err.message}`);
  }
}

function workspacePackageNames() {
  const names = new Set();
  for (const base of ["crates", "programs"]) {
    const dir = join(ROOT, base);
    if (!existsSync(dir)) continue;
    for (const entry of readdirSync(dir)) {
      const manifest = join(dir, entry, "Cargo.toml");
      if (!existsSync(manifest)) continue;
      const name = readFileSync(manifest, "utf8").match(/^\s*name\s*=\s*"([^"]+)"/m);
      if (name) names.add(name[1]);
    }
  }
  return names;
}

function checkDanglingReferences(errors) {
  const dist = readRel("deploy/release/dist.toml");
  for (const m of dist.matchAll(/^\s*\w+_path\s*=\s*"([^"]+)"/gm)) {
    if (!existsSync(join(ROOT, m[1]))) errors.push(`deploy/release/dist.toml: path "${m[1]}" does not exist`);
  }
  const packages = workspacePackageNames();
  const dockerDir = join(ROOT, "deploy/docker");
  for (const file of readdirSync(dockerDir).filter((f) => f.startsWith("Containerfile."))) {
    for (const m of readRel(`deploy/docker/${file}`).matchAll(/^\s*ARG\s+\w*PACKAGE\w*=(\S+)/gm)) {
      if (!packages.has(m[1])) errors.push(`deploy/docker/${file}: build package "${m[1]}" is not in the workspace`);
    }
  }
}

function checkTerraformModules(errors) {
  const clouds = {
    aws: { pgDefault: '"18"', k8sId: "aws_eks_pod_identity_association", kms: "enable_key_rotation", bucketVer: "aws_s3_bucket_versioning", extra: 'mode = "COMPLIANCE"' },
    gcp: { pgDefault: '"POSTGRES_18"', k8sId: "workloadIdentityUser", kms: "rotation_period", bucketVer: "versioning", extra: "is_locked        = true" },
    azure: { pgDefault: '"18"', k8sId: "azurerm_federated_identity_credential", kms: "rotation_policy", bucketVer: "versioning_enabled", extra: "key_size     = 4096" },
  };
  for (const [cloud, reqs] of Object.entries(clouds)) {
    const dir = `deploy/terraform/${cloud}`;
    for (const file of ["versions.tf", "variables.tf", "main.tf", "outputs.tf", "tests/module.tftest.hcl"]) {
      const p = `${dir}/${file}`;
      if (!existsSync(join(ROOT, p))) errors.push(`missing Terraform file: ${p}`);
    }
    const vars = readRel(`${dir}/variables.tf`);
    const main = readRel(`${dir}/main.tf`);
    if (!vars.includes(reqs.pgDefault)) errors.push(`${dir}/variables.tf: missing PostgreSQL 18 default`);
    if (!main.includes(reqs.k8sId)) errors.push(`${dir}/main.tf: missing workload identity resource (${reqs.k8sId})`);
    if (!main.includes(reqs.kms)) errors.push(`${dir}/main.tf: missing KMS rotation config`);
    if (!main.includes(reqs.bucketVer)) errors.push(`${dir}/main.tf: missing object versioning config`);
    if (!main.includes(reqs.extra)) errors.push(`${dir}/main.tf: missing required hardening (${reqs.extra})`);
    if (!main.includes("distinct_operator_host")) errors.push(`${dir}/main.tf: missing D-70 distinct_operator_host check`);
    for (const iacBin of ["tofu", "terraform"]) {
      if (tryCommand(iacBin, ["-chdir=" + dir, "validate"]) !== null) {
        const testOut = tryCommand(iacBin, ["-chdir=" + dir, "test"]);
        if (testOut === null) {
          errors.push(`${dir}: ${iacBin} test failed`);
        }
        break;
      }
    }
  }
}

function main() {
  const { dir: renderedDir, cleanup } = resolveRenderedDir();
  try {
    const errors = [];
    const readAny = (rel) => readRel(rel, renderedDir);
    for (const rel of REQUIRED_FILES) {
      const full = isRenderedRoot(rel) ? join(renderedDir, rel) : join(ROOT, rel);
      if (!existsSync(full)) errors.push(`missing required artifact: ${rel}`);
    }
    const allDeployFiles = walkFiles(join(ROOT, "deploy")).map((f) => relative(ROOT, f).replace(/\\/g, "/"));
    const targetFiles = [...new Set([...REQUIRED_FILES, ...allDeployFiles, ...VERIFIER_SCRIPTS])].filter((p) => {
      const full = isRenderedRoot(p) ? join(renderedDir, p) : join(ROOT, p);
      return existsSync(full);
    });
    const helmCtx = {
      root: ROOT,
      renderedDir,
      testDigest: TEST_DIGEST,
      zeroDigest: ZERO_DIGEST,
      readRel: readAny,
      walkFiles,
      mustCommand,
      assertCommandFails,
    };

    checkPackagingTemplatesClean(errors);
    checkHygiene(errors, targetFiles, renderedDir);
    checkTomlAndSchemas(errors, findPython(), renderedDir);
    checkContainersAndCompose({ readRel: readAny, mustCommand }, errors);
    checkKernelObjectHandoff(readAny, errors);
    checkDanglingReferences(errors);
    checkImageBuildContext(readAny, errors);
    checkHelmCharts(helmCtx, errors);
    checkReplicaSafety(helmCtx, errors);
    checkTerraformModules(errors);
    checkPackagingUnits(readAny, errors, BRAND_PATHS);

    if (errors.length > 0) {
      for (const e of errors) process.stderr.write(`ERROR: ${e}\n`);
      process.exitCode = 1;
      return;
    }
    process.stdout.write(`verify-deploy-artifacts: PASS (${targetFiles.length} artifacts verified)\n`);
  } finally {
    if (cleanup) rmSync(renderedDir, { recursive: true, force: true });
  }
}

main();
