// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Verifies Issue #87 deployment, packaging, Helm, Terraform, Compose, and config registries.

import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";

import { REPLICA_TPL, renderReplicaTpl, replicaSafeProfiles } from "./gen-replica-profiles.mjs";
import { parseSimpleToml } from "./toml-parse.mjs";

const ROOT = resolve(import.meta.dirname, "..");
const TEST_DIGEST = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const ZERO_DIGEST = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

const REQUIRED_TOMLS = [
  "contracts/interface/brand/brand.toml",
  "contracts/limits.toml",
  "deploy/release/dist.toml",
  "contracts/support.toml",
  "docs/plan/build-order.toml",
  "docs/plan/spikes.toml",
  "docs/plan/preconditions.toml",
  "docs/plan/risks.toml",
];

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
  "deploy/packaging/systemd/sysusers.d/grdr.conf",
  "deploy/packaging/systemd/sysusers.d/grdr-server.conf",
  "deploy/packaging/systemd/grdr-daemon.service",
  "deploy/packaging/systemd/grdr-decide.socket",
  "deploy/packaging/systemd/grdr-local.socket",
  "deploy/packaging/systemd/grdr-server.service",
  "deploy/packaging/systemd/user/grdr-daemon.service",
  "deploy/packaging/homebrew/grdr.rb.in",
  "deploy/packaging/launchd/com.guardrailshq.grdr.daemon.plist",
  "deploy/packaging/launchd/com.guardrailshq.grdr.agent.plist",
  "deploy/packaging/launchd/com.guardrailshq.grdr.server.plist",
  "deploy/packaging/windows/grdr-services.json",
  "deploy/packaging/windows/guardrails.admx",
  "deploy/packaging/windows/en-US/guardrails.adml",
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
  "deploy/packaging/macos-pkg/mobileconfig/com.guardrailshq.grdr.mobileconfig",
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

function readRel(rel) {
  return readFileSync(join(ROOT, rel), "utf8");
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

function checkHygiene(errors, targetFiles) {
  const domainAllowed = new Set(["contracts/interface/brand/brand.toml", "deploy/release/dist.toml"]);
  const appleIdAllowedPrefix = ["deploy/packaging/launchd/", "deploy/packaging/macos-pkg/"];
  const brandDomain = readBrandDomain();
  const brandReversePrefix = brandDomain.split(".").reverse().join(".");
  for (const rel of targetFiles) {
    const content = readRel(rel);
    if (content.includes("\u2014")) errors.push(`hygiene (${rel}): contains forbidden em dash`);
    if (brandDomain && !domainAllowed.has(rel)) {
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
      rel.startsWith("deploy/packaging/") || rel === "scripts/verify-deploy-artifacts.mjs";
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

function checkTomlAndSchemas(errors, pythonBin) {
  if (!pythonBin) {
    errors.push("registry check: Python 3 interpreter with tomllib not found on PATH");
    return;
  }
  const pyCheck = `
import json, plistlib, sys, tomllib, xml.etree.ElementTree as ET
from pathlib import Path

tomls = {}
for p in json.loads(sys.argv[1]):
    tomls[p] = tomllib.loads(Path(p).read_text("utf-8"))

brand = tomls["contracts/interface/brand/brand.toml"]
assert brand["schema"] == "grdr.brand.v1alpha1"
assert brand["identity"]["namespace"] == "grdr"
assert brand["legal"]["copyright_holder"] == "The Guardrails ADR Authors"
assert "$(var.WindowsMsiUpgradeCode)" in Path("deploy/packaging/wix/Package.wxs").read_text("utf-8")

limits = tomls["contracts/limits.toml"]
for sec in ["endpoint", "packs", "uplink", "retry", "server"]:
    assert sec in limits, f"missing {sec} in contracts/limits.toml"

dist = tomls["deploy/release/dist.toml"]
assert dist["phone_home"] is False
assert len(dist["updates"]["sources"]) >= 2
for trust_key in ("initial_root_path", "trusted_root_path"):
    trust_file = Path(dist["trust"][trust_key])
    assert trust_file.is_file(), f"dist.toml trust.{trust_key} names {trust_file}, which does not exist"
    json.loads(trust_file.read_text("utf-8"))

support = tomls["contracts/support.toml"]
assert support["platform"]["databases"]["postgresql_major"] == 18

slices = {s["id"] for s in tomls["docs/plan/build-order.toml"]["slice"]}
assert len(slices) == 11, f"expected 11 slices, got {len(slices)}"
spikes = {s["id"] for s in tomls["docs/plan/spikes.toml"]["spike"]}
assert len(spikes) == 31, f"expected 31 spikes, got {len(spikes)}"
risks = {r["id"] for r in tomls["docs/plan/risks.toml"]["risk"]}
assert len(risks) == 30, f"expected 30 risks, got {len(risks)}"

schema = json.loads(Path("deploy/release/release-manifest.schema.json").read_text("utf-8"))
for req in ["bundle_version", "commit", "channel", "components", "artefacts", "compat", "wire_major", "schema_rev", "trusted_root", "oidc"]:
    assert req in schema["required"], f"missing {req} in release-manifest.schema.json"

for chart in ["grdr-server", "grdr-node-sensor"]:
    vs = json.loads(Path(f"deploy/helm/{chart}/values.schema.json").read_text("utf-8"))
    assert vs.get("additionalProperties") is False, f"{chart} values.schema.json must set additionalProperties=false"
    assert vs["properties"]["image"]["properties"]["digest"]["not"]["const"] == "${ZERO_DIGEST}"

for plist in Path("deploy/packaging").rglob("*.plist"):
    with plist.open("rb") as fh:
        plistlib.load(fh)
for ent in sorted(Path("platform/macos").rglob("*.entitlements")):
    with ent.open("rb") as fh:
        plist_data = plistlib.load(fh)
    groups = plist_data.get("com.apple.security.application-groups")
    assert groups == ["$(TeamIdentifierPrefix)com.guardrailshq.grdr"], (
        f"{ent}: must declare $(TeamIdentifierPrefix)com.guardrailshq.grdr app group, got {groups!r}"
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

wxs_root = ET.parse("deploy/packaging/wix/Package.wxs").getroot()
features = {f.attrib.get("Id"): f for f in wxs_root.iter() if f.tag.endswith("}Feature") or f.tag == "Feature"}
assert "Core" in features and features["Core"].attrib.get("Level") == "1" and features["Core"].attrib.get("AllowAbsent") == "no"
for opt_id in ["Proxy", "Tray", "Desktop"]:
    assert opt_id in features, f"missing WiX Feature {opt_id}"
    lvl = int(features[opt_id].attrib.get("Level", "0"))
    assert lvl > 1, f"Package.wxs: optional feature {opt_id} must be opt-in (Level > 1), got Level={lvl}"

for mc in Path("deploy/packaging").rglob("*.mobileconfig"):
    with mc.open("rb") as fh:
        plistlib.load(fh)
for xml_path in ["deploy/packaging/windows/guardrails.admx", "deploy/packaging/windows/en-US/guardrails.adml", "deploy/packaging/macos-pkg/distribution.xml", "deploy/packaging/wix/Package.wxs", "deploy/packaging/wix/Package.wixproj"]:
    ET.parse(xml_path)
json.loads(Path("deploy/packaging/windows/grdr-services.json").read_text("utf-8"))
`;
  try {
    execFileSync(pythonBin, ["-c", pyCheck, JSON.stringify(REQUIRED_TOMLS)], {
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

/** The node-sensor image takes the signed kernel object the release `kernel-object` job writes:
 * the same directory, file name, architectures and manifest suffixes on both sides. */
function checkKernelObjectHandoff(errors) {
  const release = readRel(".github/workflows/release.yml");
  const containerfile = readRel("deploy/docker/Containerfile.node-sensor");
  const trust = readRel("crates/grdr-sensor-linux/src/kernel_trust.rs");
  const staged = release.match(/object="([\w-]+)\/grdr-kernel-object-\$\{BUNDLE_VER\}-\$\{ARCH\}\.o"/);
  const dir = containerfile.match(/^ARG KERNEL_OBJECT_DIR=(\S+)$/m);
  if (!staged || !dir || staged[1] !== dir[1]) {
    errors.push("Containerfile.node-sensor KERNEL_OBJECT_DIR must default to the directory the release kernel-object job stages grdr-kernel-object-<version>-<arch>.o in");
  }
  if (!containerfile.includes('/kernel-object/grdr-kernel-object-*-"${KERNEL_ARCH}".o')) {
    errors.push("Containerfile.node-sensor must pick grdr-kernel-object-<version>-<arch>.o, the release job's object name");
  }
  for (const arch of ["x86_64", "aarch64"]) {
    if (!new RegExp(`- arch: ${arch}\\b`).test(release) || !containerfile.includes(`KERNEL_ARCH="${arch}"`)) {
      errors.push(`kernel object architecture ${arch} must be built by the release job and taken by Containerfile.node-sensor`);
    }
  }
  for (const suffix of ["manifest.json", "manifest.sig"]) {
    if (!trust.includes(`"${suffix}"`) || !containerfile.includes(`"$1.${suffix}"`) || !containerfile.includes(`grdr-kernel-object.o.${suffix}`)) {
      errors.push(`Containerfile.node-sensor must carry the object's .${suffix} the loader reads beside it`);
    }
  }
}

function checkContainersAndCompose(errors) {
  for (const cf of [
    "deploy/docker/Containerfile.server",
    "deploy/docker/Containerfile.node-sensor",
  ]) {
    const txt = readRel(cf);
    for (const line of txt.split(/\r?\n/)) {
      const m = line.match(/^\s*ARG\s+\w+_IMAGE=(.+)$/);
      if (m && !/@sha256:[0-9a-f]{64}$/.test(m[1].trim())) {
        errors.push(`${cf}: external image arg "${m[1]}" must pin @sha256 digest`);
      }
      if (/^\s*FROM\s+/.test(line) && /:latest\b/.test(line)) {
        errors.push(`${cf}: :latest tag forbidden (${line.trim()})`);
      }
    }
    if (!txt.includes("USER 65532:65532")) errors.push(`${cf}: must run non-root USER 65532:65532`);
  }
  if (!readRel("deploy/docker/Containerfile.server").includes("FROM scratch")) {
    errors.push("deploy/docker/Containerfile.server: runtime stage must use scratch");
  }

  for (const comp of ["deploy/compose/embedded.yml", "deploy/compose/ha.yml"]) {
    const txt = readRel(comp);
    if (/:latest\b/.test(txt)) errors.push(`${comp}: :latest tag forbidden`);
    if (!txt.includes("no-new-privileges:true")) errors.push(`${comp}: missing no-new-privileges:true`);
    if (!txt.includes("read_only: true")) errors.push(`${comp}: missing read_only: true`);
  }
  const ha = readRel("deploy/compose/ha.yml");
  if (!/postgres:18[^@\n]*@sha256:[0-9a-f]{64}/.test(ha)) {
    errors.push("deploy/compose/ha.yml: postgres 18 must pin immutable sha256 digest");
  }
  if (!/seaweedfs:4\.53@sha256:[0-9a-f]{64}/.test(ha)) {
    errors.push("deploy/compose/ha.yml: seaweedfs 4.53 must pin immutable sha256 digest");
  }
  if (!ha.includes('uid: "70"') || !ha.includes('gid: "70"') || !ha.includes("mode: 0400")) {
    errors.push("deploy/compose/ha.yml: postgres secrets must pin uid/gid 70 and mode 0400");
  }
  const composeEnv = {
    GRDR_API_TOKEN: "verify-placeholder-token",
    GRDR_OPERATOR_TOKEN: "verify-placeholder-op-token",
    GRDR_ENROLL_TOKEN: "verify-placeholder-enrol-token",
    GRDR_POSTGRES_PASSWORD: "verify-placeholder-pass",
    GRDR_PUBLIC_URL: "https://app.example.invalid",
    GRDR_OPERATOR_HOST: "operator.example.invalid",
    GRDR_POSTGRES_DSN: "postgresql://grdr_runtime@postgres:5432/grdr?sslmode=verify-full",
    GRDR_OPERATOR_POSTGRES_DSN: "postgresql://grdr_operator@postgres:5432/grdr?sslmode=verify-full",
    GRDR_SCHEMA_POSTGRES_DSN: "postgresql://grdr@postgres:5432/grdr?sslmode=verify-full",
    GRDR_OUTBOX_KEY_FILE: "/run/verify/grdr-outbox-key",
    GRDR_CA_CERT_FILE: "/etc/ssl/certs/ca-certificates.crt",
    GRDR_PG_TLS_CERT_FILE: "/etc/ssl/certs/pg-server.crt",
    GRDR_PG_TLS_KEY_FILE: "/etc/ssl/certs/pg-server.key",
    GRDR_CONSOLE_TLS_DIR: "/etc/grdr/tls/console",
    GRDR_OPERATOR_TLS_DIR: "/etc/grdr/tls/operator",
  };
  for (const comp of ["deploy/compose/embedded.yml", "deploy/compose/ha.yml", "deploy/qa/docker-compose.yml"]) {
    try {
      mustCommand("docker", ["compose", "-f", comp, "config", "-q"], composeEnv);
    } catch (err) {
      errors.push(`${comp}: ${err.message}`);
    }
  }
  const { services } = JSON.parse(
    mustCommand("docker", ["compose", "-f", "deploy/compose/ha.yml", "config", "--format", "json"], composeEnv),
  );
  const schemaEnv = services["grdr-schema"]?.environment;
  if (schemaEnv?.GRDR_POSTGRES_DSN !== composeEnv.GRDR_POSTGRES_DSN ||
      schemaEnv?.GRDR_SCHEMA_POSTGRES_DSN !== composeEnv.GRDR_SCHEMA_POSTGRES_DSN ||
      schemaEnv?.GRDR_OPERATOR_POSTGRES_DSN !== undefined) {
    errors.push("deploy/compose/ha.yml: the schema service must receive only runtime and schema database connections");
  }
  const servers = Object.keys(services).filter((name) => name.startsWith("grdr-server"));
  if (servers.length !== 1) {
    errors.push("deploy/compose/ha.yml: the ha profile is not replica-safe, so it must run exactly one server");
  }
  for (const name of servers) {
    const server = services[name];
    if (server?.depends_on?.["grdr-schema"]?.condition !== "service_completed_successfully" ||
        server?.environment?.GRDR_SCHEMA_POSTGRES_DSN !== undefined ||
        server?.environment?.GRDR_OPERATOR_POSTGRES_DSN !== composeEnv.GRDR_OPERATOR_POSTGRES_DSN ||
        server?.environment?.GRDR_OPERATOR_POSTGRES_DSN === server?.environment?.GRDR_POSTGRES_DSN) {
      errors.push(`deploy/compose/ha.yml: ${name} must wait for schema setup and use distinct runtime and operator credentials`);
    }
  }
  if (!services.postgres?.volumes?.some((mount) => mount.target === "/var/lib/postgresql")) {
    errors.push("deploy/compose/ha.yml: the named volume must cover the PostgreSQL 18 data directory");
  }
}

function checkHelmCharts(errors) {
  const consoleCredentials = ["--set", "secrets.bootstrapExistingSecret=api-sec"];
  const consoleTlsArgs = ["--set", "secrets.tlsExistingSecret=api-tls"];
  const serverTlsArgs = [...consoleTlsArgs, "--set", "operator.tlsExistingSecret=ops-tls"];
  const publicUrlArgs = ["--set", "publicUrl=https://app.example.invalid"];
  for (const chart of ["grdr-server", "grdr-node-sensor"]) {
    const base = `deploy/helm/${chart}`;
    const valuesTxt = readRel(`${base}/values.yaml`);
    if (/^\s*tag\s*:/m.test(valuesTxt)) errors.push(`${base}/values.yaml: tag field forbidden; pin digest only`);
    if (valuesTxt.includes(ZERO_DIGEST)) errors.push(`${base}/values.yaml: zero placeholder digest forbidden`);
    if (!valuesTxt.includes("imageRegistry:")) errors.push(`${base}/values.yaml: missing global.imageRegistry`);

    for (const full of walkFiles(join(ROOT, base, "templates"))) {
      const rel = relative(ROOT, full).replace(/\\/g, "/");
      const content = readFileSync(full, "utf8");
      if (content.includes("helm.sh/hook")) errors.push(`${rel}: Helm hooks are forbidden`);
      if (/\blookup\s+"/.test(content) || /\{\{-?\s*lookup\b/.test(content)) {
        errors.push(`${rel}: Helm lookup is forbidden`);
      }
      if (/kind:\s*CustomResourceDefinition\b/.test(content)) {
        errors.push(`${rel}: CRDs are forbidden in Helm charts`);
      }
      const relRefs = content.match(/\.Release\.[A-Za-z0-9_]+/g) ?? [];
      for (const r of relRefs) {
        if (r !== ".Release.Name" && r !== ".Release.Namespace") {
          errors.push(`${rel}: disallowed .Release field ${r}`);
        }
      }
    }

    const lintArgs = ["lint", base, "--set", `image.digest=${TEST_DIGEST}`];
    if (chart === "grdr-server") {
      lintArgs.push(
        "--set", "operator.existingSecret=op-sec",
        "--set", "storage.database.existingSecret=db-sec",
        ...consoleCredentials,
        ...serverTlsArgs,
        ...publicUrlArgs,
      );
    }
    mustCommand("helm", lintArgs);
  }

  const embeddedOut = mustCommand("helm", [
    "template", "test", "deploy/helm/grdr-server",
    "--set", `image.digest=${TEST_DIGEST}`,
    "--set", "profile=embedded",
    "--set", "storage.embedded.persistence.enabled=false",
    ...consoleCredentials,
    "--set", "operator.existingSecret=op-sec",
    "--set", "ingress.enabled=true", "--set", "ingress.host=app.example.invalid",
    "--set", "ingress.tls.secretName=api-tls",
    "--set", "ingress.proxyTlsExistingSecret=api-backend-ca",
    "--set", "operator.ingress.enabled=true", "--set", "operator.ingress.host=ops.example.invalid",
    "--set", "operator.ingress.tls.secretName=ops-tls",
    "--set", "operator.ingress.proxyTlsExistingSecret=ops-backend-ca",
    "--set", "global.imageRegistry=mirror.example.invalid/grdr",
  ]);
  if (!embeddedOut.includes('"https://app.example.invalid"')) {
    errors.push("grdr-server Console ingress must supply its HTTPS origin");
  }
  if (!embeddedOut.includes("kind: StatefulSet")) errors.push("grdr-server embedded profile must render StatefulSet");
  if (!embeddedOut.includes("mirror.example.invalid/grdr/grdr-server@sha256:")) {
    errors.push("grdr-server global.imageRegistry override did not apply to digest-pinned image");
  }
  if (!embeddedOut.includes("name: test-grdr-server-operator")) {
    errors.push("grdr-server rendered output missing D-70 operator Service");
  }
  for (const path of ["/livez", "/readyz"]) {
    if (!new RegExp(`path: ${path}\\s+port: management`).test(embeddedOut)) {
      errors.push(`grdr-server rendered output must probe ${path} on the management port`);
    }
  }
  if (!embeddedOut.includes("appProtocol: https") || !embeddedOut.includes("nginx.ingress.kubernetes.io/backend-protocol: HTTPS") ||
      !embeddedOut.includes('nginx.ingress.kubernetes.io/proxy-ssl-verify: "on"') ||
      !embeddedOut.includes("nginx.ingress.kubernetes.io/proxy-ssl-protocols: TLSv1.3")) {
    errors.push("grdr-server must render HTTPS Services and verified TLS 1.3 Ingress backends");
  }
  if (!embeddedOut.includes("runAsNonRoot: true") || !embeddedOut.includes("readOnlyRootFilesystem: true")) {
    errors.push("grdr-server rendered output must enforce Pod Security restricted fields");
  }
  if (!embeddedOut.includes("emptyDir: {}")) {
    errors.push("grdr-server embedded without persistence must mount emptyDir data volume");
  }

  const haOut = mustCommand("helm", [
    "template", "test", "deploy/helm/grdr-server",
    "--set", `image.digest=${TEST_DIGEST}`,
    "--set", "profile=ha",
    "--set", "secrets.bootstrapExistingSecret=console-sec",
    "--set", "operator.existingSecret=op-sec",
    "--set", "storage.database.existingSecret=db-sec",
    ...serverTlsArgs,
    ...publicUrlArgs,
  ]);
  if (!haOut.includes("kind: Deployment") || haOut.includes("kind: PodDisruptionBudget")) {
    errors.push("grdr-server ha profile must render a single-replica Deployment without a PodDisruptionBudget");
  }
  if (!haOut.includes("name: object-store-data") || !haOut.includes("/var/lib/grdr-objects")) {
    errors.push("grdr-server ha profile must mount isolated /var/lib/grdr-objects volume");
  }
  if (!haOut.includes("name: schema") || !haOut.includes("name: GRDR_SCHEMA_POSTGRES_DSN") ||
      !haOut.includes("key: migration-url")) {
    errors.push("grdr-server ha profile must run schema migrations with separate database credentials");
  }
  if (!haOut.includes("name: console-sec") || !haOut.includes("key: api-token")) {
    errors.push("grdr-server ha profile must pass the Console credential to the server");
  }
  const haNetPol = (haOut.split("kind: NetworkPolicy")[1] || "").split(/\r?\n---/)[0];
  if (haNetPol.includes("port: 44444")) {
    errors.push("grdr-server must default-deny operator port 44444 when operator.ingress.enabled is false");
  }
  const operatorMtlsArgs = [
    "template", "mtls", "deploy/helm/grdr-server",
    "--set", `image.digest=${TEST_DIGEST}`,
    "--set", "profile=embedded",
    "--set", "operator.existingSecret=op-sec",
    ...consoleCredentials,
    ...serverTlsArgs,
    ...publicUrlArgs,
    "--set", "operator.ingress.enabled=true", "--set", "operator.ingress.host=ops.example.invalid",
    "--set", "operator.ingress.tls.secretName=ops-tls",
    "--set", "operator.clientCA.existingSecret=ops-client-ca",
  ];
  assertCommandFails("helm", operatorMtlsArgs, "missing authenticated Operator backend", errors,
    "set operator.ingress.proxyTlsExistingSecret to verify the Operator HTTPS backend");
  const operatorMtlsOut = mustCommand("helm", [
    ...operatorMtlsArgs,
    "--set", "operator.ingress.proxyTlsExistingSecret=ops-proxy-client",
    "--set-string", "operator.ingress.annotations.nginx\\.ingress\\.kubernetes\\.io/ssl-passthrough=true",
  ]);
  if (!operatorMtlsOut.includes('operator_client_ca_file = "/etc/grdr/tls/operator-client-ca/ca.crt"') ||
      !operatorMtlsOut.includes('secretName: "ops-client-ca"') ||
      !operatorMtlsOut.includes('nginx.ingress.kubernetes.io/auth-tls-verify-client: "on"') ||
      !operatorMtlsOut.includes("nginx.ingress.kubernetes.io/auth-tls-secret: default/ops-client-ca") ||
      !operatorMtlsOut.includes("nginx.ingress.kubernetes.io/proxy-ssl-secret: default/ops-proxy-client") ||
      !operatorMtlsOut.includes('nginx.ingress.kubernetes.io/ssl-passthrough: "false"') ||
      !operatorMtlsOut.includes("nginx.ingress.kubernetes.io/whitelist-source-range:")) {
    errors.push("grdr-server must authenticate Operator clients on both TLS hops and enforce the Ingress allow-list");
  }
  assertCommandFails("helm", [...operatorMtlsArgs, "--set", "publicUrl=https://OPS.example.invalid.:8443"],
    "Operator hostname matches explicit Console origin", errors,
    "publicUrl must use a hostname distinct from operator.ingress.host");
  const embeddedTlsTemplate = [
    "template", "tls", "deploy/helm/grdr-server",
    "--set", `image.digest=${TEST_DIGEST}`,
    "--set", "profile=embedded",
    "--set", "operator.existingSecret=op-sec",
  ];
  assertCommandFails(
    "helm", [...embeddedTlsTemplate, ...publicUrlArgs, ...consoleCredentials], "missing Console TLS secret", errors,
    "set secrets.tlsExistingSecret or ingress.tls.secretName for Console HTTPS",
  );
  assertCommandFails(
    "helm", [...embeddedTlsTemplate, ...publicUrlArgs, ...consoleCredentials, ...consoleTlsArgs],
    "missing Operator TLS secret", errors,
    "set operator.tlsExistingSecret or operator.ingress.tls.secretName for Operator HTTPS",
  );
  assertCommandFails(
    "helm", [...embeddedTlsTemplate, ...publicUrlArgs, ...serverTlsArgs], "missing Console credentials secret", errors,
    "set secrets.bootstrapExistingSecret with api-token and enroll-token for the Console listener",
  );

  const consoleOnlyOut = mustCommand("helm", [
    "template", "test", "deploy/helm/grdr-server",
    "--set", `image.digest=${TEST_DIGEST}`,
    "--set", "publicUrl=https://app.example.invalid",
    "--set", "storage.database.existingSecret=db-sec",
    "--set", "operator.enabled=false",
    ...consoleCredentials,
    ...consoleTlsArgs,
  ]);
  if (!consoleOnlyOut.includes("127.0.0.1:44444")) {
    errors.push("grdr-server must bind the disabled Operator listener to loopback");
  }

  const sensorOut = mustCommand("helm", [
    "template", "sensor", "deploy/helm/grdr-node-sensor",
    "--set", `image.digest=${TEST_DIGEST}`,
    "--set", "mode=hybrid", "--set", "sidecar.enabled=true",
    "--set", "sidecar.validatingPolicy.enabled=true", "--set", "sidecar.mutatingWebhook.enabled=true",
    "--set", "sidecar.mutatingWebhook.certManagerInjectCAFrom=grdr-sensor/webhook-cert",
  ]);
  if (!sensorOut.includes("kind: DaemonSet") || !sensorOut.includes("kind: ValidatingAdmissionPolicy") || !sensorOut.includes("failurePolicy: Ignore")) {
    errors.push("grdr-node-sensor hybrid mode missing DaemonSet, ValidatingAdmissionPolicy, or Ignore webhook");
  }

  const validEmbedded = [...embeddedTlsTemplate, ...consoleCredentials, ...serverTlsArgs, ...publicUrlArgs];
  const haTemplate = [
    "template", "test", "deploy/helm/grdr-server",
    "--set", `image.digest=${TEST_DIGEST}`,
    "--set", "operator.existingSecret=op-sec",
    "--set", "storage.database.existingSecret=db-sec",
    ...consoleCredentials,
    ...serverTlsArgs,
  ];
  assertCommandFails("helm", haTemplate, "missing publicUrl without Console ingress", errors,
    "Set publicUrl to the HTTPS Console origin when Console ingress is disabled");
  const validHa = [...haTemplate, ...publicUrlArgs];
  for (const [digest, description] of [["", "empty image.digest"], [ZERO_DIGEST, "zero image.digest"]]) {
    assertCommandFails("helm", [...validEmbedded, "--set", `image.digest=${digest}`], description, errors);
  }
  assertCommandFails("helm", [...validEmbedded, "--set", "operator.existingSecret="], "missing operator.existingSecret", errors);
  assertCommandFails("helm", [...validHa, "--set", "storage.database.existingSecret="], "missing ha database secret", errors);
  assertCommandFails("helm", [...validHa, "--set", "storage.objectStore.dir=/var/lib/grdr/objects"], "overlapping objectStore.dir", errors);
  assertCommandFails("helm", [
    ...validHa,
    "--set", "storage.database.migrationUrlKey=database-url",
  ], "shared ha database secret key", errors, "storage.database.migrationUrlKey must name a separate Secret key");
  assertCommandFails("helm", [...validEmbedded, "--set", "upgrade.strategy=Recreate"], "embedded Recreate", errors);
  assertCommandFails("helm", [...validHa, "--set", "storage.database.sslMode=require"], "sslMode=require", errors);
  assertCommandFails("helm", [...validHa, "--set", "extraEnv[0].name=GRDR_API_TOKEN", "--set", "extraEnv[0].value=x"], "extraEnv secret override", errors);
  assertCommandFails("helm", [...validHa, "--set", "extraEnv[0].name=LD_PRELOAD", "--set", "extraEnv[0].value=/tmp/evil.so"], "extraEnv LD_PRELOAD", errors);
  assertCommandFails("helm", [...validHa, "--set", "extraEnv[0].name=SSL_CERT_FILE", "--set", "extraEnv[0].value=/tmp/evil.pem"], "extraEnv SSL_CERT_FILE", errors);
  for (const badCidr of [
    "169.254.169.254/32",
    "169.252.0.0/14",
    "0.0.0.0/0",
    "0.0.0.0/8",
    "127.0.0.1/32",
    "::/0",
    "0000::/0",
    "::000/0",
    "::1/128",
    "::0:1/128",
    "::ffff:169.254.169.254/128",
    "::ffff:a9fe:a9fe/128",
    "fd00:ec2::254/128",
    "fd00:0ec2::254/128",
    "fd00::/8",
    "fd00::/16",
    "fd00:e00::/24",
    "fd00:ec0::/30",
    "fe00::/8",
    "::fffe:0:0/95",
    "0:0:0:0:0:fffe:0:0/95",
    "0:0:0:0:0:8000:0:0/81",
    "128.0.0.0/2",
    "160.0.0.0/3",
    "168.0.0.0/6",
    "169.0.0.0/8",
    "169.128.0.0/9",
    "169.224.0.0/11",
    "169.240.0.0/12",
    "169.248.0.0/13",
    "64.0.0.0/2",
    "126.0.0.0/7",
  ]) {
    assertCommandFails("helm", [...validHa, "--set", `networkPolicy.allowEgressCidrs={${badCidr}}`], `server disallowed egress CIDR ${badCidr}`, errors,
      /networkPolicy[./]allowEgressCidrs/);
    assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${TEST_DIGEST}`, "--set", `networkPolicy.allowEgressCidrs={${badCidr}}`], `sensor disallowed egress CIDR ${badCidr}`, errors);
  }
  for (const badOpCidr of [
    "0.0.0.0/0",
    "0000::/0",
    "::000/0",
    "::/0",
    "::1/128",
    "::0:1/128",
    "::ffff:a9fe:a9fe/128",
    "128.0.0.0/2",
    "169.0.0.0/8",
    "169.254.169.254/32",
    "fd00::/8",
    "fe00::/8",
    "::fffe:0:0/95",
    "0:0:0:0:0:8000:0:0/81",
  ]) {
    assertCommandFails("helm", [...validHa, "--set", "operator.ingress.enabled=true", "--set", "operator.ingress.host=ops.example.invalid", "--set", "operator.ingress.tls.secretName=ops-tls", "--set", `operator.ingress.allowCidrs={${badOpCidr}}`], `server disallowed operator ingress CIDR ${badOpCidr}`, errors,
      /operator[./]ingress[./]allowCidrs/);
  }
  assertCommandFails("helm", [...validEmbedded, "--set", "ingress.enabled=true", "--set", "ingress.host=Example.Invalid.", "--set", "ingress.tls.secretName=api-tls", "--set", "operator.ingress.enabled=true", "--set", "operator.ingress.host=example.invalid", "--set", "operator.ingress.tls.secretName=ops-tls"], "normalized D-70 host collision", errors,
    "operator.ingress.host must be distinct from ingress.host");
  assertCommandFails("helm", [...validEmbedded, "--set", "ingress.enabled=true", "--set", "ingress.host=app.example.invalid", "--set", "ingress.tls.enabled=false"], "ingress.tls.enabled=false", errors,
    "ingress.tls.enabled must remain true");
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${TEST_DIGEST}`, "--set", "sidecar.enabled=true", "--set", "sidecar.mutatingWebhook.enabled=true"], "webhook missing CA", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${TEST_DIGEST}`, "--set", "server.sslInsecureSkipVerify=true"], "sensor sslInsecureSkipVerify=true", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${TEST_DIGEST}`, "--set", "networkPolicy.allowEgressCidrs={169.254.169.254/32}"], "sensor IMDS egress CIDR", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${TEST_DIGEST}`, "--set", "networkPolicy.allowEgressCidrs={127.0.0.1/32}"], "sensor loopback egress CIDR", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${TEST_DIGEST}`, "--set", "networkPolicy.allowEgressCidrs={\"\"}"], "sensor empty egress CIDR", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${TEST_DIGEST}`, "--set", "networkPolicy.serverNamespace=", "--set", "networkPolicy.allowEgressCidrs={}"], "sensor empty networkPolicy targets", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${TEST_DIGEST}`, "--set", "daemonset.pinBpfMaps=false", "--set", "daemonset.kernelObject.path=/usr/lib/grdr/kernel.o", "--set", "daemonset.kernelObject.manifestPublicKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="], "sensor kernelObject with pinBpfMaps=false", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${TEST_DIGEST}`, "--set", "daemonset.seccheck.enabled=true", "--set", "daemonset.mountCriSocket=false"], "sensor seccheck without the CRI socket", errors);
  for (const [value, desc] of [
    ["daemonset.stateHostPath=/var/lib/grdr", "sensor stateHostPath on the endpoint packages' directory"],
    ["daemonset.stateHostPath=/var/lib/grdr/node", "sensor stateHostPath under the endpoint packages' directory"],
    ["daemonset.stateHostPath=/etc", "sensor stateHostPath on a system directory"],
    ["daemonset.stateHostPath=/etc/grdr", "sensor stateHostPath under /etc"],
    ["daemonset.stateHostPath=/var/lib/./grdr-x", "sensor stateHostPath with a dot segment"],
    ["daemonset.seccheck.hostDir=/var", "sensor seccheck.hostDir on a system directory"],
    ["daemonset.seccheck.hostDir=/run/grdr/../etc", "sensor seccheck.hostDir traversal"],
    ["daemonset.seccheck.hostDir=run/grdr", "sensor relative seccheck.hostDir"],
  ]) {
    assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${TEST_DIGEST}`, "--set", value], desc, errors);
  }
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${TEST_DIGEST}`, "--set", "daemonset.hostNetwork=true", "--set", "daemonset.dnsInterposer.listen=10.0.0.5:53", "--set", "daemonset.dnsInterposer.upstream=10.0.0.10:53", "--set", "daemonset.dnsInterposer.cgroup=/sys/fs/cgroup/x"], "sensor DNS interposer on a node address in the host network", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${TEST_DIGEST}`, "--set", "daemonset.stateHostPath=/var/lib/../etc"], "sensor stateHostPath traversal", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${TEST_DIGEST}`, "--set", "daemonset.stateHostPath=relative/state"], "sensor relative stateHostPath", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${TEST_DIGEST}`, "--set", "daemonset.mountCriSocket=true", "--set", "daemonset.criSocketPath=/run/../etc/passwd"], "sensor criSocketPath traversal", errors);

  const kernelSensorOut = mustCommand("helm", [
    "template", "kernel-sensor", "deploy/helm/grdr-node-sensor",
    "--set", `image.digest=${TEST_DIGEST}`,
    "--set", "daemonset.pinBpfMaps=true",
    "--set", "daemonset.kernelObject.path=/usr/lib/grdr/kernel.o",
    "--set", "daemonset.kernelObject.manifestPublicKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "--set", "daemonset.mountCriSocket=true",
    "--set", "daemonset.criSocketPath=/run/crio/crio.sock",
    "--set", "server.pinnedKeys[0]=checkin-reply:fleet-key=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
  ]);
  if (!kernelSensorOut.includes("- NET_ADMIN")) {
    errors.push("grdr-node-sensor with kernelObject must add NET_ADMIN capability");
  }
  if (!kernelSensorOut.includes("mountPath: /sys/fs/cgroup") || !kernelSensorOut.includes("path: /sys/fs/cgroup")) {
    errors.push("grdr-node-sensor with mountKernelFs must mount host /sys/fs/cgroup");
  }
  if (!kernelSensorOut.includes("mountPath: /sys/fs/bpf") || kernelSensorOut.includes("mountPath: /sys/fs/bpf/grdr") || /path: \/sys\/fs\/bpf\s+type: DirectoryOrCreate/.test(kernelSensorOut)) {
    errors.push("grdr-node-sensor with pinBpfMaps=true must mount host /sys/fs/bpf directly without DirectoryOrCreate sub-mount");
  }
  if (!kernelSensorOut.includes('mountPath: "/run/crio/crio.sock"') || !kernelSensorOut.includes('path: "/run/crio/crio.sock"')) {
    errors.push("grdr-node-sensor must mount cri-socket at configured daemonset.criSocketPath");
  }
  if (!kernelSensorOut.includes("checkin-reply:fleet-key=") || !kernelSensorOut.includes("kernel-object:grdr-kernel-object-manifest=")) {
    errors.push("grdr-node-sensor must pass server.pinnedKeys alongside kernel-object pinned key");
  }
  if (!/- name: state\s+hostPath:\s+path: "\/var\/lib\/grdr-node-sensor\/kernel-sensor"\s+type: DirectoryOrCreate/.test(kernelSensorOut) || /- name: state\s+emptyDir/.test(kernelSensorOut)) {
    errors.push("grdr-node-sensor must keep /var/lib/grdr on a node directory of its own release so identity, epoch and spool survive Pod restarts");
  }
  if (!/- name: cri-socket\s+hostPath:\s+path: "[^"]+"\s+type: ""/.test(kernelSensorOut)) {
    errors.push("grdr-node-sensor must mount the CRI socket without a Socket type check, so a node of another runtime still starts");
  }
  if (!kernelSensorOut.includes("hostPID: true") || !kernelSensorOut.includes("hostNetwork: false") || !kernelSensorOut.includes("name: cri-socket")) {
    errors.push("grdr-node-sensor defaults must run in node-sensor mode: hostPID, CRI socket, own network namespace");
  }

  const hostNetSensorOut = mustCommand("helm", [
    "template", "seccheck-sensor", "deploy/helm/grdr-node-sensor",
    "--set", `image.digest=${TEST_DIGEST}`,
    "--set", "daemonset.hostNetwork=true",
    "--set", "daemonset.kernelObject.path=/usr/lib/grdr/grdr-kernel-object.o",
    "--set", "daemonset.kernelObject.manifestPublicKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "--set", "daemonset.seccheck.enabled=true",
    "--set", "mode=hybrid", "--set", "sidecar.enabled=true",
  ]);
  if (!hostNetSensorOut.includes("hostNetwork: true") || !hostNetSensorOut.includes("dnsPolicy: ClusterFirstWithHostNet")) {
    errors.push("grdr-node-sensor daemonset.hostNetwork must join the host network and keep cluster DNS");
  }
  if (!hostNetSensorOut.includes('value: "/run/grdr/seccheck/seccheck.sock"') || !/- name: seccheck\s+hostPath:\s+path: "\/run\/grdr"/.test(hostNetSensorOut)) {
    errors.push("grdr-node-sensor seccheck must name its socket under the node directory it mounts");
  }
  if (!/GRDR_SECCHECK_PEER_EXES\s+value: "runsc"/.test(hostNetSensorOut) || !/GRDR_SECCHECK_RUNTIME_HANDLERS\s+value: "runsc"/.test(hostNetSensorOut) || !hostNetSensorOut.includes("- SYS_PTRACE")) {
    errors.push("grdr-node-sensor seccheck must name the sandbox executables and runtime handlers it binds peers to, with CAP_SYS_PTRACE to read a peer's executable");
  }
  if (!/GRDR_HOST_NETWORK\s+value: "true"/.test(hostNetSensorOut)) {
    errors.push("grdr-node-sensor hostNetwork must tell the daemon, so its DNS front listens on loopback only");
  }
  if (!/initContainers:\s+- name: grdr-node-sensor[\s\S]*?restartPolicy: Always/.test(hostNetSensorOut)) {
    errors.push("grdr-node-sensor sandbox template must declare the sensor as a native sidecar initContainer");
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

function checkPackagingUnits(errors) {
  for (const svc of [
    "deploy/packaging/systemd/grdr-daemon.service",
    "deploy/packaging/systemd/grdr-server.service",
    "deploy/packaging/systemd/user/grdr-daemon.service",
  ]) {
    const txt = readRel(svc);
    if (!txt.includes("[Unit]") || !txt.includes("[Service]") || !txt.includes("[Install]")) {
      errors.push(`${svc}: missing required systemd sections`);
    }
    const execLine = txt.match(/^ExecStart=(.+)$/m);
    if (!execLine || !execLine[1].startsWith("/")) errors.push(`${svc}: ExecStart must be an absolute path`);
    if (!txt.includes("NoNewPrivileges=true")) errors.push(`${svc}: missing NoNewPrivileges=true`);
  }
  const decideSock = readRel("deploy/packaging/systemd/grdr-decide.socket");
  if (!decideSock.includes("SocketMode=0666") || !decideSock.includes("SocketUser=root") || !decideSock.includes("SocketGroup=root")) {
    errors.push("deploy/packaging/systemd/grdr-decide.socket: must enforce SocketMode=0666 and root:root matching peer_transport.rs");
  }
  const localSock = readRel("deploy/packaging/systemd/grdr-local.socket");
  if (!localSock.includes("SocketMode=0660") || !localSock.includes("SocketGroup=grdr")) {
    errors.push("deploy/packaging/systemd/grdr-local.socket: must enforce SocketMode=0660 and SocketGroup=grdr");
  }
  const sysusers = readRel("deploy/packaging/systemd/sysusers.d/grdr.conf");
  if (!sysusers.includes("u grdr 65532") || !sysusers.includes("u grdr-engine") || !sysusers.includes("u grdr-uplink") || sysusers.includes("grdr-server")) {
    errors.push("deploy/packaging/systemd/sysusers.d/grdr.conf: must define grdr, grdr-engine, and grdr-uplink only");
  }
  const sysusersServer = readRel("deploy/packaging/systemd/sysusers.d/grdr-server.conf");
  if (!sysusersServer.includes("u grdr-server") || sysusersServer.includes("grdr-engine")) {
    errors.push("deploy/packaging/systemd/sysusers.d/grdr-server.conf: must define grdr-server account cleanly");
  }
  for (const nfpm of ["deploy/packaging/deb/nfpm.yaml", "deploy/packaging/rpm/nfpm.yaml"]) {
    const txt = readRel(nfpm);
    if (!txt.includes("bubblewrap") || !txt.includes("socat") || !txt.includes("owner: root")) {
      errors.push(`${nfpm}: missing bubblewrap/socat weak deps or root ownership on /run/guardrails and /var/lib/grdr`);
    }
  }
  for (const nfpmSrv of ["deploy/packaging/deb/nfpm-server.yaml", "deploy/packaging/rpm/nfpm-server.yaml"]) {
    const txt = readRel(nfpmSrv);
    if (!txt.includes("owner: grdr-server") || !txt.includes("/etc/grdr-server")) {
      errors.push(`${nfpmSrv}: must isolate /etc/grdr-server and /var/lib/grdr-server under grdr-server`);
    }
    if (!txt.includes('dst: "/usr/libexec/grdr-server/grdr"')) {
      errors.push(`${nfpmSrv}: must include the server setup CLI`);
    }
  }
  const mc = readRel("deploy/packaging/macos-pkg/mobileconfig/com.guardrailshq.grdr.mobileconfig");
  if (mc.includes("TEAMID0000") || mc.includes("example.invalid")) {
    errors.push("com.guardrailshq.grdr.mobileconfig: must not contain TEAMID0000 or example.invalid placeholders");
  }
  const wxs = readRel("deploy/packaging/wix/Package.wxs");
  if (!wxs.includes('Hidden="yes"') || wxs.includes("MsiHiddenProperties") || !wxs.includes("Administrators")) {
    errors.push("deploy/packaging/wix/Package.wxs: missing Hidden properties, no duplicate MsiHiddenProperties, or DataDir ACLs");
  }
  if (!/<Environment\b[^>]*Name="PATH"[^>]*Value="\[BinDir\]"[^>]*System="yes"/.test(wxs)) {
    errors.push('deploy/packaging/wix/Package.wxs: missing machine PATH Environment element for [BinDir]');
  }
  const decl = JSON.parse(readRel("deploy/packaging/windows/grdr-services.json"));
  const wxsServiceInstallCount = (wxs.match(/<ServiceInstall\b/g) || []).length;
  const wxsServiceSidCount = (wxs.match(/<ServiceConfig\b[^>]*ServiceSid=/g) || []).length;
  if (wxsServiceInstallCount !== decl.services.length || wxsServiceSidCount !== decl.services.length) {
    errors.push("deploy/packaging/wix/Package.wxs: ServiceInstall and ServiceConfig ServiceSid count must match grdr-services.json");
  }
  if (/\b(?:Account|Name|User|ServiceSid)="(?:LocalSystem|NT SERVICE\\|grdr-daemon|grdr-engine|grdr-uplink|grdr-proxy|restricted|unrestricted)/.test(wxs)
    || /worker-service-aces\.wxi/.test(wxs)
    || wxs.includes('Name="Guardrails ADR"')
    || wxs.includes('Manufacturer="Loonaro"')) {
    errors.push("deploy/packaging/wix/Package.wxs: must derive service names, accounts, SID types, brand metadata, and per-service ACEs from generated .wxi");
  }
  if (!/<Feature[^>]*Id="Core"[^>]*Level="1"[^>]*AllowAbsent="no"/.test(wxs)) {
    errors.push('deploy/packaging/wix/Package.wxs: Feature Core must require Level="1" AllowAbsent="no"');
  }
  const features = new Map();
  for (const [, attrs] of wxs.matchAll(/<Feature\b([^>]*)>/g)) {
    const id = attrs.match(/\bId="([^"]+)"/)?.[1];
    const level = attrs.match(/\bLevel="(\d+)"/)?.[1];
    if (id && level !== undefined) features.set(id, Number(level));
  }
  for (const opt of ["Proxy", "Tray", "Desktop"]) {
    const level = features.get(opt);
    if (level === undefined || level <= 1) {
      errors.push(`deploy/packaging/wix/Package.wxs: optional feature ${opt} must use opt-in Level > 1`);
    }
  }
  const installLayoutRs = readRel("crates/grdr-wire/src/install_layout.rs");
  const daemonLoopsRs = readRel("programs/grdr-daemon/src/runtime_loops/worker_discovery.rs");
  if (!installLayoutRs.includes('"/usr/libexec"') || !daemonLoopsRs.includes("discover_trusted_worker_with_layout")) {
    errors.push("daemon worker lookup: missing /usr/libexec layout integration");
  }
  for (const nfpmPath of ["deploy/packaging/deb/nfpm.yaml", "deploy/packaging/rpm/nfpm.yaml"]) {
    const txt = readRel(nfpmPath);
    for (const worker of ["grdr-daemon", "grdr-engine", "grdr-uplink", "grdr-updater", "grdr-proxy", "grdr-infer"]) {
      const m = txt.match(new RegExp(`src:\\s*"\\$\\{GRDR_BIN_DIR\\}/${worker}"\\s*\\n\\s*dst:\\s*"([^"]+)"`));
      if (!m) {
        errors.push(`${nfpmPath}: missing ${worker} packaging entry`);
      } else if (m[1] !== `/usr/bin/${worker}` && m[1] !== `/usr/libexec/grdr/${worker}`) {
        errors.push(`${nfpmPath}: ${worker} dst ${m[1]} is outside daemon search layout`);
      }
    }
  }
  const rpmPre = readRel("deploy/packaging/rpm/scripts/preremove.sh");
  const rpmPreCode = rpmPre.replace(/^\s*#.*$/gm, "");
  if (!rpmPreCode.includes("-eq 0") || rpmPreCode.includes("-ge 1")) {
    errors.push("deploy/packaging/rpm/scripts/preremove.sh: must only stop/disable on erase ($1 -eq 0), never on upgrade");
  }
  for (const postPath of ["deploy/packaging/deb/scripts/postinstall.sh", "deploy/packaging/rpm/scripts/postinstall.sh"]) {
    const postTxt = readRel(postPath);
    for (const req of [
      "systemctl start grdr-decide.socket grdr-local.socket grdr-daemon.service",
      "systemctl restart grdr-daemon.service",
      "--prepare-handover",
      "install.toml",
      "start",
    ]) {
      if (!postTxt.includes(req)) {
        errors.push(`${postPath}: missing lifecycle requirement ${req}`);
      }
    }
  }
  const launchdDaemon = readRel("deploy/packaging/launchd/com.guardrailshq.grdr.daemon.plist");
  if (launchdDaemon.includes("--config")) {
    errors.push("deploy/packaging/launchd/com.guardrailshq.grdr.daemon.plist: remove unsupported --config flag");
  }
}

const ROOT_CONTEXT_CONTAINERFILES = [
  "deploy/docker/Containerfile.server",
  "deploy/docker/Containerfile.node-sensor",
  "deploy/release/fips/Containerfile.server-fips",
];

function parentGlobs(path) {
  const parts = path.split("/");
  return parts.map((_, i) => `${parts.slice(0, i + 1).join("/")}/**`);
}

function eventPaths(workflow, event) {
  const lines = workflow.split(/\r?\n/);
  const start = lines.indexOf(`  ${event}:`);
  if (start < 0) return [];
  const paths = [];
  for (const line of lines.slice(start + 1)) {
    if (line !== "" && !line.startsWith("    ")) break;
    const m = /^\s+- "([^"]+)"$/.exec(line);
    if (m) paths.push(m[1]);
  }
  return paths;
}

function initCommand(text, origin) {
  const joined = text.replace(/\\\r?\n\s*/g, " ");
  const m = joined.match(/server init [^\n|`]*/);
  return m ? m[0].replaceAll(origin, "<origin>").replace(/\s+/g, " ").trim() : null;
}

function stageLines(text, stageName) {
  const lines = text.split(/\r?\n/);
  const marker = ` as ${stageName.toLowerCase()}`;
  const start = lines.findIndex((line) => {
    const lower = line.trim().toLowerCase();
    return lower.startsWith("from ") && (lower.endsWith(marker) || lower.includes(`${marker} `));
  });
  if (start < 0) return null;
  const rest = lines.slice(start + 1);
  const nextFrom = rest.findIndex((line) => /^FROM\s/i.test(line));
  return nextFrom < 0 ? rest : rest.slice(0, nextFrom);
}

// One list of build inputs: .dockerignore. Every image copies from it as a whole, and the images
// workflow rebuilds when anything on it changes.
function checkImageBuildContext(errors) {
  const allowed = readRel(".dockerignore")
    .split(/\r?\n/)
    .filter((line) => line.startsWith("!"))
    .map((line) => line.slice(1).trim());
  const workflow = readRel(".github/workflows/images.yml");
  const pull = eventPaths(workflow, "pull_request");
  const push = eventPaths(workflow, "push");
  if (JSON.stringify(pull) !== JSON.stringify(push)) {
    errors.push(".github/workflows/images.yml: pull_request and push must list the same paths");
  }
  const required = [
    ...allowed.map((entry) => [entry, [entry, ...parentGlobs(entry)]]),
    ...ROOT_CONTEXT_CONTAINERFILES.map((file) => [file, [`${file.replace(/\/[^/]+$/, "")}/**`]]),
    ["deploy/compose", ["deploy/compose/**"]],
    [".dockerignore", [".dockerignore"]],
    [".github/workflows/images.yml", [".github/workflows/images.yml"]],
  ];
  for (const [what, accepted] of required) {
    if (!pull.some((path) => accepted.includes(path))) {
      errors.push(`.github/workflows/images.yml: no path filter covers ${what}`);
    }
  }
  for (const file of ROOT_CONTEXT_CONTAINERFILES) {
    const rustStage = stageLines(readRel(file), "rust-builder");
    const copies = (rustStage ?? []).filter((line) => /^COPY\s/.test(line) && !line.includes("--from="));
    const handKept = copies.filter((line) => /\b(?:Cargo\.toml|crates|programs|contracts|bpf|packs|spec)\b/.test(line));
    const whole = copies.filter((line) => {
      const words = line.split(" ");
      return words.slice(1, -2).every((word) => word.startsWith("--exclude=")) && words.slice(-2).join(" ") === ". ./";
    });
    if (!rustStage || handKept.length > 0 || whole.length !== 1) {
      errors.push(`${file}: the Rust stage must take the build context whole with "COPY . ./", not a hand-kept folder list`);
    }
  }
  const composeInit = initCommand(readRel("deploy/compose/README.md"), "https://guardrails.example.com:8443");
  const ciInit = initCommand(workflow, '"$SERVER_ORIGIN"');
  if (!composeInit || composeInit !== ciInit) {
    errors.push("deploy/compose/README.md: the setup command must match the one in .github/workflows/images.yml");
  }
}

function replicaArgs(profile) {
  const args = [
    "--set", `image.digest=${TEST_DIGEST}`, "--set", `profile=${profile}`,
    "--set", "secrets.bootstrapExistingSecret=console-sec", "--set", "operator.existingSecret=op-sec",
    "--set", "secrets.tlsExistingSecret=api-tls", "--set", "operator.tlsExistingSecret=ops-tls",
    "--set", "publicUrl=https://app.example.invalid",
  ];
  if (profile !== "embedded") args.push("--set", "storage.database.existingSecret=db-sec");
  if (profile === "distributed") args.push("--set", "storage.nats.url=tls://nats.example.invalid:4222");
  return args;
}

// contracts/support.toml [platform.replica_safe] is the one list of profiles that may run
// more than one server replica; the chart's template is generated from it and refuses more
// for any other profile.
function checkReplicaSafety(errors) {
  const table = parseSimpleToml(readRel("contracts/support.toml")).platform?.replica_safe ?? {};
  const profiles = Object.keys(table).sort();
  const safe = replicaSafeProfiles(ROOT);
  const schemaProfiles = JSON.parse(readRel("deploy/helm/grdr-server/values.schema.json")).properties.profile.enum;
  if (JSON.stringify([...schemaProfiles].sort()) !== JSON.stringify(profiles)) {
    errors.push("contracts/support.toml [platform.replica_safe] must name every grdr-server chart profile");
  }
  if (readRel(REPLICA_TPL).replace(/\r\n/g, "\n") !== renderReplicaTpl(safe)) {
    errors.push(`${REPLICA_TPL}: stale; run node scripts/gen-replica-profiles.mjs`);
  }
  for (const profile of profiles) {
    const args = ["template", "r", "deploy/helm/grdr-server", ...replicaArgs(profile), "--set", "replicaCount=2"];
    if (safe.includes(profile)) {
      try {
        mustCommand("helm", args);
      } catch (err) {
        errors.push(`grdr-server must render two replicas for the replica-safe ${profile} profile: ${err.message}`);
      }
      continue;
    }
    assertCommandFails("helm", args, `${profile} profile with two replicas`, errors, "runs one server replica");
    assertCommandFails("helm", ["template", "r", "deploy/helm/grdr-server", ...replicaArgs(profile),
      "--set", "autoscaling.enabled=true"], `${profile} profile with autoscaling`, errors, "runs one server replica");
    if (profile !== "embedded") {
      const rendered = mustCommand("helm", ["template", "r", "deploy/helm/grdr-server", ...replicaArgs(profile)]);
      if (!/strategy:\s*type: Recreate/.test(rendered)) {
        errors.push(`grdr-server ${profile} profile must upgrade its one server pod with the Recreate strategy`);
      }
      for (const surge of ["0", "1"]) {
        assertCommandFails("helm", ["template", "r", "deploy/helm/grdr-server", ...replicaArgs(profile),
          "--set", "upgrade.strategy=RollingUpdate", "--set", `upgrade.maxSurge=${surge}`, "--set", "upgrade.maxUnavailable=1"],
        `${profile} profile rolling with maxSurge ${surge}`, errors, "must not start a second pod");
      }
    }
  }

  // A profile marked replica-safe renders several replicas with a budget and an autoscaler.
  const dir = mkdtempSync(join(tmpdir(), "grdr-chart-"));
  try {
    const chart = join(dir, "grdr-server");
    cpSync(join(ROOT, "deploy/helm/grdr-server"), chart, { recursive: true });
    writeFileSync(join(chart, "templates/_replicas.tpl"), renderReplicaTpl(profiles));
    const out = mustCommand("helm", ["template", "r", chart, ...replicaArgs("ha"),
      "--set", "replicaCount=2", "--set", "autoscaling.enabled=true"]);
    if (!out.includes("kind: PodDisruptionBudget") || !out.includes("kind: HorizontalPodAutoscaler")) {
      errors.push("grdr-server replica-safe profile must render a PodDisruptionBudget and HorizontalPodAutoscaler");
    }
    if (!/type: RollingUpdate\s*rollingUpdate:\s*maxSurge: 1\s*maxUnavailable: 0/.test(out)) {
      errors.push("grdr-server replica-safe profile must roll with maxSurge 1 and maxUnavailable 0 by default");
    }
    assertCommandFails("helm", ["template", "r", chart, ...replicaArgs("ha"), "--set", "replicaCount=2",
      "--set", "upgrade.maxSurge=0", "--set", "upgrade.maxUnavailable=0"],
    "replica-safe profile rolling with maxSurge 0 and maxUnavailable 0", errors, "never replaces a pod");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function main() {
  const errors = [];
  for (const rel of REQUIRED_FILES) {
    if (!existsSync(join(ROOT, rel))) errors.push(`missing required artifact: ${rel}`);
  }
  const allDeployFiles = walkFiles(join(ROOT, "deploy")).map((f) => relative(ROOT, f).replace(/\\/g, "/"));
  const targetFiles = [...new Set([...REQUIRED_FILES, ...allDeployFiles, "scripts/verify-deploy-artifacts.mjs"])].filter((p) =>
    existsSync(join(ROOT, p)),
  );

  checkHygiene(errors, targetFiles);
  checkTomlAndSchemas(errors, findPython());
  checkContainersAndCompose(errors);
  checkKernelObjectHandoff(errors);
  checkDanglingReferences(errors);
  checkImageBuildContext(errors);
  checkHelmCharts(errors);
  checkReplicaSafety(errors);
  checkTerraformModules(errors);
  checkPackagingUnits(errors);

  if (errors.length > 0) {
    for (const e of errors) process.stderr.write(`ERROR: ${e}\n`);
    process.exitCode = 1;
    return;
  }
  process.stdout.write(`verify-deploy-artifacts: PASS (${targetFiles.length} artifacts verified)\n`);
}

main();
