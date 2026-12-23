// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Renders both Helm charts for the install shapes they support and validates every manifest with
// kubeconform against each Kubernetes version in contracts/support.toml.
//
// KUBECONFORM is the command that runs kubeconform with the manifests on standard input, for
// example "kubeconform" or "docker run --rm -i ghcr.io/yannh/kubeconform@sha256:<digest>".

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { parseSimpleToml } from "./toml-parse.mjs";

const ROOT = resolve(import.meta.dirname, "..");
const DIGEST = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const SERVER = "deploy/helm/grdr-server";
const SENSOR = "deploy/helm/grdr-node-sensor";

const SERVER_INSTALL = [
  "--set", `image.digest=${DIGEST}`,
  "--set", "publicUrl=https://grdr.example.invalid",
  "--set", "existingSecret=grdr",
  "--set", "secrets.tlsExistingSecret=console-tls",
  "--set", "operator.tlsExistingSecret=operator-tls",
];
const SERVER_HA_WITH_INGRESS = [
  "--set", "profile=ha",
  "--set", "storage.database.existingSecret=database",
  "--set", "networkPolicy.allowEgressNamespaces[0]=postgres",
  "--set", "metrics.enabled=true",
  "--set", "ingress.enabled=true", "--set", "ingress.host=grdr.example.invalid",
  "--set", "ingress.tls.secretName=console-tls", "--set", "ingress.proxyTlsExistingSecret=console-backend-ca",
  "--set", "operator.ingress.enabled=true", "--set", "operator.ingress.host=ops.grdr.example.invalid",
  "--set", "operator.ingress.tls.secretName=operator-tls",
  "--set", "operator.ingress.proxyTlsExistingSecret=operator-backend-ca",
  "--set", "operator.ingress.allowCidrs[0]=203.0.113.0/24",
];
const SENSOR_INSTALL = ["--set", `image.digest=${DIGEST}`];
const SENSOR_HYBRID = [
  "--set", "mode=hybrid",
  "--set", "sidecar.enabled=true",
  "--set", "sidecar.validatingPolicy.enabled=true",
  "--set", "sidecar.mutatingWebhook.enabled=true",
  "--set", "sidecar.mutatingWebhook.certManagerInjectCAFrom=grdr-sensor/webhook-cert",
];
const RENDERS = [
  { name: "server embedded", chart: SERVER, args: SERVER_INSTALL },
  { name: "server ha with ingress", chart: SERVER, args: [...SERVER_INSTALL, ...SERVER_HA_WITH_INGRESS] },
  { name: "node sensor daemonset", chart: SENSOR, args: SENSOR_INSTALL },
  { name: "node sensor hybrid", chart: SENSOR, args: [...SENSOR_INSTALL, ...SENSOR_HYBRID] },
];

function supportedKubernetesVersions() {
  const support = parseSimpleToml(readFileSync(join(ROOT, "contracts/support.toml"), "utf8"));
  return support.platform.kubernetes.supported_versions.map((version) => `${version}.0`);
}

function resolveRenderedDir() {
  if (process.env.GRDR_RENDERED_DIR) {
    return { dir: resolve(process.env.GRDR_RENDERED_DIR), cleanup: false };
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

function render(renderedDir, { chart, args }) {
  return execFileSync("helm", ["template", "kubeconform-check", join(renderedDir, chart), ...args], {
    cwd: ROOT,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function parseCommand(command) {
  const args = [];
  let current = "";
  let quote = null;
  let hasToken = false;
  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i];
    if (quote !== null) {
      if (ch === quote) {
        quote = null;
      } else if (ch === "\\" && quote === '"' && i + 1 < command.length) {
        i += 1;
        current += command[i];
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      hasToken = true;
    } else if (/\s/.test(ch)) {
      if (hasToken) {
        args.push(current);
        current = "";
        hasToken = false;
      }
    } else {
      current += ch;
      hasToken = true;
    }
  }
  if (quote !== null) {
    throw new Error("KUBECONFORM contains an unclosed quote");
  }
  if (hasToken) {
    args.push(current);
  }
  return args;
}

function validate(command, version, manifests) {
  const parsed = parseCommand(command);
  if (parsed.length === 0) {
    throw new Error("KUBECONFORM command is empty");
  }
  const [program, ...flags] = parsed;
  return execFileSync(program, [...flags, "-strict", "-summary", "-kubernetes-version", version, "-"], {
    cwd: ROOT,
    encoding: "utf8",
    input: manifests,
    stdio: ["pipe", "pipe", "pipe"],
  });
}

function main() {
  const command = process.env.KUBECONFORM;
  if (!command) {
    console.error("verify-helm-kubeconform: set KUBECONFORM to the command that runs kubeconform");
    process.exitCode = 2;
    return;
  }
  const { dir: renderedDir, cleanup } = resolveRenderedDir();
  const failures = [];
  try {
    for (const entry of RENDERS) {
      let manifests;
      try {
        manifests = render(renderedDir, entry);
      } catch (err) {
        failures.push(`${entry.name}: helm template failed: ${err.stderr || err.message}`);
        continue;
      }
      for (const version of supportedKubernetesVersions()) {
        try {
          console.log(`${entry.name} on Kubernetes ${version}: ${validate(command, version, manifests).trim()}`);
        } catch (err) {
          failures.push(`${entry.name} on Kubernetes ${version}: ${err.stdout || ""}${err.stderr || err.message}`);
        }
      }
    }
  } finally {
    if (cleanup) rmSync(renderedDir, { recursive: true, force: true });
  }
  if (failures.length > 0) {
    console.error(failures.join("\n"));
    process.exitCode = 1;
    return;
  }
  console.log("verify-helm-kubeconform: PASS");
}

main();
