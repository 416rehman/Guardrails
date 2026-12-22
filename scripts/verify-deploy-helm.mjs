// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Verifies Helm charts, network policies, ingress TLS/mTLS, and replica-safety profiles.

import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";

import { REPLICA_TPL, renderReplicaTpl, replicaSafeProfiles } from "./gen-replica-profiles.mjs";
import { parseSimpleToml } from "./toml-parse.mjs";

const DISALLOWED_EGRESS_CIDRS = [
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
];

const DISALLOWED_OPERATOR_CIDRS = [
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
];

const BAD_SENSOR_PATH_CASES = [
  ["daemonset.stateHostPath=/var/lib/grdr", "sensor stateHostPath on the endpoint packages' directory"],
  ["daemonset.stateHostPath=/var/lib/grdr/node", "sensor stateHostPath under the endpoint packages' directory"],
  ["daemonset.stateHostPath=/etc", "sensor stateHostPath on a system directory"],
  ["daemonset.stateHostPath=/etc/grdr", "sensor stateHostPath under /etc"],
  ["daemonset.stateHostPath=/var/lib/./grdr-x", "sensor stateHostPath with a dot segment"],
  ["daemonset.seccheck.hostDir=/var", "sensor seccheck.hostDir on a system directory"],
  ["daemonset.seccheck.hostDir=/run/grdr/../etc", "sensor seccheck.hostDir traversal"],
  ["daemonset.seccheck.hostDir=run/grdr", "sensor relative seccheck.hostDir"],
];

const EGRESS_ARGS = ["--set", "networkPolicy.allowEgressNamespaces[0]=postgres"];
const OPERATOR_INGRESS_ALLOW_ARGS = ["--set", "operator.ingress.allowCidrs[0]=203.0.113.0/24"];

function replicaArgs(profile, testDigest) {
  const args = [
    "--set", `image.digest=${testDigest}`, "--set", `profile=${profile}`,
    "--set", "existingSecret=server-sec",
    "--set", "secrets.tlsExistingSecret=api-tls", "--set", "operator.tlsExistingSecret=ops-tls",
    "--set", "publicUrl=https://app.example.invalid",
  ];
  if (profile !== "embedded") args.push("--set", "storage.database.existingSecret=db-sec", ...EGRESS_ARGS);
  if (profile === "distributed") args.push("--set", "storage.nats.url=tls://nats.example.invalid:4222");
  return args;
}

export function checkHelmCharts(ctx, errors) {
  const { root, testDigest, zeroDigest, readRel, walkFiles, mustCommand, assertCommandFails } = ctx;
  const consoleCredentials = ["--set", "existingSecret=server-sec"];
  const consoleTlsArgs = ["--set", "secrets.tlsExistingSecret=api-tls"];
  const serverTlsArgs = [...consoleTlsArgs, "--set", "operator.tlsExistingSecret=ops-tls"];
  const publicUrlArgs = ["--set", "publicUrl=https://app.example.invalid"];
  for (const chart of ["grdr-server", "grdr-node-sensor"]) {
    const base = `deploy/helm/${chart}`;
    const valuesTxt = readRel(`${base}/values.yaml`);
    if (/^\s*tag\s*:/m.test(valuesTxt)) errors.push(`${base}/values.yaml: tag field forbidden; pin digest only`);
    if (valuesTxt.includes(zeroDigest)) errors.push(`${base}/values.yaml: zero placeholder digest forbidden`);
    if (!valuesTxt.includes("imageRegistry:")) errors.push(`${base}/values.yaml: missing global.imageRegistry`);

    for (const full of walkFiles(join(root, base, "templates"))) {
      const rel = relative(root, full).replace(/\\/g, "/");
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

    mustCommand("helm", ["lint", base]);
    const lintArgs = ["lint", base, "--set", `image.digest=${testDigest}`];
    if (chart === "grdr-server") {
      lintArgs.push(
        ...consoleCredentials,
        ...serverTlsArgs,
        ...publicUrlArgs,
      );
    }
    mustCommand("helm", lintArgs);
  }

  const embeddedOut = mustCommand("helm", [
    "template", "test", "deploy/helm/grdr-server",
    "--set", `image.digest=${testDigest}`,
    "--set", "profile=embedded",
    "--set", "storage.embedded.persistence.enabled=false",
    ...consoleCredentials,
    ...OPERATOR_INGRESS_ALLOW_ARGS,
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
    "--set", `image.digest=${testDigest}`,
    "--set", "profile=ha",
    ...consoleCredentials,
    "--set", "storage.database.existingSecret=db-sec",
    ...EGRESS_ARGS,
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
  for (const key of ["api-token", "enroll-token", "operator-token"]) {
    if (!haOut.includes("name: server-sec") || !haOut.includes(`key: ${key}`)) {
      errors.push(`grdr-server must pass the ${key} from existingSecret to the server`);
    }
  }
  const haNetPol = (haOut.split("kind: NetworkPolicy")[1] || "").split(/\r?\n---/)[0];
  if (haNetPol.includes("port: 44444")) {
    errors.push("grdr-server must default-deny operator port 44444 when operator.ingress.enabled is false");
  }
  const operatorMtlsArgs = [
    "template", "mtls", "deploy/helm/grdr-server",
    "--set", `image.digest=${testDigest}`,
    "--set", "profile=embedded",
    ...consoleCredentials,
    ...OPERATOR_INGRESS_ALLOW_ARGS,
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
      !/mountPath: \/etc\/grdr\/tls\/console\/tls\.crt\r?\n\s+subPath: tls\.crt\b/.test(operatorMtlsOut) ||
      !/mountPath: \/etc\/grdr\/tls\/console\/tls\.key\r?\n\s+subPath: tls\.key\b/.test(operatorMtlsOut) ||
      !/mountPath: \/etc\/grdr\/tls\/operator\/tls\.crt\r?\n\s+subPath: tls\.crt\b/.test(operatorMtlsOut) ||
      !/mountPath: \/etc\/grdr\/tls\/operator\/tls\.key\r?\n\s+subPath: tls\.key\b/.test(operatorMtlsOut) ||
      !/mountPath: \/etc\/grdr\/tls\/operator-client-ca\/ca\.crt\r?\n\s+subPath: ca\.crt\b/.test(operatorMtlsOut) ||
      /mountPath: \/etc\/grdr\/tls\/(?:console|operator|operator-client-ca)\r?\n/.test(operatorMtlsOut) ||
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
    "--set", `image.digest=${testDigest}`,
    "--set", "profile=embedded",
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
    "set existingSecret to a Secret with the keys api-token, enroll-token",
  );

  const consoleOnlyOut = mustCommand("helm", [
    "template", "test", "deploy/helm/grdr-server",
    "--set", `image.digest=${testDigest}`,
    "--set", "publicUrl=https://app.example.invalid",
    "--set", "operator.enabled=false",
    ...consoleCredentials,
    ...consoleTlsArgs,
  ]);
  if (!consoleOnlyOut.includes("127.0.0.1:44444")) {
    errors.push("grdr-server must bind the disabled Operator listener to loopback");
  }

  const sensorOut = mustCommand("helm", [
    "template", "sensor", "deploy/helm/grdr-node-sensor",
    "--set", `image.digest=${testDigest}`,
    "--set", "mode=hybrid", "--set", "sidecar.enabled=true",
    "--set", "sidecar.validatingPolicy.enabled=true", "--set", "sidecar.mutatingWebhook.enabled=true",
    "--set", "sidecar.mutatingWebhook.certManagerInjectCAFrom=grdr-sensor/webhook-cert",
  ]);
  if (!sensorOut.includes("kind: DaemonSet") || !sensorOut.includes("kind: ValidatingAdmissionPolicy") || !sensorOut.includes("failurePolicy: Ignore")) {
    errors.push("grdr-node-sensor hybrid mode missing DaemonSet, ValidatingAdmissionPolicy, or Ignore webhook");
  }

  const validEmbedded = [...embeddedTlsTemplate, ...consoleCredentials, ...serverTlsArgs, ...publicUrlArgs];
  const haWithoutEgress = [
    "template", "test", "deploy/helm/grdr-server",
    "--set", `image.digest=${testDigest}`,
    "--set", "profile=ha",
    "--set", "storage.database.existingSecret=db-sec",
    ...consoleCredentials,
    ...serverTlsArgs,
  ];
  const haTemplate = [...haWithoutEgress, ...EGRESS_ARGS];
  assertCommandFails("helm", haTemplate, "missing publicUrl without Console ingress", errors,
    "Set publicUrl to the HTTPS Console origin when Console ingress is disabled");
  const validHa = [...haTemplate, ...publicUrlArgs];
  for (const [digest, description] of [["", "empty image.digest"], [zeroDigest, "zero image.digest"]]) {
    assertCommandFails("helm", [...validEmbedded, "--set", `image.digest=${digest}`], description, errors);
  }
  assertCommandFails("helm", [...validEmbedded, "--skip-schema-validation", "--set", "image.digest=latest"],
    "non-digest server image.digest without schema validation", errors, "sha256:<64 hex>");
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--skip-schema-validation", "--set", "image.digest=latest"],
    "non-digest sensor image.digest without schema validation", errors, "sha256:<64 hex>");
  assertCommandFails("helm", [...validEmbedded, "--set", "existingSecret="], "missing existingSecret", errors,
    "set existingSecret to a Secret with the keys api-token, enroll-token");
  assertCommandFails("helm", [...haWithoutEgress, ...publicUrlArgs], "ha without an egress target", errors,
    "set networkPolicy.allowEgressNamespaces or networkPolicy.allowEgressCidrs");
  const operatorIngressArgs = [
    ...validEmbedded, "--set", "operator.ingress.enabled=true", "--set", "operator.ingress.host=ops.example.invalid",
    "--set", "operator.ingress.tls.secretName=ops-tls", "--set", "operator.ingress.proxyTlsExistingSecret=ops-backend-ca",
  ];
  assertCommandFails("helm", operatorIngressArgs, "Operator ingress without an allow-list", errors,
    "set operator.ingress.allowCidrs or operator.ingress.allowNamespaces");
  assertCommandFails("helm", [...operatorIngressArgs, "--set", "operator.ingress.allowNamespaces[0]=ingress-nginx"],
    "Operator ingress allowNamespaces without mTLS", errors,
    "operator.clientCA.existingSecret");
  assertCommandFails("helm", [
    ...operatorIngressArgs,
    "--set", "operator.ingress.allowNamespaces[0]=ingress-nginx",
    "--set", "operator.clientCA.existingSecret=op-ca",
    "--set", "networkPolicy.enabled=false",
  ], "Operator ingress allowNamespaces without NetworkPolicy", errors,
    "networkPolicy.enabled=true");
  for (const [annKey, label] of [
    ["nginx\\.ingress\\.kubernetes\\.io/whitelist-source-range", "nginx whitelist-source-range override"],
    ["NGINX\\.INGRESS\\.KUBERNETES\\.IO/Whitelist-Source-Range", "mixed-case whitelist-source-range override"],
    ["haproxy\\.org/allow-list", "haproxy allow-list override"],
  ]) {
    assertCommandFails("helm", [
      ...operatorIngressArgs,
      ...OPERATOR_INGRESS_ALLOW_ARGS,
      "--set", `operator.ingress.annotations.${annKey}=0.0.0.0/0`,
    ], label, errors, "must not override source allow-list annotation");
  }
  mustCommand("helm", [
    ...operatorIngressArgs,
    "--set", "operator.ingress.allowNamespaces[0]=ingress-nginx",
    "--set", "operator.clientCA.existingSecret=op-ca",
  ]);
  mustCommand("helm", [...operatorIngressArgs, ...OPERATOR_INGRESS_ALLOW_ARGS]);
  assertCommandFails("helm", [...validHa, "--set", "storage.database.existingSecret="], "missing ha database secret", errors);
  assertCommandFails("helm", [...validHa, "--set", "storage.objectStore.dir=/var/lib/grdr/objects"], "overlapping objectStore.dir", errors);
  const s3LakeOut = mustCommand("helm", [
    ...validHa,
    "--set", "storage.objectStore.endpoint=https://s3.example.invalid",
    "--set", "storage.objectStore.bucket=grdr-lake",
    "--set", "storage.objectStore.prefix=prod",
    "--set", "storage.objectStore.region=eu-west-1",
    "--set", "storage.objectStore.existingSecret=s3-creds",
  ]);
  if (!s3LakeOut.includes('bucket = "grdr-lake"') || !s3LakeOut.includes('prefix = "prod"') ||
      !s3LakeOut.includes('region = "eu-west-1"')) {
    errors.push("grdr-server S3 lake configmap must render bucket, prefix, and region");
  }
  if (s3LakeOut.includes("name: object-store-data")) {
    errors.push("grdr-server S3 lake must omit the unused object-store-data volume and mounts");
  }
  if (/key: access-key\s+optional: true/.test(s3LakeOut) ||
      /key: secret-key\s+optional: true/.test(s3LakeOut) ||
      !/key: session-token\s+optional: true/.test(s3LakeOut)) {
    errors.push("grdr-server S3 existingSecret must require access-key and secret-key and make session-token optional");
  }
  assertCommandFails("helm", [...validHa, "--set", "storage.objectStore.prefix=prod"],
    "objectStore.prefix without bucket", errors, "storage.objectStore.prefix requires storage.objectStore.bucket");
  assertCommandFails("helm", [...validHa, "--set", "storage.objectStore.bucket=grdr-lake", "--set", "storage.objectStore.region=eu-west-1"],
    "objectStore.bucket without endpoint", errors, "storage.objectStore.endpoint and storage.objectStore.region must be set");
  assertCommandFails("helm", [...validHa, "--set", "storage.objectStore.bucket=grdr-lake", "--set", "storage.objectStore.endpoint=https://s3.example.invalid"],
    "objectStore.bucket without region", errors, "storage.objectStore.endpoint and storage.objectStore.region must be set");
  assertCommandFails("helm", [...validEmbedded, "--set", "storage.objectStore.bucket=grdr-lake", "--set", "storage.objectStore.endpoint=https://s3.example.invalid", "--set", "storage.objectStore.region=eu-west-1"],
    "objectStore.bucket on embedded profile", errors, "storage.objectStore.bucket is not supported for the embedded profile");
  assertCommandFails("helm", [...validHa, "--set", "storage.objectStore.endpoint=http://s3.example.invalid"],
    "plaintext http objectStore.endpoint", errors, "storage.objectStore.endpoint must use https://");
  assertCommandFails("helm", [
    ...validHa,
    "--set", "storage.database.migrationUrlKey=database-url",
  ], "shared ha database secret key", errors, "storage.database.migrationUrlKey must name a separate Secret key");
  assertCommandFails("helm", [
    ...validHa,
    "--set", "storage.database.operatorUrlKey=database-url",
  ], "operator role sharing the runtime secret key", errors, "storage.database.operatorUrlKey must name a separate Secret key");
  assertCommandFails("helm", [
    ...validHa,
    "--set", "storage.database.operatorUrlKey=migration-url",
  ], "operator role sharing the migration secret key", errors, "storage.database.operatorUrlKey must name a separate Secret key");
  assertCommandFails("helm", [...validEmbedded, "--set", "upgrade.strategy=Recreate"], "embedded Recreate", errors);
  assertCommandFails("helm", [...validHa, "--set", "storage.database.sslMode=require"], "sslMode=require", errors);
  assertCommandFails("helm", [...validHa, "--set", "extraEnv[0].name=GRDR_API_TOKEN", "--set", "extraEnv[0].value=x"], "extraEnv secret override", errors);
  assertCommandFails("helm", [...validHa, "--set", "extraEnv[0].name=LD_PRELOAD", "--set", "extraEnv[0].value=/tmp/evil.so"], "extraEnv LD_PRELOAD", errors);
  assertCommandFails("helm", [...validHa, "--set", "extraEnv[0].name=SSL_CERT_FILE", "--set", "extraEnv[0].value=/tmp/evil.pem"], "extraEnv SSL_CERT_FILE", errors);
  for (const badCidr of DISALLOWED_EGRESS_CIDRS) {
    assertCommandFails("helm", [...validHa, "--set", `networkPolicy.allowEgressCidrs={${badCidr}}`], `server disallowed egress CIDR ${badCidr}`, errors,
      /networkPolicy[./]allowEgressCidrs/);
    assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${testDigest}`, "--set", `networkPolicy.allowEgressCidrs={${badCidr}}`], `sensor disallowed egress CIDR ${badCidr}`, errors);
  }
  for (const badOpCidr of DISALLOWED_OPERATOR_CIDRS) {
    assertCommandFails("helm", [...validHa, "--set", "operator.ingress.enabled=true", "--set", "operator.ingress.host=ops.example.invalid", "--set", "operator.ingress.tls.secretName=ops-tls", "--set", `operator.ingress.allowCidrs={${badOpCidr}}`], `server disallowed operator ingress CIDR ${badOpCidr}`, errors,
      /operator[./]ingress[./]allowCidrs/);
  }
  assertCommandFails("helm", [...validEmbedded, "--set", "ingress.enabled=true", "--set", "ingress.host=Example.Invalid.", "--set", "ingress.tls.secretName=api-tls", "--set", "operator.ingress.enabled=true", "--set", "operator.ingress.host=example.invalid", "--set", "operator.ingress.tls.secretName=ops-tls"], "normalized D-70 host collision", errors,
    "operator.ingress.host must be distinct from ingress.host");
  assertCommandFails("helm", [...validEmbedded, "--set", "ingress.enabled=true", "--set", "ingress.host=app.example.invalid", "--set", "ingress.tls.enabled=false"], "ingress.tls.enabled=false", errors,
    "ingress.tls.enabled must remain true");
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${testDigest}`, "--set", "sidecar.enabled=true", "--set", "sidecar.mutatingWebhook.enabled=true"], "webhook missing CA", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${testDigest}`, "--set", "server.sslInsecureSkipVerify=true"], "sensor sslInsecureSkipVerify=true", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${testDigest}`, "--set", "networkPolicy.allowEgressCidrs={169.254.169.254/32}"], "sensor IMDS egress CIDR", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${testDigest}`, "--set", "networkPolicy.allowEgressCidrs={127.0.0.1/32}"], "sensor loopback egress CIDR", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${testDigest}`, "--set", "networkPolicy.allowEgressCidrs={\"\"}"], "sensor empty egress CIDR", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${testDigest}`, "--set", "networkPolicy.serverNamespace=", "--set", "networkPolicy.allowEgressCidrs={}"], "sensor empty networkPolicy targets", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${testDigest}`, "--set", "daemonset.pinBpfMaps=false", "--set", "daemonset.kernelObject.path=/usr/lib/grdr/kernel.o", "--set", "daemonset.kernelObject.manifestPublicKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="], "sensor kernelObject with pinBpfMaps=false", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${testDigest}`, "--set", "daemonset.seccheck.enabled=true", "--set", "daemonset.mountCriSocket=false"], "sensor seccheck without the CRI socket", errors);
  for (const [value, desc] of BAD_SENSOR_PATH_CASES) {
    assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${testDigest}`, "--set", value], desc, errors);
  }
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${testDigest}`, "--set", "daemonset.hostNetwork=true", "--set", "daemonset.dnsInterposer.listen=10.0.0.5:53", "--set", "daemonset.dnsInterposer.upstream=10.0.0.10:53", "--set", "daemonset.dnsInterposer.cgroup=/sys/fs/cgroup/x"], "sensor DNS interposer on a node address in the host network", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${testDigest}`, "--set", "daemonset.stateHostPath=/var/lib/../etc"], "sensor stateHostPath traversal", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${testDigest}`, "--set", "daemonset.stateHostPath=relative/state"], "sensor relative stateHostPath", errors);
  assertCommandFails("helm", ["template", "t", "deploy/helm/grdr-node-sensor", "--set", `image.digest=${testDigest}`, "--set", "daemonset.mountCriSocket=true", "--set", "daemonset.criSocketPath=/run/../etc/passwd"], "sensor criSocketPath traversal", errors);

  const kernelSensorOut = mustCommand("helm", [
    "template", "kernel-sensor", "deploy/helm/grdr-node-sensor",
    "--set", `image.digest=${testDigest}`,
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
    "--set", `image.digest=${testDigest}`,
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

// contracts/support.toml [platform.replica_safe] is the one list of profiles that may run
// more than one server replica; the chart's template is generated from it and refuses more
// for any other profile.
export function checkReplicaSafety(ctx, errors) {
  const { root, testDigest, readRel, mustCommand, assertCommandFails } = ctx;
  const table = parseSimpleToml(readRel("contracts/support.toml")).platform?.replica_safe ?? {};
  const profiles = Object.keys(table).sort();
  const safe = replicaSafeProfiles(root);
  const schemaProfiles = JSON.parse(readRel("deploy/helm/grdr-server/values.schema.json")).properties.profile.enum;
  if (JSON.stringify([...schemaProfiles].sort()) !== JSON.stringify(profiles)) {
    errors.push("contracts/support.toml [platform.replica_safe] must name every grdr-server chart profile");
  }
  if (readRel(REPLICA_TPL).replace(/\r\n/g, "\n") !== renderReplicaTpl(safe)) {
    errors.push(`${REPLICA_TPL}: stale; run node scripts/gen-replica-profiles.mjs`);
  }
  for (const profile of profiles) {
    const args = ["template", "r", "deploy/helm/grdr-server", ...replicaArgs(profile, testDigest), "--set", "replicaCount=2"];
    if (safe.includes(profile)) {
      try {
        mustCommand("helm", args);
      } catch (err) {
        errors.push(`grdr-server must render two replicas for the replica-safe ${profile} profile: ${err.message}`);
      }
      continue;
    }
    assertCommandFails("helm", args, `${profile} profile with two replicas`, errors, "runs one server replica");
    assertCommandFails("helm", ["template", "r", "deploy/helm/grdr-server", ...replicaArgs(profile, testDigest),
      "--set", "autoscaling.enabled=true"], `${profile} profile with autoscaling`, errors, "runs one server replica");
    if (profile !== "embedded") {
      const rendered = mustCommand("helm", ["template", "r", "deploy/helm/grdr-server", ...replicaArgs(profile, testDigest)]);
      if (!/strategy:\s*type: Recreate/.test(rendered)) {
        errors.push(`grdr-server ${profile} profile must upgrade its one server pod with the Recreate strategy`);
      }
      for (const surge of ["0", "1"]) {
        assertCommandFails("helm", ["template", "r", "deploy/helm/grdr-server", ...replicaArgs(profile, testDigest),
          "--set", "upgrade.strategy=RollingUpdate", "--set", `upgrade.maxSurge=${surge}`, "--set", "upgrade.maxUnavailable=1"],
        `${profile} profile rolling with maxSurge ${surge}`, errors, "must not start a second pod");
      }
    }
  }

  // A profile marked replica-safe renders several replicas with a budget and an autoscaler.
  const dir = mkdtempSync(join(tmpdir(), "grdr-chart-"));
  try {
    const chart = join(dir, "grdr-server");
    cpSync(join(root, "deploy/helm/grdr-server"), chart, { recursive: true });
    writeFileSync(join(chart, "templates/_replicas.tpl"), renderReplicaTpl(profiles));
    const out = mustCommand("helm", ["template", "r", chart, ...replicaArgs("ha", testDigest),
      "--set", "replicaCount=2", "--set", "autoscaling.enabled=true"]);
    if (!out.includes("kind: PodDisruptionBudget") || !out.includes("kind: HorizontalPodAutoscaler")) {
      errors.push("grdr-server replica-safe profile must render a PodDisruptionBudget and HorizontalPodAutoscaler");
    }
    if (!/type: RollingUpdate\s*rollingUpdate:\s*maxSurge: 1\s*maxUnavailable: 0/.test(out)) {
      errors.push("grdr-server replica-safe profile must roll with maxSurge 1 and maxUnavailable 0 by default");
    }
    assertCommandFails("helm", ["template", "r", chart, ...replicaArgs("ha", testDigest), "--set", "replicaCount=2",
      "--set", "upgrade.maxSurge=0", "--set", "upgrade.maxUnavailable=0"],
    "replica-safe profile rolling with maxSurge 0 and maxUnavailable 0", errors, "never replaces a pod");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
