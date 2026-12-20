// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Verifies Containerfiles, Docker Compose stacks, kernel-object handoff, and image build context.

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

/** The node-sensor image takes the signed kernel object the release `kernel-object` job writes:
 * the same directory, file name, architectures and manifest suffixes on both sides. */
export function checkKernelObjectHandoff(readRel, errors) {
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

export function checkContainersAndCompose({ readRel, mustCommand }, errors) {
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
    if (server?.environment?.GRDR_OPERATOR_POSTGRES_DSN !== composeEnv.GRDR_OPERATOR_POSTGRES_DSN) {
      errors.push(`deploy/compose/ha.yml: ${name} must reach the operator realm through its own database login`);
    }
  }
  if (!services.postgres?.volumes?.some((mount) => mount.target === "/var/lib/postgresql")) {
    errors.push("deploy/compose/ha.yml: the named volume must cover the PostgreSQL 18 data directory");
  }
}

// One list of build inputs: .dockerignore. Every image copies from it as a whole, and the images
// workflow rebuilds when anything on it changes.
export function checkImageBuildContext(readRel, errors) {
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
