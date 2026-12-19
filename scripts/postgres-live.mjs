// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Runs the tests that need a live PostgreSQL against a throwaway PostgreSQL container with
// TLS, the image `deploy/compose/ha.yml` runs. Each suite gets its own new database with the
// schema applied as `grdr server migrate --schema` applies it, and fails unless at least one
// test ran. Needs Docker, OpenSSL and cargo.
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const ROOT = resolve(import.meta.dirname, "..");
const COMPOSE_FILE = "deploy/compose/ha.yml";
const OWNER = "grdr";
const RUNTIME = "grdr_runtime";
const OPERATOR = "grdr_operator";
const READY_TIMEOUT_MS = 90_000;
const READY_POLL_MS = 500;
const APPLY_SCHEMA = ["-p", "grdr-rel-postgres", "--test", "live_provision", "--", "--ignored", "apply_the_schema_for_a_live_suite"];

/** Each suite runs in a database of its own, so one cannot see another's rows or keys. */
export const SUITES = [
  {
    database: "live_sealed_import",
    cargo: ["-p", "grdr-rel-postgres", "--test", "outbox_live", "--", "--ignored", "sealed_outbox_import_keeps_the_port_contract"],
  },
  {
    database: "live_delivery_signer",
    cargo: ["-p", "grdr-rel-postgres", "--test", "outbox_live", "--", "--ignored", "the_delivery_signer_opens_under_exactly_one_outbox_key"],
  },
  {
    database: "live_server_reads_import",
    cargo: ["-p", "grdr-server", "--bin", "grdr-server", "--", "--ignored", "imported_destinations_and_dead_letters_open_as_a_cluster_server_reads_them"],
  },
  {
    database: "live_migrate_outbox",
    cargo: ["-p", "grdr", "--bin", "grdr", "--", "--ignored", "migrate_seals_the_outbox_into_live_postgres_under_the_cluster_key"],
  },
];

/** The pinned PostgreSQL image of the `postgres` service in the compose file. */
export function postgresImage(composeText) {
  const image = composeText.match(/^\s+image:\s*(\S*\/postgres:\S+@sha256:[0-9a-f]{64})\s*$/m)?.[1];
  if (!image) throw new Error(`${COMPOSE_FILE} names no pinned postgres image`);
  return image;
}

export function dsn({ user, password, port, database, caFile }) {
  return `postgres://${user}:${password}@localhost:${port}/${database}?sslmode=verify-full&sslrootcert=${caFile}`;
}

/** Tests that passed, from libtest's summary lines. */
export function passedCount(output) {
  let passed = 0;
  for (const match of output.matchAll(/^test result: ok\. (\d+) passed/gm)) passed += Number(match[1]);
  return passed;
}

function run(cmd, args, { env = process.env, capture = false, input, label } = {}) {
  const output = capture ? "pipe" : "inherit";
  const result = spawnSync(cmd, args, {
    cwd: ROOT,
    env,
    input,
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
    stdio: [input === undefined ? "ignore" : "pipe", output, output],
  });
  const target = label ?? [cmd, args[0]].filter(Boolean).join(" ");
  if (result.error) throw new Error(`${target} failed to start: ${result.error.code ?? "error"}`);
  if (capture) {
    process.stdout.write(result.stdout);
    process.stderr.write(result.stderr);
  }
  if (result.status !== 0) throw new Error(`${target} exited with ${result.status}`);
  return result.stdout ?? "";
}

function quiet(cmd, args) {
  return spawnSync(cmd, args, { cwd: ROOT, encoding: "utf8" });
}

function writeCertificates(dir) {
  const ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"];
  run("openssl", ["req", "-x509", ...ec, "-keyout", join(dir, "ca.key"), "-out", join(dir, "ca.pem"), "-days", "1",
    "-subj", "/CN=grdr-postgres-live-ca", "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign"]);
  run("openssl", ["req", ...ec, "-keyout", join(dir, "server.key"), "-out", join(dir, "server.csr"), "-subj", "/CN=localhost"]);
  writeFileSync(join(dir, "server.ext"),
    "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n");
  run("openssl", ["x509", "-req", "-in", join(dir, "server.csr"), "-CA", join(dir, "ca.pem"), "-CAkey", join(dir, "ca.key"),
    "-CAcreateserial", "-days", "1", "-extfile", join(dir, "server.ext"), "-out", join(dir, "server.crt")]);
}

function startPostgres(name, image, certDir, password) {
  // The server refuses a key file other users can read, so the copy it uses is its own.
  const start = [
    "install -o postgres -g postgres -m 0600 /certs/server.key /tmp/server.key",
    "install -o postgres -g postgres -m 0644 /certs/server.crt /tmp/server.crt",
    "exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/server.crt -c ssl_key_file=/tmp/server.key",
  ].join(" && ");
  run(
    "docker",
    [
      "run",
      "-d",
      "--rm",
      "--name",
      name,
      "-p",
      "127.0.0.1::5432",
      "-v",
      `${certDir}:/certs:ro`,
      "-e",
      `POSTGRES_USER=${OWNER}`,
      "-e",
      "POSTGRES_PASSWORD",
      "--entrypoint",
      "sh",
      image,
      "-c",
      start,
    ],
    { env: { ...process.env, POSTGRES_PASSWORD: password }, label: "docker run postgres" },
  );
  const deadline = Date.now() + READY_TIMEOUT_MS;
  // The image's first start serves only its Unix socket until initdb is done, so a TCP answer
  // means the real server is up.
  while (quiet("docker", ["exec", name, "pg_isready", "-h", "127.0.0.1", "-U", OWNER]).status !== 0) {
    if (Date.now() > deadline) throw new Error(`PostgreSQL in ${name} was not ready within ${READY_TIMEOUT_MS} ms`);
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, READY_POLL_MS);
  }
  return run("docker", ["port", name, "5432"], { capture: true, label: "docker port" }).trim().split(":").pop();
}

function psql(name, database, sql) {
  run(
    "docker",
    ["exec", "-i", name, "psql", "-v", "ON_ERROR_STOP=1", "-q", "-h", "127.0.0.1", "-U", OWNER, "-d", database, "-f", "-"],
    { input: sql, label: `docker exec psql (${database})` },
  );
}

function main() {
  const image = postgresImage(readFileSync(join(ROOT, COMPOSE_FILE), "utf8"));
  const certDir = mkdtempSync(join(tmpdir(), "grdr-postgres-live-"));
  const name = `grdr-postgres-live-${process.pid}`;
  const ownerPassword = randomBytes(18).toString("hex");
  const runtimePassword = randomBytes(18).toString("hex");
  const operatorPassword = randomBytes(18).toString("hex");
  const caFile = join(certDir, "ca.pem");
  try {
    writeCertificates(certDir);
    const port = startPostgres(name, image, certDir, ownerPassword);
    psql(name, "postgres", `CREATE ROLE ${RUNTIME} LOGIN PASSWORD '${runtimePassword}'`);
    psql(name, "postgres", `CREATE ROLE ${OPERATOR} LOGIN PASSWORD '${operatorPassword}'`);
    for (const suite of SUITES) {
      psql(name, "postgres", `CREATE DATABASE ${suite.database}`);
      psql(name, suite.database, [
        `GRANT CONNECT ON DATABASE ${suite.database} TO ${RUNTIME}`,
        `GRANT USAGE ON SCHEMA public TO ${RUNTIME}`,
        `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ${RUNTIME}`,
        `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO ${RUNTIME}`,
        `GRANT CONNECT ON DATABASE ${suite.database} TO ${OPERATOR}`,
        `GRANT USAGE ON SCHEMA public TO ${OPERATOR}`,
      ].join("; "));
      const at = { port, database: suite.database, caFile };
      const runtimeDsn = dsn({ ...at, user: RUNTIME, password: runtimePassword });
      const operatorDsn = dsn({ ...at, user: OPERATOR, password: operatorPassword });
      const suiteEnv = {
        ...process.env,
        GRDR_TEST_POSTGRES_DSN: runtimeDsn,
        GRDR_TEST_OPERATOR_POSTGRES_DSN: operatorDsn,
        GRDR_TEST_PG_DSN: dsn({ ...at, user: OWNER, password: ownerPassword }),
      };
      {
        const output = run("cargo", ["test", "--locked", ...APPLY_SCHEMA], {
          env: suiteEnv,
          capture: true,
          label: `cargo test (${suite.database})`,
        });
        if (passedCount(output) === 0) throw new Error(`no test ran for ${suite.database}: ${APPLY_SCHEMA.join(" ")}`);
      }
      psql(name, suite.database, `GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE organisation, operator_kv TO ${OPERATOR}`);
      {
        const output = run("cargo", ["test", "--locked", ...suite.cargo], {
          env: suiteEnv,
          capture: true,
          label: `cargo test (${suite.database})`,
        });
        if (passedCount(output) === 0) throw new Error(`no test ran for ${suite.database}: ${suite.cargo.join(" ")}`);
      }
    }
  } finally {
    quiet("docker", ["rm", "-f", name]);
    rmSync(certDir, { recursive: true, force: true });
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  try {
    main();
  } catch (err) {
    console.error(`postgres-live: ${err.message}`);
    process.exit(1);
  }
}
