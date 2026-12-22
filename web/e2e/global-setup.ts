// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const HEALTH_PATH = "/grdr.api.overview.v1alpha1.OverviewService/GetHealth?encoding=json";
const LIST_DEVICES_PATH = "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices";
const EVALUATE_PATH = "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate";
const LIST_APPROVALS_PATH = "/grdr.api.response.v1alpha1.ResponseService/ListApprovals";
const GET_PROVIDER_WORKSPACE_PATH =
  "/grdr.api.surfaces.v1alpha1.SurfaceService/GetProviderWorkspace";
const STARTUP_TIMEOUT_MS = 30_000;
const POLL_INTERVAL_MS = 250;
const E2E_TARGET_RELEASE = "0.3.0";

function seedE2eReleaseCatalogue(dataDir: string, repoRoot: string): void {
  const upgradePath = JSON.parse(
    readFileSync(join(repoRoot, "contracts", "upgrade-path.json"), "utf8"),
  ) as { wire_major: number; schema_rev: number };
  const releasesDir = join(dataDir, "releases");
  mkdirSync(releasesDir, { recursive: true });
  writeFileSync(
    join(releasesDir, `${E2E_TARGET_RELEASE}.json`),
    JSON.stringify({
      schema_version: "grdr.release-manifest.v1",
      bundle_version: E2E_TARGET_RELEASE,
      channel: "stable",
      released_at: "2026-12-01T00:00:00Z",
      avoid: false,
      wire_major: upgradePath.wire_major,
      schema_rev: upgradePath.schema_rev,
    }),
    "utf8",
  );
}

function resolveServerBinary(repoRoot: string): string {
  const fromEnv = process.env.GRDR_SERVER_BIN?.trim();
  if (fromEnv && existsSync(fromEnv)) {
    return fromEnv;
  }
  const exe = process.platform === "win32" ? "grdr-server.exe" : "grdr-server";
  const target = process.env.CARGO_TARGET_DIR?.trim() || join(repoRoot, "target");
  const candidates = [join(target, "debug", exe), join(target, "release", exe)];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `Compiled grdr-server binary not found under ${target}. Run "cargo build --locked --bin grdr-server --features demo-seed" first.`,
  );
}

function reserveEphemeralPort(): Promise<number> {
  return new Promise((resolvePort, rejectPort) => {
    const srv = createServer();
    srv.unref();
    srv.on("error", rejectPort);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close(() => rejectPort(new Error("Failed reserving ephemeral TCP port")));
        return;
      }
      const { port } = addr;
      srv.close((err) => {
        if (err) rejectPort(err);
        else resolvePort(port);
      });
    });
  });
}

async function waitForServerReady(
  baseUrl: string,
  child: ChildProcess | null,
  stderrTail: string[],
): Promise<void> {
  const deadline = Date.now() + STARTUP_TIMEOUT_MS;
  let lastError = "not yet ready";

  while (Date.now() < deadline) {
    if (child && child.exitCode !== null) {
      throw new Error(
        `grdr-server exited early with code ${child.exitCode}: ${stderrTail.join("")}`,
      );
    }
    try {
      const healthResp = await fetch(`${baseUrl}${HEALTH_PATH}`);
      if (healthResp.ok) {
        const indexResp = await fetch(`${baseUrl}/`);
        if (indexResp.ok) {
          const html = await indexResp.text();
          if (html.includes('id="root"')) {
            return;
          }
        }
        lastError = `index status=${indexResp.status}`;
      } else {
        lastError = `health status=${healthResp.status}`;
      }
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));
  }

  throw new Error(
    `Timed out waiting for grdr-server at ${baseUrl} (${lastError}): ${stderrTail.join("")}`,
  );
}

async function rpcJson(
  baseUrl: string,
  methodPath: string,
  body: Record<string, unknown>,
  token: string,
): Promise<Record<string, unknown>> {
  const resp = await fetch(`${baseUrl}${methodPath}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Connect-Protocol-Version": "1",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(body),
  });
  if (!resp.ok) {
    throw new Error(`${methodPath} failed with ${resp.status}: ${await resp.text()}`);
  }
  const parsed: unknown = await resp.json();
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(`${methodPath} returned unexpected JSON payload`);
  }
  return Object.fromEntries(Object.entries(parsed));
}

async function ensureMinimumSeedData(
  baseUrl: string,
  consoleToken: string,
  evaluateToken: string,
): Promise<void> {
  const listRes = await rpcJson(baseUrl, LIST_DEVICES_PATH, { pageSize: 10 }, consoleToken);
  const existingDevices = Array.isArray(listRes.devices) ? listRes.devices : [];
  if (existingDevices.length < 3) {
    throw new Error(
      `Expected at least 3 seeded devices in globalSetup (found ${existingDevices.length}); start a grdr-server built with --features demo-seed and run with --demo-seed, or enrol devices using device keys.`,
    );
  }

  const approvalsRes = await rpcJson(
    baseUrl,
    LIST_APPROVALS_PATH,
    {
      pageSize: 10,
      filter: 'status = "pending"',
    },
    consoleToken,
  );
  const pending = Array.isArray(approvalsRes.approvals) ? approvalsRes.approvals : [];
  if (pending.length === 0) {
    await rpcJson(
      baseUrl,
      EVALUATE_PATH,
      {
        sessionId: "sess-qa-seed-ask",
        deviceId: "dev-qa-01",
        deviceName: "dev-macbook-pro",
        agentName: "Claude Code",
        actionClass: "ACTION_CLASS_FILE_READ",
        target: "~/.ssh/id_rsa",
        summary: "Seed pending approval for QA",
      },
      evaluateToken,
    );
  }
}

function restrictWindowsPrivateFile(filePath: string): void {
  const whoamiOut = execFileSync("whoami", ["/user", "/fo", "csv", "/nh"], {
    encoding: "utf8",
  });
  const sidMatch = whoamiOut.match(/S-1-[0-9-]+/);
  if (!sidMatch) {
    throw new Error("Unable to resolve current Windows user SID for private E2E file ACL");
  }
  execFileSync(
    "icacls",
    [
      filePath,
      "/inheritance:r",
      "/grant:r",
      "*S-1-5-18:(F)",
      "*S-1-5-32-544:(F)",
      `*${sidMatch[0]}:(F)`,
    ],
    { stdio: "pipe" },
  );
}

async function stopServerProcess(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null) {
    return;
  }
  const exited = new Promise<void>((resolveExit) => {
    child.once("exit", () => resolveExit());
  });
  child.kill("SIGTERM");
  await Promise.race([
    exited,
    new Promise<void>((resolveTimeout) => {
      setTimeout(() => {
        if (child.exitCode === null) {
          child.kill("SIGKILL");
        }
        resolveTimeout();
      }, 5_000);
    }),
  ]);
}

async function stopServerAndCleanup(
  child: ChildProcess,
  dataDir: string,
): Promise<void> {
  await stopServerProcess(child);

  for (let attempt = 0; attempt < 5; attempt += 1) {
    try {
      rmSync(dataDir, { recursive: true, force: true });
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 150));
    }
  }
  rmSync(dataDir, { recursive: true, force: true });
}

function generateE2eStepUpKey(): { publicKeyB64: string; privateKeyDerB64: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const { x } = publicKey.export({ format: "jwk" });
  if (!x) {
    throw new Error("Ed25519 step-up test key has no public coordinate");
  }
  return {
    publicKeyB64: Buffer.from(x, "base64url").toString("base64"),
    privateKeyDerB64: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"),
  };
}

function writeE2ePrincipalsFile(
  dataDir: string,
  orgId: string,
  evaluateToken: string,
  approverId: string,
  approverToken: string,
  stepUpPublicKeyB64: string,
): string {
  const principalsPath = join(dataDir, "principals.json");
  const evaluateTokenSha256 = createHash("sha256").update(evaluateToken, "utf8").digest("hex");
  const approverTokenSha256 = createHash("sha256").update(approverToken, "utf8").digest("hex");
  writeFileSync(
    principalsPath,
    JSON.stringify(
      {
        schema: "grdr.principals.v1alpha1",
        principals: [
          {
            id: "e2e-agent-requester",
            tenant: orgId,
            plane: "console",
            roles: ["gateway"],
            token_sha256: evaluateTokenSha256,
          },
          {
            id: approverId,
            tenant: orgId,
            plane: "console",
            roles: ["owner", "policy-approver", "responder", "privacy-officer"],
            token_sha256: approverTokenSha256,
            step_up_public_key: stepUpPublicKeyB64,
          },
        ],
      },
      null,
      2,
    ),
    { mode: 0o600 },
  );
  if (process.platform === "win32") {
    restrictWindowsPrivateFile(principalsPath);
  } else {
    chmodSync(principalsPath, 0o600);
  }
  return principalsPath;
}

async function startEphemeralServer(
  serverBin: string,
  repoRoot: string,
  webDistDir: string,
  operatorWebDistDir: string | null,
): Promise<{
  baseUrl: string;
  operatorBaseUrl: string;
  consoleToken: string;
  evaluateToken: string;
  approverId: string;
  approverToken: string;
  stepUpPrivateKeyDerB64: string;
  deploymentId: string;
  operatorToken: string;
  child: ChildProcess;
  dataDir: string;
}> {
  const consoleToken = `e2e-console-${randomBytes(16).toString("hex")}`;
  const evaluateToken = `e2e-eval-${randomBytes(16).toString("hex")}`;
  const approverId = "e2e-console-approver";
  const approverToken = `e2e-approver-${randomBytes(16).toString("hex")}`;
  const stepUpKey = generateE2eStepUpKey();
  const operatorToken = `e2e-operator-${randomBytes(16).toString("hex")}`;
  const dataDir = mkdtempSync(join(tmpdir(), "grdr-e2e-"));
  seedE2eReleaseCatalogue(dataDir, repoRoot);

  const spawnInstance = async (extraArgs: string[]) => {
    const consolePort = await reserveEphemeralPort();
    const operatorPort = await reserveEphemeralPort();
    const bindAddr = `127.0.0.1:${consolePort}`;
    const operatorBindAddr = `127.0.0.1:${operatorPort}`;
    const baseUrl = `http://${bindAddr}`;
    const operatorBaseUrl = `http://${operatorBindAddr}`;
    const stderrTail: string[] = [];
    const cliArgs = [
      "--bind",
      bindAddr,
      "--operator-bind",
      operatorBindAddr,
      "--profile",
      "embedded",
      "--data-dir",
      dataDir,
      "--web-dir",
      webDistDir,
      "--api-token",
      consoleToken,
      "--operator-token",
      operatorToken,
      "--demo-seed",
      ...extraArgs,
    ];
    if (operatorWebDistDir) {
      cliArgs.push("--operator-web-dir", operatorWebDistDir);
    }
    const child = spawn(serverBin, cliArgs, {
      cwd: repoRoot,
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        ...process.env,
        RUST_LOG: process.env.RUST_LOG ?? "grdr_server=warn,tower_http=warn",
      },
    });
    const pushLog = (chunk: Buffer) => {
      stderrTail.push(chunk.toString("utf8"));
      if (stderrTail.length > 40) {
        stderrTail.shift();
      }
    };
    child.stdout?.on("data", pushLog);
    child.stderr?.on("data", pushLog);
    try {
      await waitForServerReady(baseUrl, child, stderrTail);
      if (operatorWebDistDir) {
        await waitForServerReady(operatorBaseUrl, child, stderrTail);
      }
      return { baseUrl, operatorBaseUrl, child };
    } catch (err) {
      await stopServerProcess(child);
      throw err;
    }
  };

  let activeChild: ChildProcess | null = null;
  try {
    const bootstrap = await spawnInstance([]);
    activeChild = bootstrap.child;
    const ws = await rpcJson(
      bootstrap.baseUrl,
      GET_PROVIDER_WORKSPACE_PATH,
      {},
      consoleToken,
    );
    const orgId = String(ws.actingAsOrgId ?? ws.acting_as_org_id ?? "").trim();
    if (!orgId) {
      throw new Error("GetProviderWorkspace returned empty actingAsOrgId during E2E bootstrap");
    }
    await stopServerProcess(bootstrap.child);
    activeChild = null;

    const principalsPath = writeE2ePrincipalsFile(
      dataDir,
      orgId,
      evaluateToken,
      approverId,
      approverToken,
      stepUpKey.publicKeyB64,
    );

    const run = await spawnInstance(["--principals-file", principalsPath]);
    activeChild = run.child;
    await ensureMinimumSeedData(run.baseUrl, consoleToken, evaluateToken);
    const deploymentId = readFileSync(join(dataDir, "deployment.id"), "utf8").trim();
    return {
      baseUrl: run.baseUrl,
      operatorBaseUrl: run.operatorBaseUrl,
      consoleToken,
      evaluateToken,
      approverId,
      approverToken,
      stepUpPrivateKeyDerB64: stepUpKey.privateKeyDerB64,
      deploymentId,
      operatorToken,
      child: run.child,
      dataDir,
    };
  } catch (err) {
    if (activeChild) {
      await stopServerProcess(activeChild);
    }
    rmSync(dataDir, { recursive: true, force: true });
    throw err;
  }
}

export default async function globalSetup(): Promise<() => Promise<void>> {
  const externalUrl = process.env.GRDR_E2E_BASE_URL?.trim();
  const externalToken = process.env.GRDR_E2E_CONSOLE_TOKEN?.trim() ?? "";
  const externalEvalToken = process.env.GRDR_E2E_EVALUATE_TOKEN?.trim() || externalToken;
  if (externalUrl) {
    await waitForServerReady(externalUrl, null, []);
    await ensureMinimumSeedData(externalUrl, externalToken, externalEvalToken);
    return async () => {};
  }

  const webRoot = resolve(__dirname, "..");
  const repoRoot = resolve(webRoot, "..");
  const webDistDir = join(webRoot, "dist");
  if (!existsSync(join(webDistDir, "index.html"))) {
    throw new Error(
      `Static Web Console bundle not found at ${webDistDir}. Run "pnpm --dir web run build" first.`,
    );
  }

  const webDistOperator = join(webRoot, "dist-operator");
  const hasOperatorDist = existsSync(join(webDistOperator, "index.html"));
  const serverBin = resolveServerBinary(repoRoot);
  const srv = await startEphemeralServer(
    serverBin,
    repoRoot,
    webDistDir,
    hasOperatorDist ? webDistOperator : null,
  );
  process.env.GRDR_E2E_BASE_URL = srv.baseUrl;
  process.env.GRDR_E2E_CONSOLE_TOKEN = srv.consoleToken;
  process.env.GRDR_E2E_EVALUATE_TOKEN = srv.evaluateToken;
  process.env.GRDR_E2E_APPROVER_ID = srv.approverId;
  process.env.GRDR_E2E_APPROVER_TOKEN = srv.approverToken;
  process.env.GRDR_E2E_STEP_UP_PRIVATE_KEY = srv.stepUpPrivateKeyDerB64;
  process.env.GRDR_E2E_DEPLOYMENT_ID = srv.deploymentId;
  if (hasOperatorDist) {
    process.env.GRDR_E2E_OPERATOR_BASE_URL = srv.operatorBaseUrl;
    process.env.GRDR_E2E_OPERATOR_TOKEN = srv.operatorToken;
    process.env.GRDR_E2E_TARGET_VERSION = E2E_TARGET_RELEASE;
  }

  return async () => {
    await stopServerAndCleanup(srv.child, srv.dataDir);
  };
}
