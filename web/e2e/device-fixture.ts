// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { APIRequestContext } from "@playwright/test";
import { getBaseUrl, rpcConfirmedPost } from "./helpers";

const INVENTORY = "/grdr.api.inventory.v1alpha1.InventoryService";
const ENROL_TOKEN_HEADER = "x-guardrails-enroll-token";
const SIGNATURE_TTL_SECONDS = 300;
const UPGRADE_PATH_CONTRACT = resolve(__dirname, "..", "..", "contracts", "upgrade-path.json");

function currentDaemonVersion(): string {
  const upgradePath = JSON.parse(readFileSync(UPGRADE_PATH_CONTRACT, "utf8")) as {
    current_version?: unknown;
  };
  if (typeof upgradePath.current_version !== "string" || !upgradePath.current_version.trim()) {
    throw new Error("contracts/upgrade-path.json is missing current_version");
  }
  return upgradePath.current_version.trim();
}

function deviceKey() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const { x } = publicKey.export({ format: "jwk" });
  if (!x) {
    throw new Error("Ed25519 test key has no public coordinate");
  }
  const raw = Buffer.from(x, "base64url");
  return {
    privateKey,
    publicKeyB64: raw.toString("base64"),
    keyId: `kid_${createHash("sha256").update(raw).digest("hex").slice(0, 16)}`,
  };
}

export async function enrolTestDevice(
  request: APIRequestContext,
  opts: { hostname?: string; requiresApproval?: boolean } = {},
) {
  const deploymentId = process.env.GRDR_E2E_DEPLOYMENT_ID?.trim();
  if (!deploymentId) {
    throw new Error("GRDR_E2E_DEPLOYMENT_ID is required to enrol the Playwright device");
  }
  const origin = new URL(getBaseUrl());
  if (origin.protocol !== "https:" && origin.origin !== `http://127.0.0.1:${origin.port}`) {
    throw new Error("Device fixtures require HTTPS or the ephemeral loopback listener");
  }
  const identity = deviceKey();
  const transport = deviceKey();
  const idHash = createHash("sha256").update(identity.publicKeyB64).digest("hex");
  const id = `dev-${idHash.slice(0, 24)}`;
  const hostname = opts.hostname ?? "trace-test-device";
  const now = Math.floor(Date.now() / 1000);
  const certificate = {
    cert_version: 1,
    device_id: id,
    deployment_id: deploymentId,
    transport_key_id: transport.keyId,
    transport_public_key_b64: transport.publicKeyB64,
    use_kind: "transport",
    not_before_unix_s: now,
    not_after_unix_s: now + SIGNATURE_TTL_SECONDS,
    device_key_id: identity.keyId,
    device_public_key_b64: identity.publicKeyB64,
  };
  // The server verifies the ordered tuple before accepting the transport signature.
  const signedCertificate = sign(
    null,
    Buffer.from(`grdr.sig.v1\0grdr-transport-cert-v1\0${JSON.stringify(Object.values(certificate))}`),
    identity.privateKey,
  );
  const certHeader = Buffer.from(JSON.stringify({
    ...certificate,
    device_signature_b64: signedCertificate.toString("base64"),
  })).toString("base64");

  async function post(path: string, payload: object, token?: string) {
    const body = JSON.stringify(payload);
    const digest = createHash("sha256").update(body).digest("base64");
    const signedHeaders = {
      "content-type": "application/json",
      "content-digest": `sha-256=:${digest}:`,
      "grdr-device": id,
      "grdr-cert": certHeader,
      ...(token ? { [ENROL_TOKEN_HEADER]: token } : {}),
    };
    const entries = Object.entries({
      "@method": "POST",
      "@target-uri": `https://${origin.host}${path}`,
      ...signedHeaders,
    });
    const covered = entries.map(([key]) => JSON.stringify(key)).join(" ");
    const nonce = randomUUID();
    const created = Math.floor(Date.now() / 1000);
    const expires = certificate.not_after_unix_s;
    const params = `(${covered});created=${created};expires=${expires};keyid="${transport.keyId}";alg="ed25519";tag="grdr-uplink-v1";nonce="${nonce}"`;
    const base = [...entries, ["@signature-params", params]]
      .map(([key, value]) => `${JSON.stringify(key)}: ${value}`)
      .join("\n");
    const signature = sign(null, Buffer.from(base), transport.privateKey).toString("base64");
    const response = await request.post(new URL(path, origin).href, {
      data: body,
      maxRedirects: 0,
      headers: {
        "Connect-Protocol-Version": "1",
        ...signedHeaders,
        "signature-input": `sig1=${params}`,
        signature: `sig1=:${signature}:`,
      },
    });
    if (!response.ok()) {
      throw new Error(`${path} returned ${response.status()}: ${await response.text()}`);
    }
  }

  const key = await rpcConfirmedPost(request, `${INVENTORY}/CreateDeploymentKey`, {
    label: "Playwright trace fixture",
    installProfile: "user",
    maxUses: 1,
    ttlDays: 1,
    requiresApproval: opts.requiresApproval ?? false,
  });
  if (typeof key.plaintextToken !== "string" || !key.plaintextToken) {
    throw new Error("The server did not issue a fixture enrolment token");
  }
  await post(`${INVENTORY}/EnrolDevice`, {
    deviceId: id,
    hostname,
    daemonVersion: currentDaemonVersion(),
    devicePublicKey: {
      keyId: identity.keyId,
      publicKeyB64: identity.publicKeyB64,
      purposes: ["receipt", "envelope"],
    },
  }, key.plaintextToken);
  return { id, hostname, post };
}
