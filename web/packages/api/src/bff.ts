// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import {
  JSON_CONTENT_TYPE,
  connectPost,
  mutationHeaders,
  parseError,
  setPendingCsrfToken,
} from "./connect";

export interface BffAccount {
  id: string;
  tenant: string;
  scopes: string[];
}

export type BffSignInMethod = "local_console" | "passkey" | "oidc" | "saml";

export interface BffSessionInfo {
  account: BffAccount;
  sign_in_method: BffSignInMethod;
  csrf_token: string;
  expires_at: number;
  idle_expires_at: number;
}

// grdr:allow-s4 independent sign-in capability flags matching /bff/auth-methods
export interface BffAuthMethods {
  oidc: boolean;
  saml: boolean;
  bootstrap_available: boolean;
  passkey_login: boolean;
}

export interface WebAuthnCredentialInfo {
  id: string;
  label: string;
  created_at: number;
  removable: boolean;
}

export type BffSessionProbe =
  | { status: "authenticated"; session: BffSessionInfo }
  | { status: "unauthenticated" }
  | { status: "unavailable" };

type CreationOptionsInput = Parameters<typeof PublicKeyCredential.parseCreationOptionsFromJSON>[0];
type RequestOptionsInput = Parameters<typeof PublicKeyCredential.parseRequestOptionsFromJSON>[0];

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function postNoContent(
  path: string,
  body: unknown,
  extraHeaders: Record<string, string> = {},
): Promise<void> {
  const auth = await mutationHeaders();
  const resp = await fetch(path, {
    method: "POST",
    credentials: auth.Authorization ? "omit" : "same-origin",
    redirect: "manual",
    headers: {
      "Content-Type": JSON_CONTENT_TYPE,
      ...auth,
      ...extraHeaders,
    },
    body: JSON.stringify(body),
  });
  if (resp.type === "opaqueredirect" || (resp.status >= 200 && resp.status < 400)) {
    return;
  }
  throw await parseError(resp);
}

async function fetchBffStepUpProof(
  method: "POST" | "DELETE",
  path: string,
  contentType: string,
  payloadBytes: Uint8Array,
): Promise<string> {
  if (typeof PublicKeyCredential === "undefined" || !PublicKeyCredential.parseRequestOptionsFromJSON) {
    throw new Error("This browser cannot confirm the action with a passkey.");
  }
  const body_sha256 = await sha256Hex(payloadBytes);
  const challenge = await connectPost<{
    id: string;
    options: { publicKey: RequestOptionsInput };
  }>("/auth/webauthn/step-up/start", {
    method,
    path,
    content_type: contentType,
    body_sha256,
  });
  const credential = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(challenge.options.publicKey),
  });
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error("Complete passkey verification to confirm the action.");
  }
  const { proof } = await connectPost<{ proof: string }>("/auth/webauthn/step-up/finish", {
    id: challenge.id,
    credential: credential.toJSON(),
  });
  return proof;
}

export async function fetchBffSession(signal?: AbortSignal): Promise<BffSessionProbe> {
  try {
    const resp = await fetch("/bff/session", {
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      ...(signal ? { signal } : {}),
    });
    if (resp.ok) {
      const session = (await resp.json()) as BffSessionInfo;
      setPendingCsrfToken(typeof session.csrf_token === "string" ? session.csrf_token : "");
      return { status: "authenticated", session };
    }
    if (resp.status === 401 || resp.status === 403) {
      return { status: "unauthenticated" };
    }
    return { status: "unavailable" };
  } catch (err) {
    if (signal?.aborted) {
      throw err;
    }
    return { status: "unavailable" };
  }
}

export async function fetchBffAuthMethods(signal?: AbortSignal): Promise<BffAuthMethods | null> {
  try {
    const resp = await fetch("/bff/auth-methods", {
      credentials: "same-origin",
      cache: "no-store",
      ...(signal ? { signal } : {}),
    });
    if (!resp.ok) return null;
    return (await resp.json()) as BffAuthMethods;
  } catch (err) {
    if (signal?.aborted) {
      throw err;
    }
    return null;
  }
}

export async function logoutBffSession(allSessions = false): Promise<void> {
  await postNoContent("/auth/logout", { all_sessions: allSessions });
  setPendingCsrfToken(undefined);
}

export async function bootstrapOperatorPasskey(token: string): Promise<void> {
  if (typeof PublicKeyCredential === "undefined" || !PublicKeyCredential.parseCreationOptionsFromJSON) {
    throw new Error("Passkeys require a WebAuthn-capable browser.");
  }
  const startResp = await fetch("/auth/operator/bootstrap/start", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": JSON_CONTENT_TYPE },
    body: JSON.stringify({ token: token.trim() }),
  });
  if (!startResp.ok) {
    throw await parseError(startResp);
  }
  const challenge = (await startResp.json()) as {
    id: string;
    options: { publicKey: CreationOptionsInput };
  };
  const credential = await navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(challenge.options.publicKey),
  });
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error("Passkey registration was cancelled.");
  }
  const finishResp = await fetch("/auth/operator/bootstrap/finish", {
    method: "POST",
    credentials: "same-origin",
    redirect: "manual",
    headers: { "Content-Type": JSON_CONTENT_TYPE },
    body: JSON.stringify({ id: challenge.id, credential: credential.toJSON() }),
  });
  if (finishResp.type !== "opaqueredirect" && (finishResp.status < 200 || finishResp.status >= 400)) {
    throw await parseError(finishResp);
  }
  setPendingCsrfToken(undefined);
}

export async function signInWithPasskey(): Promise<void> {
  if (typeof PublicKeyCredential === "undefined" || !PublicKeyCredential.parseRequestOptionsFromJSON) {
    throw new Error("Passkeys require a WebAuthn-capable browser.");
  }
  const startResp = await fetch("/auth/webauthn/login/start", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": JSON_CONTENT_TYPE },
    body: "{}",
  });
  if (!startResp.ok) {
    throw await parseError(startResp);
  }
  const challenge = (await startResp.json()) as {
    id: string;
    options: { publicKey: RequestOptionsInput };
  };
  const credential = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(challenge.options.publicKey),
  });
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error("Passkey sign-in was cancelled.");
  }
  const finishResp = await fetch("/auth/webauthn/login/finish", {
    method: "POST",
    credentials: "same-origin",
    redirect: "manual",
    headers: { "Content-Type": JSON_CONTENT_TYPE },
    body: JSON.stringify({ id: challenge.id, credential: credential.toJSON() }),
  });
  if (finishResp.type !== "opaqueredirect" && (finishResp.status < 200 || finishResp.status >= 400)) {
    throw await parseError(finishResp);
  }
  setPendingCsrfToken(undefined);
}

export async function listPasskeys(): Promise<WebAuthnCredentialInfo[]> {
  const resp = await fetch("/auth/webauthn/credentials", {
    credentials: "same-origin",
    cache: "no-store",
  });
  if (resp.status === 404 || resp.status === 401 || resp.status === 403) {
    return [];
  }
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as WebAuthnCredentialInfo[];
}

export async function registerPasskey(label: string, requireStepUp: boolean): Promise<void> {
  if (typeof PublicKeyCredential === "undefined" || !PublicKeyCredential.parseCreationOptionsFromJSON) {
    throw new Error("Passkeys require a WebAuthn-capable browser.");
  }
  const path = "/auth/webauthn/register/start";
  const body = { label: label.trim() };
  const payload = JSON.stringify(body);
  let proofHeaders: Record<string, string> = {};
  if (requireStepUp) {
    const proof = await fetchBffStepUpProof(
      "POST",
      path,
      JSON_CONTENT_TYPE,
      new TextEncoder().encode(payload),
    );
    proofHeaders = { "X-Grdr-Passkey-Proof": proof };
  }
  const challenge = await connectPost<{
    id: string;
    options: { publicKey: CreationOptionsInput };
  }>(path, body, proofHeaders);
  const credential = await navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(challenge.options.publicKey),
  });
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error("Passkey registration was cancelled.");
  }
  await postNoContent("/auth/webauthn/register/finish", {
    id: challenge.id,
    credential: credential.toJSON(),
  });
}

export async function deletePasskey(id: string): Promise<void> {
  const path = `/auth/webauthn/credentials/${encodeURIComponent(id)}`;
  const proof = await fetchBffStepUpProof("DELETE", path, "", new Uint8Array(0));
  const auth = await mutationHeaders();
  const resp = await fetch(path, {
    method: "DELETE",
    credentials: auth.Authorization ? "omit" : "same-origin",
    headers: {
      ...auth,
      "X-Grdr-Passkey-Proof": proof,
    },
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
}
