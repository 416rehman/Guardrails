// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { CONNECT_PATHS, connectConfirmedPost, connectPost } from "./connect";
import { optStr, rec, recArr, str, type RawRecord } from "./normalize";

export type IdentityProviderKind = "scim";
export type IdentityProviderState = "active" | "revoked";

export interface IdentityProviderEntry {
  id: string;
  name: string;
  kind: IdentityProviderKind;
  state: IdentityProviderState;
  /** The start of the current credential; never the credential. */
  credential_preview: string;
  credential_expires_at: string | null;
  previous_credential_expires_at: string | null;
  created_by: string;
  created_at: string;
  last_used_at: string | null;
}

export interface IdentityProviderList {
  providers: IdentityProviderEntry[];
  /** Path under the server's address a directory is pointed at. */
  scim_base_path: string;
}

/** A connection with the credential issued for it, which the server shows only once. */
export interface IssuedCredential {
  provider: IdentityProviderEntry;
  credential: string;
}

export interface CreateIdentityProviderPayload {
  name: string;
  /** Days the first credential lives; `0` asks for one that does not expire. */
  credential_ttl_days: number;
}

function normProvider(raw: RawRecord): IdentityProviderEntry {
  return {
    id: str(raw.id),
    name: str(raw.name),
    kind: "scim",
    state: str(raw.state) === "revoked" ? "revoked" : "active",
    credential_preview: str(raw.credentialPreview ?? raw.credential_preview),
    credential_expires_at: optStr(raw.credentialExpiresAt ?? raw.credential_expires_at),
    previous_credential_expires_at:
      optStr(raw.previousCredentialExpiresAt ?? raw.previous_credential_expires_at),
    created_by: str(raw.createdBy ?? raw.created_by),
    created_at: str(raw.createdAt ?? raw.created_at),
    last_used_at: optStr(raw.lastUsedAt ?? raw.last_used_at),
  };
}

function normIssued(raw: RawRecord): IssuedCredential {
  return {
    provider: normProvider(rec(raw.provider)),
    credential: str(raw.plaintextCredential ?? raw.plaintext_credential),
  };
}

export const identityProviderApi = {
  listIdentityProviders: async (): Promise<IdentityProviderList> => {
    const res = await connectPost<RawRecord>(CONNECT_PATHS.listIdentityProviders, {});
    return {
      providers: recArr(res.providers).map(normProvider),
      scim_base_path: str(res.scimBasePath ?? res.scim_base_path),
    };
  },

  createIdentityProvider: async (body: CreateIdentityProviderPayload): Promise<IssuedCredential> =>
    normIssued(
      await connectConfirmedPost<RawRecord>(CONNECT_PATHS.createIdentityProvider, {
        name: body.name,
        kind: "scim",
        credentialTtlDays: body.credential_ttl_days,
      }),
    ),

  rotateIdentityProviderCredential: async (
    id: string,
    credentialTtlDays: number,
  ): Promise<IssuedCredential> =>
    normIssued(
      await connectConfirmedPost<RawRecord>(CONNECT_PATHS.rotateIdentityProviderCredential, {
        id,
        credentialTtlDays,
      }),
    ),

  revokeIdentityProvider: async (id: string): Promise<IdentityProviderEntry> =>
    normProvider(
      rec(
        (await connectConfirmedPost<RawRecord>(CONNECT_PATHS.revokeIdentityProvider, { id }))
          .provider,
      ),
    ),

  deleteIdentityProvider: async (id: string): Promise<void> => {
    await connectConfirmedPost<RawRecord>(CONNECT_PATHS.deleteIdentityProvider, { id });
  },
};
