<!-- SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0 -->

# Host identity contract (`docs/spec/host-identity/`)

How a host product that embeds Guardrails (the L4 to L6 options of `docs/design/26-embedding-oem-and-white-label.md`) passes users it has already signed in, without giving them a Guardrails password and without a second user store.

**Stability class: experimental** (`D-60`). It may change in any release until one external pilot completes; the registration routes carry the `v1alpha1` package name for the same reason.

## The flow

1. An administrator of an organisation registers the host once: the host id, where its signing keys come from, the roles the host may assert and the longest an assertion may live.
2. For each user the host signs in, the host signs a short statement (an assertion) with a key it registered.
3. The host exchanges that assertion for a Console session of the user at the token endpoint.
4. The user acts in the Console with exactly the one role asserted, as `host:<host id>:<user id>`, until the session ends or the organisation withdraws the trust.

The organisation, not the host, bounds the access: a host cannot assert a role the organisation did not list, cannot name another organisation, and cannot outlive the lifetime the organisation set.

## Registering a host

All three calls are POSTs on the Console listener with a Console bearer credential, under `/grdr.api.identity.v1alpha1.IdentityService/`.

| Call | Needs | Body |
|---|---|---|
| `RegisterHostTrust` | `idp.manage` | `host_id`; exactly one of `jwks` (a public JWK Set document, for air-gapped sites that import it from a file) or `jwks_uri` (an HTTPS address the host publishes it at); `allowed_roles`; optional `max_assertion_secs` |
| `ListHostTrusts` | `idp.read` | none |
| `WithdrawHostTrust` | `idp.manage` | `host_id` |

- `allowed_roles` are Console roles of the organisation, built in or custom. The caller may only grant roles whose permissions it could grant a service account: a role that widens access, or one the caller does not hold, needs a fresh step-up proof.
- `max_assertion_secs` defaults to, and may not exceed, `server.federation.host_assertion_max_secs` in `contracts/limits.toml`.
- Registering a host that is already registered replaces its keys, roles and lifetime. An organisation holds at most `server.federation.max_host_trusts` hosts.
- A `jwks_uri` is fetched through the egress policy and kept for `server.federation.jwks_cache_secs`.
- Each change is audited as `access.host_trust.registered` or `access.host_trust.withdrawn`.

## The assertion

A compact JWS signed by a key of the registered set. The algorithms are those of an external key set (EdDSA, ES256, ES384, RS256, PS256), bound to the key's own algorithm.

| Claim | Meaning |
|---|---|
| `iss` | The host id. |
| `sub` | The host's id for the user; up to `server.federation.host_subject_max_chars` characters, no control characters. |
| `aud` | This server's issuer URL, so an assertion for another server is useless here. |
| `org` | The organisation the user acts in. |
| `role` | One role from the host's `allowed_roles`. |
| `iat`, `exp` | Issue and expiry in seconds. `exp - iat` may not exceed the host's `max_assertion_secs`. |
| `jti` | A unique id; the server accepts each `jti` of a host once. |

## The exchange

`POST /oauth2/token` (JSON), no other credential, per RFC 8693:

| Field | Value |
|---|---|
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | the assertion |
| `subject_token_type` | `urn:grdr:params:oauth:token-type:host-assertion` |

The answer carries `access_token` (a bearer token starting with the brand namespace and `hs_`, shown once and stored only as a digest), `token_type` `Bearer`, `expires_in` (`server.federation.host_session_ttl_secs`), `jti` (the assertion's) and `sub` (the principal). The token authenticates on the Console listener and decides as its one role as the organisation defines it at each request.

A refused exchange carries a reason:

| Reason | Cause |
|---|---|
| `HOST_NOT_TRUSTED` | The organisation never registered the host or withdrew it. |
| `HOST_ASSERTION_INVALID` | Malformed, or no key of the host verifies the signature. |
| `HOST_ASSERTION_AUDIENCE` | `iss` is not the registered host or `aud` is not this server. |
| `HOST_ASSERTION_EXPIRED` | `exp` has passed. |
| `HOST_ASSERTION_TOO_LONG_LIVED` | `exp - iat` exceeds the host's `max_assertion_secs`. |
| `HOST_ROLE_NOT_ALLOWED` | The role is not in the host's `allowed_roles`. |
| `HOST_ASSERTION_REPLAYED` | The `jti` was already exchanged. |

## Withdrawal

`WithdrawHostTrust` refuses the host's next exchange and ends every session it issued at once: each request re-reads the trust and the role, so no session outlives the trust, and none outlives `host_session_ttl_secs`.

## Audit

Every accepted exchange records `identity.host_exchange.accepted` naming the host, the host user, the role and the assertion `jti`. Later requests of the session are audited with the actor `host:<host id>:<user id>`. No record holds the token.
