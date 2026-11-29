---
id: audit-identity-tenancy
type: explanation
personas:
  - operator
  - contributor
shapes:
  - self-hosted
  - standalone
  - embedded
  - msp
covers:
  - audit
  - identity
  - tenancy
  - access
owner_squad: identity-data
stability: beta
title: Audit - identity, sign-in, roles and tenancy
---

# Audit: identity, sign-in, roles and tenancy

Flow 9 of the audit epic (#202), audit issue #220. Standing instructions: `docs/product/MANDATE.md`. Governing designs: `docs/design/21-tenancy-keys-and-access.md`, `docs/design/15-identity-and-credential-broker.md`, `docs/design/02-threat-model.md`.

The question was whether the right people can get the right access, with nothing leaking between teams or customers, and whether access can be taken away the way customers expect. The short answer for this version is **no**:

- **There are no people.** The server knows three shared secrets (console, operator, step-up) and an enrolment secret. Every console action is `console-admin` with permission to do everything; every operator action is `operator-admin`.
- **There is one organisation.** Every caller and machine is `org-default`, written as a literal in 12 places. Core records are not keyed by organisation, and there is no way to create, suspend or delete one.
- **The design is far ahead of the code.** Design 21 specifies OIDC and SAML sign-in, passkeys, invitations, a role catalogue with D-55 separation, custom roles, just-in-time elevation, delegations, support grants and break-glass. None of these exists at run time. The machine-identity side (federation, SPIFFE, SCIM storage, token exchange) is much further along, but it is wired to the same shared console secret.

Several of the gaps were already filed by earlier audits or design work: sign-in, sessions, passkey step-up, row-level security and keys (#143), members by invite and SCIM (#381), REST role and service-account resources (#352), browser step-up (#397), signed device check-ins (#332), machine join (#383), deployment keys (#384) and the provider workbench data (#370). This audit comments on those and files what they do not cover.

## Environment and what was run

| Item | Value |
|---|---|
| Host | Windows 11 Pro 10.0.26300, Git Bash, Python 3.11 |
| Commit | `origin/main` at `9fb09e0` |
| Build | `cargo build --locked -p grdr-server --bin grdr-server` with `CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0` (debug, 12 minutes) |
| Server | `grdr-server` in the default `embedded` profile on SQLite in a scratch data folder, console on `127.0.0.1:18930`, operator plane on `127.0.0.1:18931` |
| Credentials | Four random test tokens generated into a scratch file and passed through environment variables by a small launcher, never on the command line |
| Docker, WSL | Available, not needed: the server is a native Windows build. No identity provider container was started, because the server has no relying-party sign-in for one to talk to (step 1). |
| Web console | Not built. The disk was nearly full and no prebuilt bundle was available. Console sign-in was read in code (`web/apps/console/src/ConsoleShell.tsx`, `web/packages/api/src/connect.ts`). |

Steps run for real:

1. **First start with no credentials.** `grdr-server --bind 127.0.0.1:18920 --operator-bind 127.0.0.1:18921 --data-dir <scratch>`. Read the log and the data folder.
2. **Start with configured credentials** and a Python client (`urllib`, Connect JSON) that called, with each credential in turn:
   - `UserService/ListUsers` with no token, the console token, the enrolment token and the operator token;
   - SCIM `POST /scim/v2/Users`, `GET /scim/v2/Users`, `POST /scim/v2/Groups`, then `ListUsers` again;
   - `UserService/UpdatePrivacyConfig` narrowing (to pseudonymous) and widening (to named), with and without the shared step-up header;
   - `ResponseService/ListAuditEvents` to read the recorded actor;
   - probes for organisation, invitation, role, API key, device revoke and retire, support grant and session methods;
   - the operator plane's state, overview and audit methods, and the console token on the operator plane;
   - OIDC discovery, `EnrolWorkloadOidc` with the enrolment token, and the human sign-in paths a BFF would expose.
3. Stopped the two server processes by PID and deleted the scratch data folders.

Everything else below is read in code and marked as such.

## Walkthrough

### 1. Sign-in: SSO, local accounts, MFA, session expiry

- **Run.** `/auth/login`, `/auth/oidc/callback`, `/saml/acs`, `/v1/auth/session` and `/auth/logout` all answered 401 from the console auth layer. There is no relying-party sign-in for OIDC or SAML, no passkey account, no logout. (#143)
- **Run.** With no token flags on loopback the server started, logged `console_ephemeral_token=true operator_ephemeral_token=true`, and kept the generated tokens in memory only: not printed, not written to the data folder. The console then refused every request. A first try by a developer does not work. (#440)
- **Read.** The console is entered by pasting a token into a bar in the shell header; the token sits in `sessionStorage`. It never expires, has no idle timeout and cannot be ended for one person. (#143)
- **Run.** MFA and step-up are one shared `X-Grdr-Step-Up` secret. Widening the privacy mode to named was refused without it and accepted with it. With no `--step-up-token`, the server generates a hidden one, so step-up operations are impossible for the process lifetime. (#440 for the hidden secret, #143 and #397 for per-person step-up)
- **Read.** With no `--cors-origins`, both listeners allow four hard-coded development origins in every build. (#440)

### 2. Roles and permissions

- **Run.** `RoleService/ListRoles` and `UserService/AssignRole` answered 404. The console token has scope `*`; `principal_tokens` is the only per-principal path and `main.rs` always leaves it empty.
- **Read.** Four permission vocabularies exist and none drives the others: 40 proto scope strings checked per method, the Cedar `Grdr::Console` schema (loaded, never evaluated), design 21's permission catalogue and role matrix, and code tables (the operator token's scope list; in open PR #180, a static `RestPolicy` per REST handler). Least privilege for each persona is not expressible, and D-55 separation (author cannot approve, policy write and response execute not active together) is not enforced anywhere. (#442; REST resources in #352)
- **Read.** No eligible bindings, activation or access reviews. (#450)

### 3. Tenancy: create, isolate, delete; keys per tenant

- **Run.** `TenantService/CreateTenant` and `OrganisationService/CreateOrganisation` answered 404.
- **Read.** `org-default` appears as a literal in 12 non-test places. Store collections (devices, sessions, findings, users, policy, privacy configuration) are not keyed by organisation; `GetPrivacyConfig` reads one value for the server. Only the federation state is keyed per tenant. (#441)
- **Read.** One installation-wide `lake.kek` and `signing.key`; no per-organisation key, no crypto-shred on deletion. (#143 key items, organisation record in #441)
- **Read.** `crates/grdr-saas` (organisation placement in cells, drain, portability) is not used by any program. (#441)
- **Read.** The provider workbench's "act as customer" stores a session but the caller's tenant stays `org-default`. (#448; sample customers in #370)

### 4. Endpoint and service identity: enrolment, rotation, revocation

- **Run.** `EnrolWorkloadOidc` with the enrolment token answered 401: workload OIDC and attested hardware enrolment both require a console `identity:write` credential on top of the workload's own proof, so a CI job must carry an admin secret to join. (#445; `grdr join` in #383)
- **Run.** OIDC discovery on a loopback server published `issuer`, `jwks_uri`, `token_endpoint` and `device_authorization_endpoint` under `https://auth.guardrailshq.com`, derived from the compiled brand domain. Air-gapped and white-label servers cannot issue tokens that name themselves. (#444)
- **Read.** `federation/defaults.json` is compiled in and adds GitHub Actions, GitLab.com and Kubernetes as trusted issuers to every organisation. (#444)
- **Run.** `RevokeDevice` and `RetireDevice` answered 404. Machines live in three unlinked places: check-in device records, the federation `enrolled_devices` map, and deployment-key admissions. A lost laptop cannot be cut off. (#447; check-in signing in #332; deployment keys in #384; TLS key rotation in #348)

### 5. Break-glass and support access

- **Run.** Support grant probes answered 404. The operator plane has one shared token mapped to `operator-admin`; operator audit entries cannot name a staff member.
- **Read.** No `SupportGrant`, banner, break-glass, or customer-side record exists. (#449)
- **Read.** Design 21's recovery passkeys for IdP loss are not implemented; they depend on passkey accounts (#143) and are part of #449's break-glass.

### 6. Users and audit

- **Run.** A SCIM-created user did not appear in `ListUsers`. SCIM routes accept only the console token, so an identity provider is given full admin rights. The audit entry for the SCIM write and for every other action named `console-admin`. (#381 for members, #443 for the provisioning credential)

## Perspectives

| Perspective | What they get today | What they need next | Issues |
|---|---|---|---|
| Enterprise | One shared admin token; SCIM that stores users nobody sees, using that token | SSO with their IdP, sessions that expire, per-person step-up; members from SCIM with group-to-role mapping; a scoped SCIM credential; built-in and custom roles with D-55 separation; JIT for sensitive roles; quarterly access reviews; revoking a lost machine | #143, #381, #443, #442, #450, #447 |
| Air-gapped | Nothing reaches outside, but tokens name a public vendor domain and three public issuers are trusted by default | Issuer from the server's own address; trust anchors and JWKS by file; on-site IdP (Keycloak, AD FS) sign-in; offline key custody | #444, #143 |
| Standalone developer | A server that starts but cannot be signed into unless tokens were set beforehand | A one-time launch link on first start; no hidden secrets; safe defaults without development origins | #440 |
| Embedded / OEM | Console tokens only; brand-derived issuer | Accept users the host product has signed in, within limits the customer sets; issuer from configuration; scoped service accounts for partner APIs | #451, #444, #352 |
| MSP | One organisation; an "act as" switch that changes nothing | Real organisations with lifecycle; customer-approved, time-boxed, dual-audited delegation for provider staff; provider roles; operator support grants the customer sees | #441, #448, #442, #449 |

## Competitor comparison (reference only)

Sources were read on 2026-11-29. This is reference only: we build our own capabilities.

| Capability | Okta / Entra ID | WorkOS | Tailscale | Bitdefender GravityZone | Guardrails today |
|---|---|---|---|---|---|
| Human SSO | Is the IdP | OIDC and SAML per organisation, self-serve Admin Portal | IdP sign-in only | SSO for console users | None (#143) |
| Directory sync | Is the source; SCIM push with its own credential per app | SCIM and Google sync per organisation | SCIM from Entra and Okta; synced groups usable in policy | Active Directory integration | SCIM stored, unused, authenticated by the admin token (#381, #443) |
| Group to role mapping | Groups assigned to apps | Explicit mapping per group, default role, SCIM wins over SSO | `group:name@domain` in grants | Not documented for IdP groups | None (#381, #442) |
| Built-in and custom roles | Custom admin roles on resource sets | Roles and permissions, multiple roles per user | `autogroup:admin`, `network-admin` and others | Partner, Company Administrator, Network Administrator, Security Analyst, Custom; cannot grant above your own rights | None (#442) |
| JIT and access reviews | Entra PIM: eligible roles, approval, MFA on activation, recurring reviews with auto-remove | Not a focus | Not a focus | Not documented | None (#450) |
| Multi-tenant hierarchy | Tenants and administrative units | Organisations as the unit | Tailnets | Partner, customer companies, nested; create, suspend, delete companies | One literal organisation (#441) |
| Provider access to customers | Delegated admin (GDAP in Microsoft partner tooling) | Not applicable | Not applicable | Per-company "partner can assist" switch the customer controls | None (#448) |
| Machine identity | Device trust through MDM | Not applicable | Node keys, tags with owners, key expiry, device removal | Agent installation packages per company | Enrolment exists; workload paths need an admin token; no revoke (#445, #447) |

Sources:
- Bitdefender GravityZone: https://www.bitdefender.com/business/support/en/77211-124342-user-roles.html, https://www.bitdefender.com/business/support/en/77211-124345-user-rights.html, https://www.bitdefender.com/business/support/en/77211-544293-creating-a-customer-company-as-an-msp-partner.html
- Tailscale: https://tailscale.com/docs/reference/syntax/policy-file, https://tailscale.com/docs/reference/targets-and-selectors, https://tailscale.com/docs/integrations/identity/entra/entra-id-scim
- WorkOS: https://workos.com/docs/rbac/idp-role-assignment, https://workos.com/docs/directory-sync/identity-provider-role-assignment
- Microsoft Entra PIM: https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure, https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-create-roles-and-resource-roles-review
- Okta: https://help.okta.com/oie/en-us/content/topics/apps/apps_app_integration_wizard_scim.htm, https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/main/

Origin HQ and Bitdefender's agent protection, the standing references, publish nothing specific about console roles or tenancy beyond the GravityZone material above. Microsoft's partner delegated admin model is cited from prior knowledge and was not re-read for this audit.

What to take from each, as patterns rather than integrations:
- **GravityZone:** a customer-controlled switch for provider assistance, and "you can only grant what you hold".
- **WorkOS:** explicit group-to-role mapping with a default role and a stated precedence between SCIM and SSO.
- **Entra PIM:** eligible versus active assignments, approval and MFA on activation, recurring reviews that remove unanswered access.
- **Tailscale:** identity-provider groups referenced directly in policy, and tags with named owners for machines.
- **Okta:** each provisioning integration has its own credential.

## Findings

Severity: **Critical** means customers cannot be kept apart or access cannot be controlled at all. **High** means a capability a customer type needs before adopting is missing. **Medium** means a control or refinement a customer will ask for next.

| # | Severity | Perspective | Finding | Issue |
|---|---|---|---|---|
| 1 | Critical | MSP, hosted, enterprise | One literal organisation; records not keyed by organisation; no create, suspend or delete; `grdr-saas` unused | #441 |
| 2 | Critical | All | No roles: four unconnected permission vocabularies, Cedar console schema never evaluated, the only credential has every permission | #442 |
| 3 | Critical | Enterprise | No human sign-in, sessions or per-person step-up; shared static tokens that never expire (existing) | #143 |
| 4 | Critical | Enterprise | No members, invitations or removal; SCIM users never become members; audit actor is a literal (existing) | #381 |
| 5 | High | Standalone | First start without tokens cannot be signed into; step-up secret generated and hidden; development CORS origins in every build | #440 |
| 6 | High | Enterprise | SCIM is authenticated by the all-powerful console token; no identity-provider connection record | #443 |
| 7 | High | Air-gapped, OEM | Token issuer is the vendor's public domain; three public issuers trusted for every organisation; federation defaults compiled in | #444 |
| 8 | High | Enterprise, cloud | Workload OIDC and attested hardware enrolment require a console admin credential | #445 |
| 9 | High | All | No retire, revoke or re-key for a machine; three unlinked machine lists | #447 |
| 10 | High | MSP | No delegation: "act as customer" changes nothing; no customer approval, expiry or dual audit | #448 |
| 11 | High | Hosted, MSP | One shared operator token; no operator accounts, support grants or break-glass | #449 |
| 12 | Medium | Enterprise | No just-in-time role activation or access reviews | #450 |
| 13 | Medium | OEM | No way to accept users a host product has signed in | #451 |

Existing issues extended rather than duplicated:
- #143: run evidence for sign-in, session expiry and shared step-up, the shared second-approver step-up in PR #180, and links to #441 for per-organisation keys.
- #381: SCIM user still missing from `ListUsers`; links to #443 and #442.
- #397: the server challenge and proof protocol it cites is not on main.
- #352: should write into the catalogue of #442 and give #369 and #331 one service-account mechanism.
- #370: the acting session does not change the tenant; links to #448 and #441.
- #383: workload and hardware joins share its admin-only shape; links to #445 and #447.

What PR #180 (#144) changes for this flow, from its diff at `13b7e0b`: it adds `rest/authz.rs` with a static `RestPolicy { scope, assurance, actor, plane }` per REST operation, refuses agent-session lineage for human-only writes, accepts only OAuth tokens issued by this server on `/mcp`, and adds a two-operator edit-anyway flow whose second approver presents the same shared step-up secret. It does not add principals, roles or per-person step-up, so none of the findings above is closed by it; #442 must absorb its `RestPolicy` scopes into the one catalogue.

Suggested order:
1. #440, so a first start works.
2. #441 and #442, the organisation and permission foundations everything else writes into.
3. #143 and #381, so people sign in and are members with roles.
4. #443, #445 and #447 for directory and machine identity.
5. #448 and #449 for provider and operator access; then #450 and #451.

## Hard-coded behaviour, duplicated sources of truth and coupled designs

Each finding issue carries an "Axiomatic design" section with its functional requirements, design parameters and design matrix. The cross-cutting cases:

**Hard-coded or compile-time-only behaviour that should be data on a general mechanism**

| What | Where | Should be | Issue |
|---|---|---|---|
| `tenant_id: "org-default"` (12 places) | `programs/grdr-server/src/auth.rs`, `rpc/mod.rs`, `federation/runtime.rs`, `federation/persist.rs`, `federation/oidc.rs`, `store/surfaces_types.rs` | Organisation from the authenticated credential | #441 |
| `console-admin` with scope `*`; `operator-admin` with a fixed scope list | `programs/grdr-server/src/auth.rs` | Principals with role bindings | #381, #442, #449 |
| 40 scope strings in proto options; static `RestPolicy` per handler (PR #180) | `contracts/proto/grdr/api/**`, `programs/grdr-server/src/rest/authz.rs` | Catalogue ids from one permission catalogue | #442 |
| Issuer `https://auth.{brand.domain}` | `crates/grdr-identity/src/jwt_keys.rs::default_issuer_origin` | Configured public URL | #444 |
| Trusted issuers, scopes, lifetimes compiled in | `programs/grdr-server/src/federation/defaults.json` (`include_str!`) | Per-organisation trust anchors; bounds in `contracts/limits.toml` | #444 |
| Development CORS origins as defaults | `programs/grdr-server/src/auth.rs::build_cors_layer` | Configuration only | #440 |
| Hidden generated step-up secret | `programs/grdr-server/src/main.rs` | Configured, or a clear error | #440 |

**Duplicated sources of truth**
- Permissions: proto scopes, Cedar console actions, design 21's catalogue, and code tables (#442).
- Machines: check-in device records, federation `enrolled_devices`, deployment-key admissions (#447).
- Users: demo `user_directory`, federation `scim_users`, and user ids seen in check-ins (#381).
- Tenancy: federation state keyed by tenant while the rest of the store is not (#441).

**Coupled designs**
- One console secret is at once the sign-in, the SCIM credential, the workload enrolment credential and every person's identity, so rotating it for one purpose breaks all the others (#143, #443, #445).
- One step-up secret proves presence for every approver, so it cannot say who approved (#143, #397).
- The token issuer is coupled to the compiled brand rather than to the deployment (#444).

### Out of scope, noted for other audits

- Device check-in authenticity and the enrolment token's scope belong to #332 and #384, filed by the inventory and lifecycle audits.
- Local IPC caller identity on the endpoint (`crates/grdr-peer-os`) was read but not exercised; its Windows parent-chain defect is #238. Daemon-side approver keys are #296.
- White-label branding beyond the token issuer belongs to the embedded and MSP audit (#225).
