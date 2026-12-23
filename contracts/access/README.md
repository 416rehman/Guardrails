# access

Who may do what in Guardrails: one catalogue of permissions, the built-in roles made from it, and the base policies every role is held to.

## Who uses it

Owners who decide what each person, automation and agent may do, and contributors who add an API method or REST operation.

## What is here

- `permissions.toml`: every permission, such as `audit.read` or `policy.change.approve`. Each names its realm (`console`, `operator` or `device`), the Cedar resource type it acts on, whether it reads, proposes or writes, and whether it can widen access.
- `roles.toml`: the built-in roles, each a list of permissions. Console roles: `owner`, `policy-author`, `policy-contributor`, `policy-approver`, `responder`, `investigator`, `content-reader`, `auditor`, `privacy-officer`, the three provider technician roles and `gateway`. Operator roles: `platform-operator`, `gitops-operator` and `platform-observer`.
- `console.cedar`: the base forbids of the Console. They hold whatever a role grants: an author never approves their own policy change, a requester never approves their own Exception or re-identification (nor does the person an authoring or requesting agent session acts for), no person or service account holds policy writing together with response (`response.execute` or `response.execute.wide`), and an agent session never changes state or asks to re-identify anyone. Only the deployment's own `--api-token` is exempt from separation of duties. Each forbid carries the `@reason`, `@message` and `@fix` a refused caller sees.
- `operator.cedar`: the base forbid of the Operator plane. Publishing a deployment settings revision from the Operator console needs a passkey proof from the last five minutes; an Operator API token needs a step-up proof with the request when the revision widens a setting.

Every API method names its permission in the `permission` option of its proto definition, every REST operation names one in `programs/grdr-server/src/rest/endpoints.json`, every authenticated federation route (AuthZEN, SCIM, SSF, OAuth administration and enrolment) names one in `programs/grdr-server/src/federation/routes.json`, and every tool of the MCP server names one in `programs/grdr-server/src/mcp_server/catalogue.rs`. `cargo run -p grdr-schema-lint -- check` fails when one is missing or names a permission that is not in the catalogue. It also fails a method with side effects, or a REST operation or federation route other than `GET` or `HEAD` and not marked `read_only`, that names a `read` permission, unless `permissions.toml` lists it under `[[read_side_effect]]` with a reason. Server code names any other permission only through `programs/grdr-server/src/access/perm.rs`; a test fails a permission literal anywhere else.

## Use it

Bind roles to a principal in the server's `--principals-file` or to a signed-in account in the browser sign-in file:

```json
{ "id": "acc_ci", "tenant": "org-default", "plane": "console", "roles": ["auditor"], "token_sha256": "..." }
```

An organisation adds custom roles from the same Console permissions on the Users page or through `RoleService` (`CreateRole`, `UpdateRole`, `DeleteRole`). A custom role id is lowercase words joined by hyphens and cannot reuse a built-in id. `server.tenancy.custom_roles_max` in `contracts/limits.toml` caps how many one organisation keeps, and `custom_role_name_max_chars` and `custom_role_summary_max_chars` cap a role's name and summary. You cannot change or delete a role you hold. Adding a permission that widens access, or one you do not hold yourself, needs a fresh passkey step-up. Custom roles are changed from the Console of the organisation whose store holds them. Every change is stored in one write with its audit record (`access.role.created`, `.updated` or `.deleted`), which names the organisation, realm and kind of actor, the permission digests before and after and whether it widened; the record then moves to the audit log, and one a stop interrupted moves at the next start. `ListRoles` shows the accounts bound to each role. The server caches each organisation's custom roles for `server.tenancy.custom_role_cache_secs` (5 seconds, at most `custom_role_cache_entries` organisations) and drops the entry on every change it makes.

Responders end a single device or session with `response.execute`; an organisation-wide kill switch needs `response.execute.wide`, which `provider-response-technician` does not hold.

Automation that needs its own credential is a service account: create one with `ServiceAccountService/CreateServiceAccount`, naming what it is for and the roles it holds, and the server answers once with its token (`grdr_sk_` followed by 256 random bits; only a digest is kept). The token authenticates on the Console listener and acts with exactly the roles the account holds when each request arrives, so `UpdateServiceAccount` changes what the next request may do and `DeleteServiceAccount` ends it at once. `RotateServiceAccountToken` replaces the token and the old one stops working. A token lives `server.tenancy.service_account_token_default_days` unless the caller asks for fewer or up to `service_account_token_max_days` (90), an organisation keeps at most `service_accounts_max`, and a name is at most `service_account_name_max_chars`. Listing and reading need `account.read`; creating, changing, rotating and deleting need `role.assign`. The same guards as custom roles apply: you cannot change or delete the account you are signed in as, a role the organisation does not define is refused, and adding a role that widens access or grants a permission you do not hold needs a fresh passkey step-up, which a service account cannot give, so automation never widens anything. Every change is stored with its audit record (`access.service_account.created`, `.updated`, `.token_rotated` or `.deleted`), which names the organisation, realm and kind of actor, the roles before and after and whether it widened, and never the token. `ListRoles` lists the accounts bound to each role next to configured principals.

A directory that provisions users over SCIM does not use a person's or a service account's token. Each identity provider is a connection (`idp_` id, SCIM kind) created with `IdentityProviderService/CreateIdentityProvider`, which answers once with its provisioning credential (`grdr_scim_` followed by 256 random bits; only a digest is kept). The credential holds the single permission `idp.manage`, is accepted on `/scim/v2/*` and refused on every other route, and a console or Operator credential is refused on `/scim/v2/*` with the same 401 as a wrong guess. Each connection resolves its own organisation. `RotateIdentityProviderCredential` issues a new credential and keeps the old one valid for `server.tenancy.identity_provider_rotation_overlap_secs` (86400); `RevokeIdentityProvider` ends all of them at once and `DeleteIdentityProvider` removes a revoked connection. A credential lives up to `identity_provider_credential_max_days` (365) and an organisation keeps at most `identity_providers_max`. Last use is recorded at most once per `identity_provider_last_used_secs`. Every change is audited (`federation.idp_connection.created`, `.credential_rotated`, `.revoked` or `.deleted`) and every SCIM write names the connection as its actor. Listing needs `idp.read`; the other methods need `idp.manage`.

A principal id may be bound only once. The server refuses to start when the principals file, the browser sign-in file, the local console or the operator bootstrap bind one id to different roles, and warns about bound custom role ids no organisation defines.

AuthZEN gateways ask for a decision at `POST /access/v1/evaluation` with a permission id as the action name and its resource type as the resource type. A caller with `access.evaluate` asks about itself. A caller with `access.evaluate.any`, such as one holding the `gateway` role, asks about any principal bound in its organisation or an active agent. The server looks the resource up in the caller's organisation and answers `false` when it does not exist; for a policy change, Exception or re-identification it uses the stored author or requester, never one the gateway asserts. An agent holding an access token reaches only what both its token scopes and its sponsor's roles grant.

## Status

Schemas `grdr.access.permissions.v1alpha1` and `grdr.access.roles.v1alpha1`. The files are embedded at build time by [`grdr-schema`](../../crates/grdr-schema/), which generates the Cedar actions and permits from them. Because they are compiled into the server binary, the release signature is their signature: a release fixes the catalogue, the built-in roles and the base policies, and nothing changes them at runtime.

## Related

- [`contracts/cedar/`](../cedar/): the Console and Operator entity types.
- [Design 21, section 7](../../docs/design/21-tenancy-keys-and-access.md): roles and the separation-of-duties invariants (D-55).
