# access

Who may do what in Guardrails: one catalogue of permissions, the built-in roles made from it, and the base policies every role is held to.

## Who uses it

Owners who decide what each person, automation and agent may do, and contributors who add an API method or REST operation.

## What is here

- `permissions.toml`: every permission, such as `audit.read` or `policy.change.approve`. Each names its realm (`console`, `operator` or `device`), the Cedar resource type it acts on, whether it reads, proposes or writes, and whether it can widen access.
- `roles.toml`: the built-in roles, each a list of permissions. Console roles: `owner`, `policy-author`, `policy-contributor`, `policy-approver`, `responder`, `investigator`, `content-reader`, `auditor`, `privacy-officer`, the three provider technician roles and `gateway`. Operator roles: `platform-operator`, `gitops-operator` and `platform-observer`.
- `console.cedar`: the base forbids of the Console. They hold whatever a role grants: an author never approves their own policy change, one person never uses policy writing and response together, and an agent session never changes state itself. Each forbid carries the `@reason`, `@message` and `@fix` a refused caller sees.

Every API method names its permission in the `permission` option of its proto definition, and every REST operation names one in `programs/grdr-server/src/rest/endpoints.json`. `cargo run -p grdr-schema-lint -- check` fails when one is missing or names a permission that is not in the catalogue.

## Use it

Bind roles to a principal in the server's `--principals-file` or to a signed-in account in the browser sign-in file:

```json
{ "id": "acc_ci", "tenant": "org-default", "plane": "console", "roles": ["auditor"], "token_sha256": "..." }
```

An organisation adds custom roles from the same Console permissions on the Users page or through `RoleService` (`CreateRole`, `UpdateRole`, `DeleteRole`). A custom role id is lowercase words joined by hyphens and cannot reuse a built-in id. `server.tenancy.custom_roles_max` in `contracts/limits.toml` caps how many one organisation keeps.

AuthZEN gateways ask for a decision at `POST /access/v1/evaluation` with a permission id as the action name and its resource type as the resource type. A caller with `access.evaluate` asks about itself. A caller with `access.evaluate.any`, such as one holding the `gateway` role, asks about any principal bound in its organisation or an active agent, which acts with its sponsor's roles.

## Status

Schemas `grdr.access.permissions.v1alpha1` and `grdr.access.roles.v1alpha1`. The files are embedded at build time by [`grdr-schema`](../../crates/grdr-schema/), which generates the Cedar actions and permits from them.

## Related

- [`contracts/cedar/`](../cedar/): the Console and Operator entity types.
- [Design 21, section 7](../../docs/design/21-tenancy-keys-and-access.md): roles and the separation-of-duties invariants (D-55).
