# cedar

The Cedar schemas that every Guardrails policy is checked against. A policy that uses a name the schema does not define is rejected.

## Who uses it

People who write policies and packs, and the tools that check them.

## What is here

- `v1alpha2.cedarschema`: the endpoint plane, namespace `Grdr`. It defines the types a decision is made about (a session or process as the principal, actions such as `file.write`, `exec` or `net.request`, and resources such as paths, executables and configuration targets) and the context fields a rule may read. `context.schedule` carries the active schedule window names (`window_tags`), the UTC hour and ISO weekday, and `in_maintenance`, all derived from the decision time; the windows come from [`packs/lists/schedule-windows.yaml`](../../packs/lists/) and the organisation layer.
- `console_v1alpha1.cedarschema`: the entity types of the Console plane, namespace `Grdr::Console`: organisations, users, service accounts, agent sessions, roles, permissions and the records they act on.
- `operator_v1alpha1.cedarschema`: the entity types of the Operator plane, namespace `Grdr::Operator`, kept separate from the Console.
- `console_support_base_v1alpha1.cedar`: the fixed rule for an organisation's side of support access. Only the organisation owner, signed in as a person and confirmed with a passkey in the last five minutes, approves support access or allows operator break-glass; a token or an agent session never does.
- `operator_support_base_v1alpha1.cedar`: the fixed rules every support access request is checked against. An operator reads an organisation only under an active grant they hold for that organisation; break-glass needs a second person who confirmed with a passkey in the last five minutes, never the requester, a token or the bootstrap account.

The actions of the Console and Operator planes come from [`contracts/access/permissions.toml`](../access/), so `grdr-schema` generates one Cedar action per catalogue permission and the permission catalogue is the single list of them.

The schemas are embedded in the program by [`grdr-schema`](../../crates/grdr-schema/).

## Use it

Check a policy against the schema:

```sh
cargo run -p grdr-schema-lint -- check
```

To write a rule, see [Adding a rule or pack](../../resources/docs/content/extending/adding-a-rule-or-pack.md).

## Status

The runtime schema version is `v1alpha2`; the Console and Operator schemas are `v1alpha1`. Changes need an accepted RFC; see [`rfcs/`](../../rfcs/).

## Related

- [`packs/`](../../packs/): the policies written against these schemas.
