# cedar

The Cedar schemas that every Guardrails policy is checked against. A policy that uses a name the schema does not define is rejected.

## Who uses it

People who write policies and packs, and the tools that check them.

## What is here

- `v1alpha1.cedarschema`: the endpoint plane, namespace `Grdr`. It defines the types a decision is made about (a session or process as the principal, actions such as `file.write`, `exec` or `net.request`, and resources such as paths, executables and configuration targets) and the context fields a rule may read.
- `console_v1alpha1.cedarschema`: the entity types of the Console plane, namespace `Grdr::Console`: organisations, users, service accounts, agent sessions, roles, permissions and the records they act on.
- `operator_v1alpha1.cedarschema`: the entity types of the Operator plane, namespace `Grdr::Operator`, kept separate from the Console.

The actions of the Console and Operator planes are not written here. `grdr-schema` generates one action per permission in [`contracts/access/permissions.toml`](../access/), so the permission catalogue is the only list of them.

The schemas are embedded in the program by [`grdr-schema`](../../crates/grdr-schema/).

## Use it

Check a policy against the schema:

```sh
cargo run -p grdr-schema-lint -- check
```

To write a rule, see [Adding a rule or pack](../../docs/extending/adding-a-rule-or-pack.md).

## Status

The schema version is `v1alpha1`. Changes need an accepted RFC; see [`rfcs/`](../../rfcs/).

## Related

- [`packs/`](../../packs/): the policies written against these schemas.
