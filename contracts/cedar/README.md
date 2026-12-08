# cedar

The Cedar schemas that every Guardrails policy is checked against. A policy that uses a name the schema does not define is rejected.

## Who uses it

People who write policies and packs, and the tools that check them.

## What is here

- `v1alpha1.cedarschema`: the endpoint plane, namespace `Grdr`. It defines the types a decision is made about (a session or process as the principal, actions such as `file.write`, `exec` or `net.request`, and resources such as paths, executables and configuration targets) and the context fields a rule may read.
- `console_v1alpha1.cedarschema`: the Console plane, namespace `Grdr::Console`: who may see and change what in the web Console (organisations, groups, users, service accounts, policy packs and so on).
- `operator_v1alpha1.cedarschema`: the Operator plane, kept separate from the Console.
- `console_support_base_v1alpha1.cedar`: the fixed rule for an organisation's side of support access. Only the organisation owner, signed in as a person and confirmed with a passkey in the last five minutes, approves support access or allows operator break-glass; a token or an agent session never does.
- `operator_support_base_v1alpha1.cedar`: the fixed rules every support access request is checked against. An operator reads an organisation only under an active grant they hold for that organisation; break-glass needs a second person who confirmed with a passkey in the last five minutes, never the requester, a token or the bootstrap account.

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
