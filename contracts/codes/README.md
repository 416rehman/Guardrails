# codes

The register of error codes. Every error a Guardrails program reports carries a code of the form `GRDR-<AREA>-<NNNN>` (for example `GRDR-SCHEMA-0001`), so a message can be searched for and traced to the code that produced it.

## What is here

`registry.toml` lists each code with its owning crate or program and the source file that defines it. A code is unique, has four digits and is never reused for a different meaning.

## Use it

Find the source of a code you saw in a log:

```sh
grep "GRDR-WIRE-0001" contracts/codes/registry.toml
```

Check the register against the code (every code in the source is registered, and none is registered twice):

```sh
node scripts/check-architecture.mjs
```

## Related

- [`grdr-schema`](../../crates/grdr-schema/): checks the register's format in its tests.
