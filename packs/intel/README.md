# intel

A sample threat-intelligence pack: a small, ready-to-read example of the format [`grdr-intel`](../../crates/grdr-intel/) understands.

## What it contains

`sample-intel-pack.json`: the pack id (`grdr.intel.core`), a publisher, a list of well-known domains (`guard_domains`, such as `github.com` and `crates.io`) that are matched on the exact host only, never on a look-alike subdomain, and two sample records (for example a credential-stealing npm package). Each record has an id, a title, a severity and a withdrawn flag.

## Status

This is an example, not a live feed. Guardrails does not download or apply intel packs today, and no program imports this file.

## Use it

```sh
cargo test -p grdr-intel --locked
```

## Related

- [`grdr-intel`](../../crates/grdr-intel/): the parser and index.
- [`lists/intel-governance.yaml`](../lists/): governance settings.
