# fixtures

Test data for [`grdr-intel`](../../README.md).

`sample-intel-pack.json` is a small example of the threat-intelligence pack format: the pack id (`grdr.intel.core`), a publisher, a list of well-known domains (`guard_domains`, such as `github.com` and `crates.io`) that are matched on the exact host only, never on a look-alike subdomain, and two sample records with made-up identifiers. Each record has an id, a title, a severity and a withdrawn flag.

It is test data, not a live feed. Guardrails does not download or apply intel packs today.

```sh
cargo test -p grdr-intel --locked
```
