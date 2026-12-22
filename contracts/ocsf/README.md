# ocsf

The part of the OCSF 1.9.0 schema that Guardrails writes, so a test can check every exported event against it.

## Who uses it

Contributors changing the OCSF mapping in [`grdr-export`](../../crates/grdr-export/).

## What is here

| File | What it holds |
| --- | --- |
| `ocsf-1.9.0.subset.json` | For each class Guardrails writes (Process Activity, File System Activity, Network Activity, HTTP Activity, API Activity, Detection Finding) and each object those classes use: the attributes, their types, the allowed ids and which attributes are required |

The file is cut from the public schema at <https://schema.ocsf.io/1.9.0/api>. Attributes that only a profile makes required are not marked required. An event that uses an attribute the file does not list, or leaves out a required one, fails the `grdr-export` tests.

## Use it

```sh
cargo test -p grdr-export --locked ocsf
```

When the mapping gains a class, add the class and any new objects to the file from the schema server.
