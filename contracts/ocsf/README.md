# ocsf

The part of the OCSF 1.9.0 schema that Guardrails writes, so a test can check every exported event against it.

## Who uses it

Contributors changing the OCSF mapping in [`grdr-export`](../../crates/grdr-export/).

## What is here

| File | What it holds |
| --- | --- |
| `ocsf-1.9.0.subset.json` | For each class Guardrails writes (Process Activity, File System Activity, Network Activity, HTTP Activity, API Activity, Detection Finding, Software Inventory Info) and each object those classes use: the attributes, their types, the allowed ids and which attributes are required |
| `ocsf-1.3.0.subset.json` | The same for OCSF 1.3.0, which the kit and receipt mappings also write |
| `adr-0.1.0.extension.json` | The provisional `adr` extension (uid 990): Agent Session Activity (990001), Sensor Health (990004), the `adr` profile attributes and their objects. It applies to 1.9.0 events only, and is replaced by the registered extension once that exists |

The subsets are cut from the public schema at <https://schema.ocsf.io/1.9.0/api> and <https://schema.ocsf.io/1.3.0/api>; each file records its source and read date. Attributes that only a profile makes required are not marked required. An event that uses an attribute the file does not list, or leaves out a required one, fails the `grdr-export` tests, which also check the kit goldens in [`grdr-schema`](../../crates/grdr-schema/tests/kit/golden/).

## Use it

```sh
cargo test -p grdr-export --locked ocsf
```

When the mapping gains a class, add the class and any new objects to the file from the schema server.
