# ADR-0058: The brand manifest holds the brand only, has one reader, and ARCH-009 scans for its values

- Status: proposed
- Date: 2026-12-05
- Decided by: chief architect
- Spine: D-66, P14
- Requires: nothing
- RFC: not required: no spine, public-crate, wire or schema change
- Work items: #485

Partly supersedes ADR-0003: the repository identity no longer lives in the brand manifest.

## Context
ADR-0003 put the repository identity in `brand/brand.toml` beside the product names. A partner replacing the manifest then also had to replace where it fetches source and images from, and nothing read those keys: release, package and container origins were already in `dist.toml`. Seven programs parsed the manifest each in its own way, and ARCH-009 had no implementation (audit #225).

## Decision
`brand/brand.toml` holds product names, the domain and the values derived from it, OS identities, display strings, assets, tokens and legal names. Where the source and its releases, packages and images live is distribution configuration in `dist.toml` `[endpoints]` and `[registries]`. `grdr_schema::brand` is the only parser of the manifest and declares once which keys are names; `grdr-interface-gen` writes that list to `contracts/interface/generated/brand-literals.json`, and the ARCH-009 scan reads it.

## Enforced by
`BrandManifest` denies unknown keys, so a `[repository]` table fails to load. ARCH-009 (`scripts/brand-literals.mjs`, run by `check-architecture.mjs` and the commit gate) fails a brand value in product source outside the manifest; exceptions in `contracts/brand-literals-allow.toml` name an open issue and pin their values and count. The interface generator's drift check keeps the literal list in step with the manifest.

## Consequences
A rebrand is a manifest change plus generated output; a fork that moves the source changes only `dist.toml`.

## Alternatives rejected
- A `[repository]` table in `dist.toml`: nothing reads it, and the origins it would describe are already there.
- A second list of brand values in the scan script: two sources of truth for the same key classes.

## Revisit when
A program needs the source repository's identity at run time.
