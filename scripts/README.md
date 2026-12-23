# scripts

Node scripts that check the repository's rules. CI runs them, and you can run them before you push. They need Node.js 22 or newer and no installed packages.

## Who uses it

Contributors and CI.

## Scripts

| Script | What it checks | Run |
| --- | --- | --- |
| `check-docs.mjs` | Links, front matter and wording in the documentation, and that the generated reference pages build from their sources | `node scripts/check-docs.mjs` |
| `check-readmes.mjs` | Required module READMEs and their relative links, using [`scripts/readme-folders.toml`](readme-folders.toml) | `node scripts/check-readmes.mjs` |
| `check-docs-gen.mjs` | Writes the reference pages under `docs/product/reference/_generated/` (ignored by git, never committed). With no flag it checks that every source parses and that two runs give identical output | `node scripts/check-docs-gen.mjs --write` |
| `check-architecture.mjs` | Crate layers and allowed dependencies, the error-code register, the `unsafe` register, the plans file and `operator-no-content` (ARCH-026). Needs `cargo` | `node scripts/check-architecture.mjs` (add `--write-unsafe-ranges` to refresh line ranges) |
| `check-operator-no-content.mjs` | The Operator Plane carries no tenant content: no field reachable from a `grdr.operator.*` message has the content data class, and no operator handler names a content read or key unwrap. Rules and exceptions are in `[operator_no_content]` of `contracts/architecture.toml`; `check-architecture.mjs` runs it | `node --test scripts/check-operator-no-content.test.mjs` |
| `licence-lint.mjs` | Licence and copyright headers on files, against `security/supply-chain/` | `node scripts/licence-lint.mjs` |
| `verify-deploy-artifacts.mjs` | Compose, packaging, Helm and release files. Needs Python 3, Docker and Helm | `node scripts/verify-deploy-artifacts.mjs` |
| `gen-replica-profiles.mjs` | Regenerates the server chart's `_replicas.tpl` from `[platform.replica_safe]` in `contracts/support.toml`; `--check` fails when it is stale | `node scripts/gen-replica-profiles.mjs` |
| `postgres-live.mjs` | The outbox import, its delivery signing key, a cluster server reading imported rows, and `grdr server migrate` moving an outbox, against a throwaway PostgreSQL 18 container with TLS. Needs Docker, OpenSSL and cargo | `node scripts/postgres-live.mjs` |
| `gen-desktop-icons.mjs` | Regenerates the desktop app's icon file from the Lucide icons in `node_modules` (or `GRDR_LUCIDE_ICONS_DIR`), and fails if an OS glyph in `icons.toml` is missing | `node scripts/gen-desktop-icons.mjs` |

Helpers used by the scripts above: `docs-rules.mjs`, `rust-scan.mjs`, `unsafe-register.mjs`, `glob-match.mjs`, `markdown-blocks.mjs`, `markdown-destinations.mjs`, `markdown-html.mjs`, `markdown-links.mjs`, `toml-parse.mjs`, `verify-deploy-containers.mjs`, `verify-deploy-helm.mjs`, `verify-deploy-helm-cases.mjs` and `verify-deploy-packaging.mjs`. The `*.test.mjs` files are their tests:

```sh
node --test scripts/check-architecture.test.mjs scripts/check-docs.test.mjs scripts/check-readmes.test.mjs scripts/postgres-live.test.mjs
```

## Related

- [`security/`](../security/) and [`contracts/`](../contracts/): the data these scripts read.
- [`.github/workflows`](../.github/workflows/): where CI runs them.
