# homebrew

Template and inputs for rendering the macOS User-profile Homebrew formula (`brew install` and `brew services`).

## Who uses it

macOS developers installing the User profile without elevation, and release automation publishing formula updates to the project tap.

## What is here

| File | Purpose |
| --- | --- |
| `grdr.rb.in` | Homebrew Ruby formula template populated from the signed `release-manifest.json`, `deploy/release/dist.toml`, and `contracts/interface/brand/brand.toml` |

## Render it

Render a formula against a signed release manifest:

```sh
python3 -I -B deploy/release/release_tools.py homebrew-formula \
  --manifest path/to/release-manifest.json \
  --out path/to/Formula/grdr.rb
```

Then validate syntax and strict Homebrew audit rules on macOS:

```sh
brew style path/to/Formula/grdr.rb
brew audit --strict --formula <tap>/grdr
```

## Limits

- Installs the User-profile CLI, hook shim, daemon, and worker programs into the Homebrew prefix and records `update_authority = "managed"` so `brew upgrade` owns binary upgrades while `grdr-updater` skips A/B binary slot writes.
- Requires both `aarch64` and `x86_64` macOS `user-archive` entries in `release-manifest.json`.
- Before removing the package with `brew uninstall`, run `grdr uninstall` to restore agent hook settings cleanly.

## Related

- [`../README.md`](../README.md): packaging definitions overview.
- [`../../release/README.md`](../../release/README.md): release manifest assembly and tap publishing.
