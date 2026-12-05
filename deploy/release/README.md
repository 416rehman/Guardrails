# release

How Guardrails is versioned, published and updated: the release automation settings, the registry of where things live and the schema of the release manifest.

## Who uses it

Release engineers, and operators who want to know where Guardrails fetches updates from.

## What is here

- `release-please-config.json` and `.release-please-manifest.json`: settings for release-please, which opens a release pull request and builds the changelog and version numbers from the Conventional Commit messages on `main`. It uses the `rust` release type and tags with a `v` prefix. Before 1.0 a breaking change bumps the minor version and a feature bumps the patch version.
- `dist.toml`: the distribution registry. It lists the release download address, the update metadata and mirror addresses, the container, Helm, crate, apt, RPM, winget and Homebrew locations, the update trust mode (`tuf`) and the update authorities (`self`, `managed` or `image`). It sets `phone_home = false`.
- `release-manifest.schema.json`: the JSON schema of the signed release manifest that lists a release's files, digests and compatibility.

## Kernel objects

Each release carries the Linux kernel object for x86_64 and aarch64: `grdr-kernel-object-<version>-<arch>.o`, its `.sha256` digest, and the signed manifest (`.manifest.json`, `.manifest.sig`) the node sensor checks before it loads the object. The release job signs the manifest with the key in the `kernel-object-signing` environment secret `KERNEL_OBJECT_SIGNING_SEED`; the matching public key is the `grdr-kernel-object-manifest` entry of the daemon's trusted-key store. The manifest sequence is the commit time, so it only rises.

## Use it

Nothing here is run by hand. Release engineers use the pull request that release-please opens. To check the schema and the files that refer to it, run `node scripts/verify-deploy-artifacts.mjs`.

## Status

`dist.toml` names an update root file (The Update Framework, TUF) (`deploy/release/tuf/1.root.json`) and a Sigstore trusted root file that are not in the repository yet, so a release cannot be verified from these settings alone until they are added.

## Related

- [`contracts/support.toml`](../../contracts/support.toml): the support and compatibility matrix.
- [`grdr-update`](../../crates/grdr-update/) and [`grdr-updater`](../../programs/grdr-updater/): the code that checks updates.
