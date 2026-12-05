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

## Root ceremony

The project's update root (The Update Framework, TUF) is made by the root ceremony workflow, `.github/workflows/root-ceremony.yml`, never on one machine. `ceremony/ceremony.toml` lists the custodians and the GitHub Actions environment each runs in: the release signer and the online `release-ops` key in `release-signer`, the rebuilder in `rebuilder`. A change to that file landing on `main` runs the ceremony:

1. Each environment creates its custodians' keys with `grdr server keys init --ceremony --phase contribute`, keeps them as its secret `GRDR_TUF_KEYS` and publishes only the public contributions.
2. A job outside both environments drafts the unsigned root from the contributions.
3. Each environment signs the draft with its root key and publishes only the signature.
4. A last job checks the 2-of-2 root threshold, writes `tuf/1.root.json` (the path `dist.toml` names) and `tuf/1.root.transcript.json`, which lists every custodian, its environment and whether it signed, checks both with `ceremony_tools.py check-root`, and opens a pull request with them.

Before the first run, create the `release-signer` and `rebuilder` environments with deployment branches limited to `main`, and give each a `GRDR_CEREMONY_TOKEN` secret: a fine-grained token for this repository only, with Environments read and write, which the rounds use to store and read nothing but their own environment's secret. The workflow refuses to run if an environment is missing or admits another branch, and refuses a second ceremony once a transcript is committed (a new root is a rotation).

To try the whole ceremony without keeping keys, for example on a fork, dispatch the workflow with `dry_run` set (the default): it runs every round with throwaway keys in `GRDR_TUF_DRYRUN_KEYS`, deletes them after signing, uploads the root and transcript as the `ceremony-output` artefact and opens no pull request. A dry run needs the environments and tokens but not the branch limit.

Check the committed root and its transcript: `python3 -I -B deploy/release/ceremony_tools.py check-committed`.

## Status

`tuf/1.root.json` was made before the ceremony existed, by one process holding every key, so it carries no transcript; the first ceremony run replaces it. `sigstore/trusted_root.json` is the public Sigstore trusted root that release signatures are checked against. `node scripts/verify-deploy-artifacts.mjs` fails if either file `dist.toml` names is missing.

## Related

- [`contracts/support.toml`](../../contracts/support.toml): the support and compatibility matrix.
- [`grdr-update`](../../crates/grdr-update/) and [`grdr-updater`](../../programs/grdr-updater/): the code that checks updates.
