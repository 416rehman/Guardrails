# release

How Guardrails is versioned, published and updated: the release automation settings, the registry of where things live and the schema of the release manifest.

## Who uses it

Release engineers, and operators who want to know where Guardrails fetches updates from.

## What is here

- `release-please-config.json` and `.release-please-manifest.json`: settings for release-please, which opens a release pull request and builds the changelog and version numbers from the Conventional Commit messages on `main`. It uses the `rust` release type and tags with a `v` prefix. Before 1.0 a breaking change bumps the minor version and a feature bumps the patch version.
- `components.toml`: the data-driven inventory of released endpoint programs, desktop app, shared libraries, server binary, archive formats (`tar.zst` on Linux and macOS, `zip` on Windows), and packaging manifest drift targets.
- `dist.toml`: the distribution registry. It lists the release download address, the update metadata and mirror addresses, the container, Helm, crate, apt, RPM, winget and Homebrew locations, the update trust mode (`tuf`) and the update authorities (`self`, `managed` or `image`). It sets `phone_home = false`.
- `msix_tools.py`, `msix_build.py`: render the per-user MSIX manifest, install descriptor and `.appinstaller` file from [`../packaging/msix`](../packaging/msix/) (`render-msix-manifest`), pack, bundle and sign the bundle (`build-msix-bundle`) and write the release-notes label for a bundle without a platform signature (`render-install-notes`).
- `release-manifest.schema.json`: the JSON schema of the signed release manifest that lists a release's files, digests and compatibility. A Windows bundle that has no platform signature carries `install_label: not-installable-without-developer-mode` there.

## Kernel objects

Each release carries the Linux kernel object for x86_64 and aarch64: `grdr-kernel-object-<version>-<arch>.o`, its `.sha256` digest, and the signed manifest (`.manifest.json`, `.manifest.sig`) the node sensor checks before it loads the object. The release job signs the manifest with the key in the `kernel-object-signing` environment secret `KERNEL_OBJECT_SIGNING_SEED`; the matching public key is the `grdr-kernel-object-manifest` entry of the daemon's trusted-key store. The manifest sequence is the commit time, so it only rises.

## Use it

Nothing here is run by hand. Release engineers use the pull request that release-please opens. To check the schema, the files that refer to it and that every path in `dist.toml` exists, run `node scripts/verify-deploy-artifacts.mjs`.

## Root ceremony

The project's update root (The Update Framework, TUF) is made by the root ceremony workflow, `.github/workflows/root-ceremony.yml`, never on one machine. `ceremony/ceremony.toml` lists the ten custodian keys and the GitHub Actions environment each lives in: root, targets and binaries are each 2 of 2, one key in `release-signer` and one in `rebuilder`, and content, rollout, snapshot and timestamp each have their own `release-signer` key (design 22 section 6.1). A change to that file landing on `main` runs the ceremony:

1. Each environment creates its keys with `grdr server keys init --ceremony --phase contribute`, keeps each as its own environment secret (`GRDR_TUF_ROOT_KEY`, `GRDR_TUF_TARGETS_KEY` and so on, as `ceremony.toml` names them) and publishes only the public contributions. It refuses to overwrite a secret that already exists.
2. A job outside both environments drafts the unsigned root from the contributions.
3. Each environment checks the draft's `created_at` skew and lifetime against its own clock, rebuilds the draft from the contributions and the ceremony terms, confirms every contribution of its environment against its keys, signs the draft with its root key only if all checks pass, and publishes only the signature.
4. A last job checks the 2-of-2 root threshold, writes `tuf/1.root.json` (the path `dist.toml` names) and `tuf/1.root.transcript.json`, which lists every custodian, its environment and whether it signed, checks both with `ceremony_tools.py check-root`, and opens a pull request with them.

Before the first run:

- Create the `release-signer` and `rebuilder` environments with deployment branches limited to `main`.
- Create a GitHub App installed on this repository only, with the repository permissions Environments (read and write), Contents (read and write) and Pull requests (read and write). In each environment, set the variable `GRDR_CEREMONY_APP_CLIENT_ID` to its client id and the secret `GRDR_CEREMONY_APP_KEY` to its private key. Each job mints a token that lasts one hour, stores and reads only its own environment's secrets, and the `release-signer` environment's token opens the pull request.

The workflow refuses to run if an environment is missing or admits another branch, if a workflow other than those `ceremony.toml` lists can run in a custodian environment (`ceremony_tools.py check-workflows`, also run by `verify` and `release`), and refuses a second ceremony once a transcript is committed (a new root is a rotation). If a run stores keys but its root is never committed, delete that run's `GRDR_TUF_*_KEY` secrets from both environments by hand before running it again.

Dispatching the workflow by hand is always a dry run, for example on a fork: it runs every round with throwaway keys in `GRDR_TUF_DRYRUN_*` secrets, deletes them when the run ends whatever its result, uploads the root and transcript as the `ceremony-output` artefact and opens no pull request. A dry run needs the environments and the app but not the branch limit.

Check the committed root and its transcript: `python3 -I -B deploy/release/ceremony_tools.py check-committed`.

## Status

`tuf/1.root.json` was made before the ceremony existed, by one process holding every key, so it carries no transcript; the first ceremony run replaces it. `sigstore/trusted_root.json` is the public Sigstore trusted root that release signatures are checked against. `node scripts/verify-deploy-artifacts.mjs` fails if either file `dist.toml` names is missing.

## Related

- [`contracts/support.toml`](../../contracts/support.toml): the support and compatibility matrix.
- [`grdr-update`](../../crates/grdr-update/) and [`grdr-updater`](../../programs/grdr-updater/): the code that checks updates.
