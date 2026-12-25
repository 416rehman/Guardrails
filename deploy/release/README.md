# release

How Guardrails is versioned, published and updated: the release automation settings, the registry of where things live and the schema of the release manifest.

## Who uses it

Release engineers, and operators who want to know where Guardrails fetches updates from.

## What is here

- `release-please-config.json` and `.release-please-manifest.json`: settings for release-please, which opens a release pull request and builds the changelog and version numbers from the Conventional Commit messages on `main`. It uses the `rust` release type and tags with a `v` prefix. Before 1.0 a breaking change bumps the minor version and a feature bumps the patch version.
- `components.toml`: the data-driven inventory of released endpoint programs, desktop app, shared libraries, server binary, archive formats (`tar.zst` on Linux and macOS, `zip` on Windows), and packaging manifest drift targets. Every asset kind says whether it is a TUF `binaries` target (`binaries_target`), and a kind that is one names its `component`; `asset_kind_tools.py` reads and checks that, and `release-manifest.json` repeats the answer for each asset.
- `dist.toml`: the distribution registry. It lists the release download address, the update metadata and mirror addresses, the container, Helm, crate, apt, RPM, winget and Homebrew locations, the update trust mode (`tuf`) and the update authorities (`self`, `managed` or `image`). It sets `phone_home = false`.
- `chart_tools.py`: the `stamp-chart-digests` command, which writes the digest of the image each chart runs, and the registry it was pushed to, into the `values.yaml` of each chart listed under `[[charts]]` in `components.toml`.
- `oci_tools.py`, `oci_cli.py`, `oci_compose.py`: the container images (`[[images]]` in `components.toml`) and charts a release publishes. `oci-plan` turns `components.toml` and `dist.toml` into the build matrix, the tags and the registry; `oci-record`, `oci-leg-digests` and `oci-collect` write and gather the digest of each pushed image and chart; `render-release-compose` renders the Compose files; and `collect-artefacts` and `build-manifest` take the resulting `oci-digests.json` so `release-manifest.json` lists every digest.
- `helm_tools.py`: the `install-helm` command, which installs the Helm release pinned in `security/supply-chain/build-tools.toml` after checking its archive digest.
- `msix_tools.py`, `msix_build.py`: render the per-user MSIX manifest, install descriptor and `.appinstaller` file from [`../packaging/msix`](../packaging/msix/) (`render-msix-manifest`), pack, bundle and sign the bundle (`build-msix-bundle`) and write the release-notes label for a bundle without a platform signature (`render-install-notes`).
- `release-manifest.schema.json`: the JSON schema of the signed release manifest that lists a release's files, digests and compatibility. A Windows bundle that has no platform signature carries `install_label: not-installable-without-developer-mode` there.
- `ceremony_tools.py` and `workflow_checks.py`: plan the root ceremony, and check that only the workflows and jobs `ceremony.toml` lists use a custodian environment.

## Kernel objects

Each release carries the Linux kernel object for x86_64 and aarch64: `grdr-kernel-object-<version>-<arch>.o`, its `.sha256` digest, and the signed manifest (`.manifest.json`, `.manifest.sig`) the node sensor checks before it loads the object. The release job signs the manifest with the key in the `kernel-object-signing` environment secret `KERNEL_OBJECT_SIGNING_SEED`; the matching public key is the `grdr-kernel-object-manifest` entry of the daemon's trusted-key store. The manifest sequence is the commit time, so it only rises.

## Use it

Nothing here is run by hand. Release engineers use the pull request that release-please opens. To check the schema, the files that refer to it and that every path in `dist.toml` exists, run `node scripts/verify-deploy-artifacts.mjs`.

## Images and charts

Each release publishes the `grdr-server` and `grdr-node-sensor` images as `linux/amd64` and `linux/arm64` indexes, and both Helm charts, to the registry that `[registries]` in `dist.toml` names. `[[images]]` in `components.toml` lists each image with its Containerfile, platforms and Cargo packages, and `[oci.runners]` gives the runner that builds each platform without emulation.

- Each index is tagged `<version>` and `<major>.<minor>` (a prerelease only gets `<version>`), signed with Cosign by digest, and carries its CycloneDX SBOM and SLSA provenance as referrers in the registry. A chart is pushed to `[registries].helm_oci` with its version and `appVersion` set to the release version, and `image.digest` and `global.imageRegistry` set to what the release pushed. It is signed by digest.
- `embedded.yml` and `ha.yml` of [`../compose`](../compose/) are rendered as `grdr-<version>-<name>.compose.yml` with `image:` set to the digest of the pushed image and no `build:` block. They are signed and attached to the GitHub Release.
- Pushing runs only on `main` of a public repository, and a TUF dry run pushes only under a test namespace. To dry run it, start the workflow by hand with `registry_namespace` set, for example `ghcr.io/<owner>/grdr-test`: the images go to that namespace and the charts to `charts` beneath it, so the real names stay untouched. A partner rebuild that changes `[registries]` in its own `dist.toml` publishes to its own registry without a workflow change.
- `release-manifest.json` lists each image and chart as a `container-image` or `helm-chart` artefact with its `oci_digest` and a `uri` that ends in `@<digest>`, and the `grdr-server` and `grdr-node-sensor` components carry the image digest. Their signatures live in the registry, so they carry no `sigstore_bundle`.

To check an image: `cosign verify <registry>/grdr-server@sha256:<digest> --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp '^https://github\.com/<owner>/Guardrails/\.github/workflows/release\.yml@'`, and `gh attestation verify oci://<registry>/grdr-server@sha256:<digest> --repo <owner>/Guardrails`.

## Update records for self-updating installs

An install whose update authority is `self` (the Linux user archive, and Protected installs left on self-updating) updates only from TUF records that the release publishes. For each asset that `components.toml` marks as a `binaries` target (today the user archive and the server binary), `.github/workflows/release.yml` publishes a target that two keys sign, the release signer's and the independent rebuilder's, so the updater refuses a file whose bytes differ by one. Installs that a package manager or device management tool updates (MSIX, Homebrew, apt, dnf, Intune, Jamf) keep updating through it and read the same records only to confirm that what is installed matches the release.

The release runs these jobs after the release files are signed and attached:

1. `tuf-build` builds `grdr` and, with `grdr release tuf build`, the unsigned metadata of every marked asset that the `rebuilder` job reproduced byte for byte. An asset it did not reproduce is left out and named in the job summary as not self-updatable this release; the job does not fail. Every version is one above the last published one, and a file over its budget in `contracts/limits.toml` (`[release_tuf]`) fails the build.
2. `tuf-sign-release` runs in the `release-signer` environment. It checks each target against the release files and their SLSA provenance, then signs `binaries`, `targets`, `snapshot` and `timestamp`, each with the key `ceremony.toml` names for that role.
3. `tuf-cosign-rebuilder` runs in the `rebuilder` environment. It adds the second signature to `binaries`, to each target's DSSE envelope and to `targets`, for the digests the rebuilder reproduced only.
4. `tuf-check` runs `grdr release tuf check`: the chain must verify under the pinned root exactly as the updater verifies it, each target must match the release manifest and the URL its source's `target_template` in `dist.toml` gives, and no version may go down.
5. `tuf-publish` writes the `tuf` branch in the order targets, delegated metadata, snapshot, timestamp, and waits for the `metadata` update source in `dist.toml` to serve each stage before the next.

Only `tuf-sign-release` and `tuf-cosign-rebuilder` name a custodian environment, and both run only on `refs/heads/main` of the public repository. Keys reach `grdr release tuf sign` through standard input; no step prints one or writes one to disk.

To exercise the chain without touching the published channel, dispatch `release.yml` with `tuf_mode` set to `dry-run` and `tuf_dry_run_root_run` set to the id of a root ceremony dry run. The jobs then sign with the `GRDR_TUF_DRYRUN_*` keys against that run's `ceremony-output` root, publish no Release assets, tap or branch, and keep the metadata as the `tuf-metadata` artefact. The ceremony deletes its throwaway keys when it ends, so a dry run of the release needs those secrets put back in both environments first. To try the result, pin the dry-run root in a user-profile build, put the metadata and the archive of the machine's triple in one directory laid out as the mirror layout (`tuf/` and `targets/`), and run `grdr update import <dir>`.

## Root ceremony

The project's update root (The Update Framework, TUF) is made by the root ceremony workflow, `.github/workflows/root-ceremony.yml`, never on one machine. `ceremony/ceremony.toml` lists the ten custodian keys and the GitHub Actions environment each lives in: root, targets and binaries are each 2 of 2, one key in `release-signer` and one in `rebuilder`, and content, rollout, snapshot and timestamp each have their own `release-signer` key (design 22 section 6.1). A change to that file landing on `main` runs the ceremony:

1. Each environment creates its keys with `grdr server keys init --ceremony --phase contribute`, keeps each as its own environment secret (`GRDR_TUF_ROOT_KEY`, `GRDR_TUF_TARGETS_KEY` and so on, as `ceremony.toml` names them) and publishes only the public contributions. It refuses to overwrite a secret that already exists.
2. A job outside both environments drafts the unsigned root from the contributions.
3. Each environment checks the draft's `created_at` skew and lifetime against its own clock, rebuilds the draft from the contributions and the ceremony terms, confirms every contribution of its environment against its keys, signs the draft with its root key only if all checks pass, and publishes only the signature.
4. A last job checks the 2-of-2 root threshold, writes `tuf/1.root.json` (the path `dist.toml` names) and `tuf/1.root.transcript.json`, which lists every custodian, its environment and whether it signed, checks both with `ceremony_tools.py check-root`, and opens a pull request with them.

Before the first run:

- Create the `release-signer` and `rebuilder` environments with deployment branches limited to `main`.
- Create a GitHub App installed on this repository only, with the repository permissions Environments (read and write), Contents (read and write) and Pull requests (read and write). In each environment, set the variable `GRDR_CEREMONY_APP_CLIENT_ID` to its client id and the secret `GRDR_CEREMONY_APP_KEY` to its private key. Each job mints a token that lasts one hour, stores and reads only its own environment's secrets, and the `release-signer` environment's token opens the pull request.

The workflow refuses to run if an environment is missing or admits another branch, if a workflow or job other than those `ceremony.toml` lists (`[[workflows]]`, with a `jobs` list for a workflow that only some jobs may use) can run in a custodian environment (`ceremony_tools.py check-workflows`, also run by `verify` and `release`), and refuses a second ceremony once a transcript is committed (a new root is a rotation). If a run stores keys but its root is never committed, delete that run's `GRDR_TUF_*_KEY` secrets from both environments by hand before running it again.

Dispatching the workflow by hand is always a dry run, for example on a fork: it runs every round with throwaway keys in `GRDR_TUF_DRYRUN_*` secrets, deletes them when the run ends whatever its result, uploads the root and transcript as the `ceremony-output` artefact and opens no pull request. A dry run needs the environments and the app but not the branch limit.

Check the committed root and its transcript: `python3 -I -B deploy/release/ceremony_tools.py check-committed`.

## Status

`tuf/1.root.json` was made before the ceremony existed, by one process holding every key, so it carries no transcript; the first ceremony run replaces it. `sigstore/trusted_root.json` is the public Sigstore trusted root that release signatures are checked against. `node scripts/verify-deploy-artifacts.mjs` fails if either file `dist.toml` names is missing.

## Related

- [`contracts/support.toml`](../../contracts/support.toml): the support and compatibility matrix.
- [`grdr-update`](../../crates/grdr-update/) and [`grdr-updater`](../../programs/grdr-updater/): the code that checks updates.
