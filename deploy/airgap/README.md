# Air-Gap Deployment & Site Mirror Assets

This directory contains offline air-gap distribution and site-mirror configurations for Guardrails ADR:

- `zarf.yaml`: Zarf 1.x Apache-2.0 package deploying `grdr-server` via Helm (`values-airgap.yaml`), architecture-filtered `grdr` host binaries (`linux/amd64`, `linux/arm64`), and the `grdr-airgap.tar` bundle (carrying signed TUF metadata, packs, offline docs, CycloneDX SBOM, OpenVEX, and notices). Both `GRDR_SOURCE_IMAGE_DIGEST` (create-time) and `GRDR_SERVER_IMAGE_DIGEST` (deploy-time) fail closed unless set to a valid non-zero `sha256:<64hex>` digest.
- `values-airgap.yaml`: Offline Helm overrides for `deploy/helm/grdr-server` with restricted cluster egress and a private CA mount. The chart supplies the filesystem storage directory and requires the image digest.
- `nginx-repo.conf` & `sync-apt-dnf-mirror.sh`: Hardened TLS site repository mirror configuration and atomic staging script verifying every signed APT `InRelease`/`Release` (`Acquire-By-Hash: yes` + `by-hash/SHA256` immutable caching) and every signed RPM `repomd.xml.asc` + `rpmkeys --checksig` before promotion.
- `zot-config.json`: OCI 1.1 Referrers-capable site container registry configuration enforcing air-gap bundle manifest annotations.
- `distribution-fallback.yml`: TLS-enforced registry configuration for legacy environments without OCI 1.1 Referrers support.
- `k3s-import-images.sh`: Offline `k3s`/`RKE2` containerd archive staging script requiring a signed `images.sha256` manifest (`.sigstore.json` via `grdr verify-artefact` or `.asc`/`.gpg` via `gpgv`), strict filename allowlisting (`.tar`, `.tar.gz`, `.tgz`, `.oci.tar`, `.tar.zst`), zero extra unmanifested archives, and symlink rejection.
- `terraform-mirror.tfrc`: Filesystem provider mirror configuration forbidding outbound registry lookups (`direct { exclude = ["*/*"] }`).

Before deploying with Zarf, set the site's HTTPS Console origin with `GRDR_CONSOLE_ORIGIN`. Provide existing Secrets in the `guardrails` namespace through `GRDR_SERVER_SECRET` (`api-token`, `enroll-token` and `operator-token`) and `GRDR_DATABASE_SECRET` (`database-url` with `sslmode=verify-full`). Never reuse `GRDR_SERVER_SECRET` for `grdr-node-sensor`'s `server.enrollExistingSecret`; give node sensors a separate Secret containing only `enroll-token`. Put the site's private CA bundle in the `grdr-airgap-ca` ConfigMap under the `ca.crt` key.

## CLI Workflow Summary

1. Create the project or deployment root offline: `grdr server keys init --ceremony --kind project|deployment --out-dir ...`
2. Build full or delta bundles (optionally split for FAT32 media) against the ceremony root, signed in two environments:
   1. Stage: `grdr airgap build --packs-dir packs --out grdr-airgap-1.0.0.tar --created-at 2026-11-01T00:00:00Z` writes `grdr-airgap-1.0.0.tar.manifest.json` and `grdr-airgap-1.0.0.tar.targets.json` and no bundle.
   2. Each custodian signs both in its own environment, the manifest with its `binaries` key and the targets with its `targets` key: `grdr airgap sign-manifest --manifest grdr-airgap-1.0.0.tar.manifest.json --expected-manifest-sha256 <the manifest sha256 the staging run printed> --key release-signer-binaries.key --out release-signer.manifest.sig.json` and `grdr airgap sign-targets --targets grdr-airgap-1.0.0.tar.targets.json --manifest grdr-airgap-1.0.0.tar.manifest.json --expected-manifest-sha256 <sha256> --key release-signer-targets.key --out release-signer.targets.sig.json`, then the same with the rebuilder's keys.
   3. Assemble: `grdr airgap build --packs-dir packs --out grdr-airgap-1.0.0.tar --created-at 2026-11-01T00:00:00Z --project-root 1.root.json --expected-root-fingerprint <fp> --tuf-key release-signer-snapshot.key --tuf-key release-signer-timestamp.key --manifest-signature release-signer.manifest.sig.json --manifest-signature rebuilder.manifest.sig.json --targets-signature release-signer.targets.sig.json --targets-signature rebuilder.targets.sig.json`. Use the same `--created-at` and inputs, or the signatures no longer match.
3. Verify the bundle offline against the ceremony root (or an already-initialized `--state-dir`): `grdr airgap verify --bundle ... --root 1.root.json --expected-fingerprint <ceremony_fp> --state-dir <dir> --accept-terms <manifest_sha256>` (`--print-root` inspects unverified metadata only).
4. Import into site server storage and audit log: `grdr server airgap import ...`; on a standalone host stage from removable media with `grdr update import ...`
5. Verify standalone release artefacts offline against the pinned `trusted_root.json`: `grdr verify-artefact ...`
6. Synchronize a site TUF mirror from an `https://` origin or a directory, export delta, content or metadata bundles, or vouch for freshness: `grdr server mirror sync --from <origin>`, `grdr server mirror export`, `grdr server mirror vouch --data-dir <server data dir>` (signs with the fleet key the server holds; see the deployment root below).

## Checking a release before you install it

`grdr verify-artefact` needs no network. Give it the file, its `.sigstore.json` bundle and the Sigstore
`trusted_root.json`, and tell it which trusted root to believe:

```
grdr verify-artefact --artefact grdr-server.tar --bundle grdr-server.tar.sigstore.json \
  --trusted-root trusted_root.json --trusted-root-sha256 <digest you confirmed out of band>
```

It checks the Fulcio certificate chain, the transparency-log proof and the timestamps in the bundle,
then that the build came from the release workflow pinned in this build of `grdr` (`dist.toml`,
section `signing`). Add `--tuf-root`, `--expected-root-fingerprint` and the TUF files to also require
that the file is a signed target of the project. It never reads the expected workflow from the files
you hand it. A different publisher needs `--expected-issuer`, `--expected-repository` and
`--expected-workflow` on the command line.

The same command verifies the SLSA v1 provenance bundle the release publishes. It accepts a signed
statement only when it is a cosign signature of the file or SLSA v1 provenance whose builder id,
build type, repository, workflow and ref are the ones pinned in `dist.toml` (`slsa_builder_id`,
`slsa_build_type`); `--expected-builder-id` and `--expected-build-type` override the first two for a
different publisher. With `--json`, a refusal also carries `code` and `reason` (for example
`"reason": "signer-identity"`), so a script need not parse the message.

When it refuses a file, the code says why:

| Code | Meaning |
|---|---|
| `GRDR-AIRGAP-0008` | The file is not the one the bundle signs (altered or swapped file, or altered bundle). |
| `GRDR-AIRGAP-0009` | The file was signed, but not by the pinned release workflow, repository, ref or issuer. |
| `GRDR-AIRGAP-0010` | The signing certificate does not chain to a Fulcio authority in the trusted root, or its SCT is invalid. |
| `GRDR-AIRGAP-0011` | The signing certificate, or every authority that could have issued it, was not valid at the signing time, or the log recorded it outside that time. |
| `GRDR-AIRGAP-0012` | The transparency-log proof is missing or invalid (inclusion proof, checkpoint or promise). |
| `GRDR-AIRGAP-0013` | The bundle has no trusted signing time (RFC 3161 timestamp or log time). |
| `GRDR-AIRGAP-0014` | The bundle is malformed or of a kind this build cannot verify. |
| `GRDR-AIRGAP-0015` | The `trusted_root.json` is not pinned, cannot be parsed, or names no Fulcio authority or unusable log keys. |
| `GRDR-AIRGAP-0016` | The bundle signs a statement that is neither a cosign signature nor SLSA v1 provenance of the pinned builder, build type, repository, workflow and ref. |

A file the command cannot read is reported as `GRDR-AIRGAP-0001`.

## Importing a bundle

`grdr server airgap import --bundle <file> --state-dir <dir> --blob-store-dir <dir>` verifies the bundle
against the pinned project root, shows the combined terms, and loads nothing until you pass
`--accept-terms <manifest digest>`. A bundle that is interrupted can be resumed with
`--resume-session <id>`; `--pause-after-blobs <n>` stops after n blobs for a later run. Every import,
accepted terms included, is appended to the audit log in the state directory.

## Bundle size and memory

A bundle can be many gigabytes. `grdr airgap verify`, `grdr server airgap import` and `grdr update import` (for bundles) read it as a stream, so the memory they use does not depend on its size. `grdr server mirror sync --from <export>` seeks to list the export archive and reads each member (up to `airgap.max_mirror_target_bytes`) into memory. Disk does: an import needs room for the bundle in the blob store, and staging uses that same room before it is promoted.

- Split bundles for removable media into parts of at most 2 GiB (`--split-bytes`). Point the commands at the `.parts.json` file; the parts are read in order, each checked against its digest and the whole against `whole_sha256`.
- The first read verifies everything: every member against the signed manifest, the signature, the TUF chain and the terms digest. Nothing is written until all of that passes, so a changed byte anywhere in the bundle refuses it and leaves the site as it was.
- An import then reads the bundle a second time to stage it, re-checking each member as it is written; `--registry-out` reads it a third time. Keep the media attached until the command ends.
- Limits come from `contracts/limits.toml` (`airgap.max_reassembled_archive_bytes`, `airgap.max_archive_entry_bytes`, `airgap.max_archive_entries`, `airgap.max_part_bytes`).
- Archives written by standard tar tools import as they are, including directory entries. An archive whose padding is not zero (`GRDR-TAR-0004`) or whose paths differ only by case (`GRDR-TAR-0005`) is refused, because it would not extract the same on Windows and macOS.
- `grdr airgap build --oci-layout-dir <dir>` carries an OCI Image Layout (`index.json` and `blobs/sha256/*`) in the bundle. Each blob must be named by its own SHA-256, and the build refuses a layout whose index points at a blob that is missing. Building still reads each file into memory, so a single blob is limited to `airgap.max_asset_file_bytes`.

On a standalone machine, `grdr update import <source>` takes the same options. The source is a bundle (`.tar` or
`.parts.json`), a mirror export archive, or a directory holding either one; a mirror export or a mirror
tree needs `--mirror-dir`, and a first import needs `--root` with `--expected-fingerprint`. Pass the same
`--mirror-dir` when you import a bundle: a signed `rollout.json` in that mirror that halts or withdraws
`<bundle_id>@<bundle_version>` refuses the bundle, including after a metadata export carried the halt
across the gap.

## Carrying an organisation's policy

The rules an organisation writes live in its server, not in the release. To move them to a disconnected
server, export them as a signed policy repository, carry that, and import it there.

1. On the server that holds the policy, call `GET /v1/policy-bundle`, and keep the JSON as `export.json`. It
   carries `signerPin`, the organisation key that signed it. Give that pin to the importing site over a
   channel other than the one that carries the files.
2. Add the policy to the bundle you build for the other site:
   `grdr airgap build ... --policy-bundle export.json --org-trust-key <signerPin>`. A policy that a different
   key signed, or that has one changed file, stops the build. (`--policy-dir <folder>` takes the same
   repository from a directory, for example a checkout from your site's Git server.)
3. At the other site, `grdr airgap verify ... --org-trust-key <signerPin> --extract <dir>` verifies the policy
   before anything is written (add `--org-baseline <folder>`, the policy the other site runs now, to see whether it
   widens or narrows that policy) and extracts it to `<dir>/org-policy/`: `grdr.toml`, `layers/`, `packs/` and a
   signed manifest, and writes `<dir>/org-policy.import.json`, the request body for the import. Commit the folder
   to your own Git server if you want its history.
4. Start the importing server with `--trusted-org-signer <signerPin>` and send `org-policy.import.json` to
   `POST /v1/policy-bundle:import` with that file as the body. The import is a policy change. One that only narrows what agents may
   do is applied; one that widens it, or removes an active rule or pack, waits for a second person to approve
   it. The server then reports the same `effectiveHash` as the exporting server.

Nothing in this path calls out of either site.

## Which root a site trusts

A site anchors to one project root: the `project_root_fingerprint` in the enrolment file it joined with,
or, on a site that is not enrolled, the `--expected-fingerprint` you confirmed from the ceremony transcript
on the first import. A conflicting `--expected-fingerprint` is refused. This holds for bundles and for
mirror exports alike: `grdr update import <mirror export>` bootstraps the mirror from the enrolled root
too. A root carried inside a bundle is never the starting anchor, though it can extend a chain that is
already pinned.

Once anchored, the current root is stored in the state directory as `project-root.json` and every later
bundle must chain to it, so bundles built from the same ceremony report the same fingerprint and need no
re-pin. The pin moves to a newer root only when the current root's threshold signed it, whether you pass
that root with `--root 2.root.json` or the bundle carries it. A root signed by any other key, by fewer
custodians than the threshold, or edited after signing is refused and the pin stays where it was; an older
root can no longer replace it. The state directory also records which root it was first anchored to, so a
later enrolment that names another root, or a re-bootstrap under another root, is refused rather than
silently re-anchoring the site.

Imports only move forward. The state directory keeps a record, per bundle id, of the newest accepted
bundle version and its security floor (`airgap-watermarks.json`, owner-only). A bundle older than the
newest accepted one, or below the floor, is refused, and the record survives restarts. The record is
signed with a key kept in the same directory (`airgap-journal.key`), so the signature detects corruption
and partial edits, not a local administrator: anyone who can write the state directory can remove the
record, its key and `project-root.json` together and start again. Protect the state directory with the
host's own access controls. An import writes the record before `project-root.json`, so an import
interrupted between the two is finished by running it again with the same `--root`.

The two custodian keys must live apart: `contribute` and `sign-manifest` refuse a key directory that
already holds another custodian's `.key` file (`GRDR-AIRGAP-0003`). Custody is by separate key
directories on separate machines.

A custodian can instead hold its key through a Keys back end: PKCS#11 hardware, AWS KMS, Google Cloud KMS,
OpenBao Transit, or a `local` root kept apart from the key directory. Pass `--keys-config <file>` (the
JSON form in the `grdr-keys` README; a `local` back end must name `key_file` or `systemd_credential`) to
`contribute`, `sign`, `sign-manifest` and `sign-targets`. `contribute` then writes
`<role>.custody.json` in the key directory in place of `<role>.key`: the key's seed wrapped by the back
end, which cannot sign without it, so copying the directory copies no usable key. Give `--key` that file
to `sign-manifest` and `sign-targets`, and `--env-key <role>=<custody file>` to `sign`, with the same
`--keys-config`. The back end only wraps and unwraps, so the seed is unwrapped into the signing command's
memory for the one command and wiped after it. The contribution and the `ceremony-transcript.json`
that `combine` writes name how each key is held in `custody`: `file`, or the back end (`pkcs11`,
`aws_kms`, `gcp_kms`, `openbao_transit`, `local`). The custodian's own tooling states it, so the other
custodians confirm it from the contribution they receive, like its environment. A custody file is useless
without its back end, so the one-key-directory-per-custodian rule applies to key files only.

## Creating a root with two custodians

No machine holds more than its own keys. The project root has ten keys: root, targets and binaries
each 2 of 2, one key in the release signer's environment and one in the rebuilder's, and one
release-signer key each for content, rollout, snapshot and timestamp. Each key is made and kept in
its own key directory in its custodian's environment; `draft` and `combine` read only public files.

1. For each key, in its environment: `grdr server keys init --ceremony --phase contribute --kind project --ceremony-id <id> --role <custodian>-<role> --environment <where> --key-dir <private dir for that key> --out <custodian>-<role>.json`. The roles are `release-signer-{root,targets,binaries,content,rollout,snapshot,timestamp}` and `rebuilder-{root,targets,binaries}`.
2. `grdr server keys init --ceremony --phase draft --kind project --ceremony-id <id> --contribution <each of the ten> --out root.draft.json`
3. In each environment, with its root key and all key files of that environment (`--env-key <role>=<path>` for each role, or `--contribution-digest <role>=<sha256>` from `--phase contribute --json`): `grdr server keys init --ceremony --phase sign --kind project --ceremony-id <id> --role <custodian>-root --environment <where> --key-dir <its private dir> --env-key <each role=path in environment> --draft root.draft.json --out <custodian>-root.sig.json`. The sign phase requires `--kind`, checks the draft's `created_at` skew and lifetime against the signer's clock, rebuilds the draft from the contributions and its own terms, confirms every contribution of its environment against its keys or verified digests, and refuses any mismatch, non-root signer, or role from another environment. Pass `--expires-days` if the draft used one.
4. `grdr server keys init --ceremony --phase combine --draft root.draft.json --signature release-signer-root.sig.json --signature rebuilder-root.sig.json --out-dir out` writes `1.root.json` and the transcript, and prints the fingerprint to publish.

## Creating a deployment root and its online keys

A deployment root certifies the online keys of the deployment: the fleet key, which signs the
freshness statements `grdr server mirror vouch` and `grdr server airgap import` issue, and the
deployment `targets`, `snapshot` and `timestamp` keys (policy bundles and their metadata). Check-in
replies are still signed with the server's own `signing.key` until #882 moves them onto the certified
fleet key. The four online keys live in the server's Keys back end and never exist as key files:
each is sealed under a deployment key-encryption key that only the root key in the back end can
unwrap. The custodians hold only the root role, offline.

Every command below that touches the online keys finds them where the server keeps its state, so
pass the same storage settings the server runs with: `--data-dir <server.data_dir>` for an
`embedded` server, plus `--profile ha` or `--profile distributed` and
`--object-store-dir <storage.object_store.dir>` for a cluster, whose state lives in the cluster state
directory. `--keys-config <file>` names the Keys back end (the JSON form the `grdr-keys` README
shows) when it is not the default `local` `root.key` in that directory.

With the default `local` back end, `root.key` sits in the same directory as `deployment-keys.json`,
so one copy or backup of that directory holds everything needed to sign as the deployment. Keep the
root key elsewhere for production: a TPM-sealed systemd credential or an OpenBao Transit key.

1. On the server: `grdr server keys init --ceremony --phase place --ceremony-id <id> --data-dir <dir> --out online-keys.json`. It binds the keys to the deployment id the server pins, creating it when the server has not started yet (or taking `--deployment-id <id>`), writes `deployment-keys.json` next to it, and prints each role's key id and the SHA-256 of `online-keys.json`. Running it again never makes a second set: it checks the set the server holds and exports it again for the given `--ceremony-id`, so a lost export or a restarted ceremony needs nothing else.
2. Each custodian, on its own offline machine: `grdr server keys init --ceremony --phase contribute --kind deployment --ceremony-id <id> --role custodian-1 --environment <where> --key-dir <private dir> --out custodian-1.json`.
3. `grdr server keys init --ceremony --phase draft --kind deployment --ceremony-id <id> --contribution custodian-1.json --contribution custodian-2.json --online-keys online-keys.json --out root.draft.json`. Threshold `1` of 2 is the default (`--threshold` defaults to `1`); `2` of 3 is recommended (add a third contribution and pass `--threshold 2` here and in `sign`, and two `--signature` flags in `combine`).
4. Each custodian checks and signs: `grdr server keys init --ceremony --phase sign --kind deployment --ceremony-id <id> --role custodian-1 --environment <where> --key-dir <private dir> --draft root.draft.json --online-keys online-keys.json --out custodian-1.sig.json` (pass the same `--threshold` if `draft` overrode the default). It refuses a draft that certifies other online keys than the `online-keys.json` it was given, and prints that file's SHA-256: compare it with the value `place` printed over a channel other than the one that carried the files before signing.
5. `grdr server keys init --ceremony --phase combine --draft root.draft.json --signature custodian-1.sig.json --out-dir out` writes `1.root.json` and a transcript naming each online key and the back end that holds it, and prints the fingerprint enrolment files pin.

Sign freshness statements with the fleet key by passing the same storage settings:
`grdr server mirror vouch --deployment-root 1.root.json --data-dir <dir> ...`, or
`grdr server airgap import ... --deployment-root 1.root.json --data-dir <dir>`. Both sign for the
deployment the server pins and refuse custodian key files given beside the storage settings.

`grdr server keys rotate-root --data-dir <dir> [--keys-config <file>]` starts a new root key version in
the back end and rewraps `deployment-keys.json` under it; earlier versions keep unwrapping, so nothing
else changes. If a rotation finishes in the back end before `deployment-keys.json` is rewritten, run
with `--rewrap-only` to rewrap under the current version without rotating again. `grdr server migrate`
moves `deployment-keys.json` and the `local` `root.key` into the cluster state directory with the
rest of the server's state.

The set holds one key per role and is kept on the server that placed it. Rotating the online keys
themselves (#883) and sharing one set across cells and replicas (#884) are still to come.
