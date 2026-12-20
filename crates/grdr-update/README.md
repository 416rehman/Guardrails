# grdr-update

The rules for trusting an update: signed metadata, a safe two-slot layout and offline bundles.

## Who uses it

The updater program (`grdr-updater`) and the `grdr airgap` command.

## What it does

- **Signed envelopes**: signing and verification of a signed wrapper around a payload (the DSSE format) with size limits (`sign_dsse_envelope`, `verify_dsse_envelope`).
- **Countersigning**: adding one more signature to metadata or an envelope another key signed, so a role that needs two keys is signed by two environments in turn (`countersign_metadata`, `countersign_dsse_envelope`).
- **Update metadata**: root, timestamp and snapshot metadata in the style of The Update Framework (TUF, a standard way to make updates safe even if a server is compromised), with roles and key classes, and freshness checks (`RootMetadata`, `TimestampMetadata`, `SnapshotMetadata`, `UpdateFreshness`).
- **Slots**: the A/B slot model for installing a new version beside the running one and switching over (`UpdateSlot`, `SlotState`).
- **Rollout halts**: entries that stop a version from being rolled out further (`RolloutHaltEntry`).
- **Air-gap bundles**: verifies an offline bundle and its approval state before anything is extracted (`verify_airgap_bundle`).

## Use it

```sh
cargo test -p grdr-update --locked
```

## Limits

This crate decides whether an update may be trusted. It does not download files or replace binaries. [`grdr-uplink`](../../programs/grdr-uplink/) does the fetching; [`grdr-updater`](../../programs/grdr-updater/) verifies and inspects what arrives and writes the marker that points to the verified binary.

## Related

- [`grdr-compat`](../grdr-compat/): decides which versions may jump to which.
- [`grdr-crypto`](../grdr-crypto/): the signature primitives.
