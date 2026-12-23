# grdr-os-keystore

Signing keys the operating system holds so they cannot be copied off the machine.

## Who uses it

The daemon for the device key, and the updater for its journal key. It has no network code, so the privileged updater can link it.

## What it offers

- A `DeviceKeyStore` trait: create a key once under a name (a second create opens the same key), open an existing key without creating one (`load_existing_key`), sign, verify and delete.
- Hardware back ends: TPM 2.0 through the Windows CNG platform provider (`WindowsCngTpmStore`), TPM 2.0 through `/dev/tpmrm0` on Linux (`LinuxTpm2Store`), and the Secure Enclave on Developer-ID signed macOS builds (`MacOsSecureEnclaveStore`). Their keys are P-256 and non-exportable.
- `usable_hardware_store`: the host's hardware store when it answers a probe, chosen by what the host offers rather than by platform name.
- An owner-only key file (`SoftwareDeviceKeyStore`) where no hardware store is usable, and `DeviceKeyReport` with `key_protection` (`hardware` or `software_file`), bound to `contracts/support.toml`.
- `KeyCustodyTier` labels for reporting custody across processes (`from_label`), and `sanitize_device_key_detail`, which strips local paths and the user name from store errors before they are logged (P8).
- `GRDR-ID-0021` (store unavailable) and `GRDR-ID-0022` (store operation failed).

## Use it

```sh
cargo test -p grdr-os-keystore --locked
```

## Limits

- The Secure Enclave keeps each key in the first group of the signed program's own `keychain-access-groups` entitlement, so programs signed with different groups cannot use each other's keys. A build signed without one gets `PreconditionUnmet` and the caller keeps a file key. The entitlement is restricted: a binary claiming it needs an embedded provisioning profile or macOS refuses to launch it, so the macOS package signs its command-line programs without it until they ship as app-bundle helpers.
- Non-exportable is not the same as usable only by one program: a per-user Windows or Linux TPM key can be used by any process of that user.
- Linux needs read and write access to `/dev/tpmrm0`; a per-user install usually lacks it.

## Related

- [`grdr-crypto`](../grdr-crypto/): owner-only key files and signature checks.
- [`grdr-updater`](../../programs/grdr-updater/): holds its journal key here when the host offers a store.
