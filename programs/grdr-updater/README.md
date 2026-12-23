# grdr-updater

The privileged program that checks an update is genuine and switches to it safely.

## Who uses it

The daemon starts it. Operators can inspect its settings by hand.

## Use it

```sh
cargo run -p grdr-updater -- self-test
cargo run -p grdr-updater -- inspect-authority --authority self
cargo run -p grdr-updater -- prepare-handover --state-root <dir> --authority self --install-profile protected --slot <slot> --binary <path> --expected-sha256 <hex>
```

- `self-test` checks the clock, the compatibility defaults and the handover limits.
- `inspect-authority` reports who is allowed to decide updates: `self`, `managed` or `image`.
- `prepare-handover` writes a marker that points to the verified binary in the active slot, for a switch-over of two seconds or less. The marker is signed with the journal key, hardware or file, and `handover.pub` is `<key id>:<kind>:<public key>` so `grdr-hook` verifies either.
- `daemon-worker` is how the daemon runs it.

## What it does

- Verifies signed update metadata and bundles with [`grdr-update`](../../crates/grdr-update/).
- Keeps two install slots (A and B) so a failed update can be rolled back, with journals so a crash part-way is recoverable.
- Works only inside its own state directory.
- Signs its journals (slots, update roots, agent configuration) with its own journal key. When the host has a usable TPM 2.0 (the CNG platform provider on Windows, `/dev/tpmrm0` on Linux) or Secure Enclave (a macOS build signed with the updater's own keychain access group; the current package is not, so macOS keeps the key file), the key is created there and cannot be copied off the machine; no key file is written. Otherwise, or when the TPM cannot create the key, the key is an owner-only file in the updater's private `keys` folder, never beside the journals. Each install gets its own key. `grdr status` shows which one it got under `updater_journal_key`, in the device key's words: `hardware` or `software_file`. `--install-profile` (required, `user` or `protected`) sets who owns the key:
  - `protected` (system install): root on Linux and macOS (`0600` in a `0700` folder, a machine TPM key); on Windows an ACL for SYSTEM and Administrators only. Administrators keep access because Guardrails detects administrators rather than blocking them (D-22).
  - `user` (per-user install): the signed-in user only. This keeps other accounts out, but a program running as the same user can use a TPM key or read or replace a key file, so in this profile a tampered journal is a request-level control, as every User-profile control is (D-48). `hardware` here means the key cannot be copied off the machine, not that only the updater can use it; the Secure Enclave key, bound to the updater's own access group, is the exception.
- A key file only ever gives way to the hardware store: one found beside a hardware key once journals exist is refused (`GRDR-UPDATER-0014`), as is a key file anyone else can read. It never creates a key while a signed journal exists. This holds only while the hardware key exists: whoever can delete it (the Linux sealed blob in the `keys` folder, a User-profile Windows TPM key) and write the `keys` folder can still move the journals to a key file. Only the Secure Enclave key and Protected-profile keys are out of a same-user program's reach.
- Stops on a journal that does not verify, or a slot journal that went missing while other signed journals remain, and keeps the current slot (`GRDR-UPDATER-0015`).
- When the TPM or Secure Enclave does not answer (busy, restarting, a locked keychain), it stops with `GRDR-UPDATER-0021`, even on a first start, and tries again on its next start; nothing is reset and no key file is used in its place. A host that cannot use its store at all (no TPM device, a build without the entitlement, a Protected key without the privilege, a TPM that answers with a fault) uses the key file; if journals sealed by the store already exist, it stops with `GRDR-UPDATER-0014` naming the unusable store instead of starting over, so fix the store rather than resetting the state.
- Holds a lock on its state folder while it runs; a second updater on the same folder stops with `GRDR-UPDATER-0022`.
- Retires the key that older pre-release builds kept beside the journals. If the journals were signed by that key, they are deleted with the slot files and the updater starts over; if neither key verifies them, it stops with `GRDR-UPDATER-0016`.

## Uninstall

The rpm package runs `grdr-updater remove-journal-key --install-profile protected` after the service stops, and on Windows `grdr uninstall` (what the installer's removal calls, when not keeping data) runs it after the services stop and before it deletes any data; Debian preserves `/var/lib/grdr` on `remove` and deletes `updater-slots` (including the Linux sealed key blob and key file) on `purge`. `remove-journal-key` deletes the slot files and journals, then the journal key, from the hardware store as well as the key file, then the `keys` folder and the lock file; `--state-root <dir>` names another state folder. A Linux TPM key lives in the `keys` folder, so it is destroyed even when the TPM does not answer, and a macOS build without the keychain entitlement never held one; an install whose key sits in the key file holds none in a store. On Windows and macOS a store that does not answer may keep its key, so the command warns and exits `5` (`unreachable` in the CLI exit-code contract, distinct from `0` complete removal and `1` failure) so callers can see a store key may have been left behind. A Windows host whose TPM is missing or disabled gets that warning unless the install kept its key in the key file, which is why the removal runs before the state is deleted. User-profile installs and the macOS package do not run it yet (#998); run it yourself before removing the files there.

## Reset the updater state

`GRDR-UPDATER-0021` and `GRDR-UPDATER-0022` clear on their own: wait for the TPM or Secure Enclave to answer, or for the other updater to stop. After `GRDR-UPDATER-0014`, `GRDR-UPDATER-0015` or `GRDR-UPDATER-0016`, the journals cannot be trusted: stop the Guardrails service, delete the updater's state folder (`updater-slots` in the service state directory), and start the service again. The updater creates a new key and new journals on the next start, so the security floor it had recorded starts over.

## Related

- [`grdr-compat`](../../crates/grdr-compat/): which jumps between versions are allowed.
- [`grdr-daemon`](../grdr-daemon/): its supervisor.
