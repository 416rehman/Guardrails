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
- `prepare-handover` writes a marker that points to the verified binary in the active slot, for a switch-over of two seconds or less.
- `daemon-worker` is how the daemon runs it.

## What it does

- Verifies signed update metadata and bundles with [`grdr-update`](../../crates/grdr-update/).
- Keeps two install slots (A and B) so a failed update can be rolled back, with journals so a crash part-way is recoverable.
- Works only inside its own state directory.
- Signs its journals (slots, update roots, agent configuration) with its own journal key. The key is an owner-only file in the updater's private `keys` folder, never beside the journals. `--install-profile` (required, `user` or `protected`) sets who owns it:
  - `protected` (system install): root on Linux and macOS (`0600` in a `0700` folder); on Windows an ACL for SYSTEM and Administrators only. Administrators keep access because Guardrails detects administrators rather than blocking them (D-22).
  - `user` (per-user install): the signed-in user only. This keeps other accounts out, but a program running as the same user can read or replace the key, so in this profile a tampered journal is a request-level control, as every User-profile control is (D-48).
- Refuses a key file anyone else can read (`GRDR-UPDATER-0014`) and never creates a key while a signed journal exists.
- Stops on a journal that does not verify, or a slot journal that went missing while other signed journals remain, and keeps the current slot (`GRDR-UPDATER-0015`).
- Retires the key that older pre-release builds kept beside the journals. If the journals were signed by that key, they are deleted with the slot files and the updater starts over; if neither key verifies them, it stops with `GRDR-UPDATER-0016`.

## Reset the updater state

After `GRDR-UPDATER-0014`, `GRDR-UPDATER-0015` or `GRDR-UPDATER-0016`, stop the Guardrails service, delete the updater's state folder (`updater-slots` in the service state directory), and start the service again. The updater creates a new key and new journals on the next start.

## Related

- [`grdr-compat`](../../crates/grdr-compat/): which jumps between versions are allowed.
- [`grdr-daemon`](../grdr-daemon/): its supervisor.
