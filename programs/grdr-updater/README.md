# grdr-updater

The privileged program that checks an update is genuine and switches to it safely.

## Who uses it

The daemon starts it. Operators can inspect its settings by hand.

## Use it

```sh
cargo run -p grdr-updater -- self-test
cargo run -p grdr-updater -- inspect-authority --authority self
cargo run -p grdr-updater -- prepare-handover --state-root <dir> --authority self --install-profile user --slot <slot> --binary <path> --expected-sha256 <hex>
```

- `self-test` checks the clock, the compatibility defaults and the handover limits.
- `inspect-authority` reports who is allowed to decide updates: `self`, `managed` or `image`.
- `prepare-handover` writes a marker that points to the verified binary in the active slot, for a switch-over of two seconds or less.
- `daemon-worker` is how the daemon runs it.

## What it does

- Verifies signed update metadata and bundles with [`grdr-update`](../../crates/grdr-update/).
- Keeps two install slots (A and B) so a failed update can be rolled back, with journals so a crash part-way is recoverable.
- Works only inside its own state directory.
- Signs its slot journal with a key only the updater can use. The daemon passes `--install-profile`:
  - `protected` (system install): the key is an owner-only file (`0600`, or a SYSTEM and Administrators ACL on Windows) in the updater's private `keys` folder.
  - `user` (per-user install): the key is in the OS key store (DPAPI on Windows, Keychain on macOS). Linux has no persistent per-user key store yet, so the key is an owner-only file in the private `keys` folder.
- Refuses a key file anyone else can read (`GRDR-UPDATER-0014`) and never creates a new key while a signed journal exists.
- Stops on a journal that does not verify and keeps the current slot (`GRDR-UPDATER-0015`).

## Related

- [`grdr-compat`](../../crates/grdr-compat/): which jumps between versions are allowed.
- [`grdr-daemon`](../grdr-daemon/): its supervisor.
