# programs

Binaries of the root Cargo workspace. `grdr`, `grdr-daemon`, `grdr-engine` and `grdr-hook` state their contract in their own `AGENTS.md`: read it before editing them.

## Rules
- `grdr-server` serves both realms: keep the Operator Plane (`opr_`, `Grdr::Operator`) and the console (`org_` / `acc_`, `Grdr::Console`) on separate listeners, sessions, database roles and audit chains (root `AGENTS.md`), and prove the isolation with negative tests.
- Installing or starting a service, or anything else that needs administrator rights, goes through `GRDR_ADMIN_RELAY` (root `AGENTS.md`).
- `grdr`, `grdr-tray` and `grdr-approve` print human output and approval dialogs: read `ui-architect` and `grdr-interface` before changing that text or layout.

## Test and lint
Run only what you touched; `node scripts/dev/build-pool.mjs verify --cwd <wt> --plan` prints the scoped commands for your diff.
- One program: `cargo clippy --locked -p <package> --all-targets -- -D warnings` and `cargo test --locked -p <package>`.
- Format only the files you changed: `rustfmt --edition 2024 --check <files>`.
