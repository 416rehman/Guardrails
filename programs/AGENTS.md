# programs

Binaries of the root Cargo workspace. `grdr`, `grdr-daemon`, `grdr-engine` and `grdr-hook` state their contract in their own `AGENTS.md`: read it before editing them.

## Rules
- `grdr-server` serves both realms: keep the Operator Plane (`opr_`, `Grdr::Operator`) and the console (`org_` / `acc_`, `Grdr::Console`) on separate listeners, sessions, database roles and audit chains, and prove the isolation with negative tests (root `AGENTS.md`).
- Installing or starting a service, or anything else that needs administrator rights, runs in the Win11 test VM through `vm-run.ps1`, never on the host (root `AGENTS.md`, "Elevated commands").
- `grdr`, `grdr-tray` and `grdr-approve` print human output and approval dialogs: read `ui-architect` and `grdr-interface` before changing that text or layout.

## Test and lint
`node scripts/dev/build-pool.mjs verify --cwd <wt>` runs changed-file `rustfmt` and clippy and tests for the packages you touched; `--plan` prints them. Whole-workspace suites are in `crates/AGENTS.md`.
