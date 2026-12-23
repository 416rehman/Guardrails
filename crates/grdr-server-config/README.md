# Server boot settings

The server and `grdr server preflight` use this crate to read and validate
`server.toml`. It applies the defaults, then the install file, then environment
overrides. Each program applies its command-line overrides before validation.

It also holds the data-directory layout (`state_layout`): every file and
directory an embedded server keeps, and where a cluster keeps it. The server
opens its files by these names and `grdr server migrate` moves them by the
same list, so a new kind of state is declared once. `outbox_keystore` names
where export secrets live in the OS keystore and environment, `outbox_key` reads the shared outbox key
file, `outbox_queries` shares the pending-job and event-feed SQL rules, and `outbox_sink` names where a destination keeps its sink and event feed streams, for the same reason. A cluster server refuses
a database an embedded import has not finished (`GRDR-STORE-0004`).

`backup` is the one engine behind `grdr server backup`, `verify` and `restore` and the operator's backup drill. It reads what to capture from `state_layout`, so state declared there is backed up without a second list: databases through SQLite's online copy, files and lake objects as they are, host-bound secrets and runtime files left out and reported. A backup is a folder of chunk-sealed parts under a manifest signed by the deployment key (`GRDR-BACKUP-0001` to `0009`). A restore stages and checks everything, replays newer state-log erasures through a `StateLogApplier` the calling program supplies, mints a signed, higher server epoch (`server-epoch.json`), and only then places the files. Its bounds are `[server.backup]` in `contracts/limits.toml`.

The operator audit anchor (`operator-audit.anchor`) is one of those files: the signed count of operator audit entries the server has seen, kept outside the database so a database rollback cannot hide an audit rollback. `storage.database.operator_dsn_file` (`GRDR_OPERATOR_POSTGRES_DSN_FILE` / `GRDR_OPERATOR_POSTGRES_DSN`) names the DSN of the `grdr_operator` login the Operator Plane connects as; `ha` and `distributed` require it.

`identity` resolves the deployment identity directory (the data directory for
`embedded`, the cluster state directory for `ha` and `distributed`) and reads or
creates the deployment id in it. The server adopts its id there and
`grdr server keys` binds the online deployment keys to the same id, so the two
never disagree.

A boot file holds only boot keys. A key that names a runtime setting (a table of
[`contracts/defaults.toml`](../../contracts/defaults.toml) such as `retention`, `privacy`
or `capture`) stops the start with `GRDR-CFG-0031`, which says the key is a runtime
setting to change in the Operator app. Any other unknown key fails the same way and
says it is unknown.

`object_store` reads the S3 lake settings (`storage.object_store.bucket`, `prefix`, `credentials_file`) into `S3Lake`, which the server, `grdr server preflight` and `grdr server migrate` all open the same way; a lake is a directory or a bucket, never both.

`keys.config_file` names the Keys back end settings (JSON, as `grdr server keys --keys-config`
takes) the `ha` and `distributed` profiles open their signing key and lake KEK through;
`BootConfig::read_keys_config` reads it under the same trust checks as the other boot files.

`allowed_origin` checks the browser origins in `server.api.allowed_origins`: an exact
scheme, host and optional port, or startup stops with `GRDR-BOOT-0002`.

The boot file holds paths to credentials. Keep credential values in protected
files or use the documented environment overrides.

See the [server configuration guide](../../programs/grdr-server/README.md)
and the [boot settings reference](../../contracts/server-boot.toml).
