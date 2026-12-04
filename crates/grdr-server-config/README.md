# Server boot settings

The server and `grdr server preflight` use this crate to read and validate
`server.toml`. It applies the defaults, then the install file, then environment
overrides. Each program applies its command-line overrides before validation.

The boot file holds paths to credentials. Keep credential values in protected
files or use the documented environment overrides.

See the [server configuration guide](../../programs/grdr-server/README.md)
and the [boot settings reference](../../contracts/server-boot.toml).
