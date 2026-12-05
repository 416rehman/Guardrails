# grdr-keys

The keys that protect each organisation's stored data, and the back ends that hold the root key above them.

## Who uses it

The server, which keeps one key-encryption key (KEK) per organisation and wraps every data key, session content key and stored secret under it. Operators pick where the root key lives in the server settings; with nothing set, the server creates a `root.key` file in its data directory on first start.

## What it offers

- Root key back ends implementing `KeyPort` from [`grdr-ports`](../grdr-ports/):
  - `local`: an owner-only key file with versioned root keys, or a read-only systemd credential (`systemd_credential`), which systemd can seal to the machine's TPM with `systemd-creds encrypt --with-key=tpm2`.
  - `openbao_transit`: an OpenBao (or Vault) Transit key. The root key never leaves OpenBao; the server sends only KEKs to encrypt and decrypt, bound to the organisation and version. HTTPS is required except on loopback; the token file is re-read on every call so an OpenBao agent can renew it.
- `KeyRing`: creates KEK versions, caches unwrapped KEKs, and wraps organisation secrets under them in process. KMS is called only for KEKs, never per record.
  - Operator-held keys refresh after a day and stop after seven days without a successful refresh; customer-managed keys refresh between 50 and 60 minutes and stop at 60 minutes. Every lifetime comes from `[server.keys]` in [`contracts/limits.toml`](../../contracts/limits.toml), and transient root failures retry under `[retry.kms_unwrap]`.
  - Each organisation is `Available`, `Degraded` (refresh failing, cached key still valid) or `KeyUnavailable` (no usable key). Data is never touched: once the root answers again the organisation returns to `Available`. A customer key refused for `revoked_to_deleting_days` reports `revocation_expired`, the point at which the organisation moves to deletion.
  - `evict` drops an organisation's cached keys at once, for revocation and crypto-shredding.

Example settings:

```json
{ "backend": "openbao_transit", "address": "https://bao.internal:8200",
  "key_name": "grdr-root", "token_file": "/run/openbao/token" }
```

## Use it

```sh
cargo test -p grdr-keys --locked
```

Every back end must pass `assert_key_port_contract` from [`grdr-ports-testkit`](../grdr-ports-testkit/). To run it against a real OpenBao dev server:

```sh
bao server -dev &
bao secrets enable transit && bao write -f transit/keys/grdr-root
GRDR_TEST_OPENBAO_ADDR=http://127.0.0.1:8200 GRDR_TEST_OPENBAO_TOKEN_FILE=~/.vault-token \
  cargo test -p grdr-keys --locked -- --ignored
```

## Status

The `local` and `openbao_transit` back ends and the KEK hierarchy are implemented. AWS KMS, Google Cloud KMS and the isolated PKCS#11 helper, the key ceremony command, and wiring the server's stores to per-organisation KEKs are not built yet.

## Related

- [Tenancy, keys and access design](../../docs/design/21-tenancy-keys-and-access.md), section 11.
- [`grdr-lake`](../grdr-lake/): stores objects under organisation data keys.
