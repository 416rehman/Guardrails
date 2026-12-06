# grdr-keys

The keys that protect each organisation's stored data, and the back ends that hold the root key above them.

## Who uses it

The server, which keeps one key-encryption key (KEK) per organisation and wraps every data key, session content key and stored secret under it. Operators pick where the root key lives in the server settings; with nothing set, `open_key_port` creates the `local` root key file the caller names (`root.key` in the server's state directory) on first use.

## What it offers

- Root key back ends implementing `KeyPort` from [`grdr-ports`](../grdr-ports/):
  - `local`: an owner-only file of versioned AES-256 root keys, or a read-only systemd credential (`systemd_credential`), which systemd can seal to the machine's TPM with `systemd-creds encrypt --with-key=tpm2`. Several processes may share the file: `rotate_root` takes an exclusive lock on `<file>.lock` and re-reads the file under it, and never writes a file larger than it can read back.
  - `openbao_transit`: an OpenBao (or Vault) Transit key. The root key never leaves OpenBao; the server sends only KEKs to encrypt and decrypt, bound to the organisation and version. At start the key is checked: it must be `aes256-gcm96` or `chacha20-poly1305` with `exportable`, `allow_plaintext_backup` and `deletion_allowed` off, and a probe proves that associated data is enforced. HTTPS is required except on loopback. The token file must be owner-only and is re-read on every call, so an OpenBao agent can renew it; `client_identity_file` adds TLS certificate auth.
- `KeyRing`: creates KEK versions, caches unwrapped KEKs, and wraps organisation secrets under them in process with AES-256-GCM. KMS is called only for KEKs, never per record.
  - Every call names the organisation it acts for (`SingleCtx`) and must match the KEK record. The Operator Plane never builds a `KeyRing` over tenant records.
  - A secret is opened for the purpose the caller's slot expects; a blob wrapped for another purpose does not open.
  - Creating a KEK version caches nothing. Persist the record, then use the row that won, so concurrent creators of one version never serve a key the database does not hold.
  - Operator-held keys refresh after 23 to 24 hours and stop after seven days without a successful refresh; customer-managed keys refresh after 50 to 59 minutes and stop at 60 minutes. The refresh time is spread by a hash of organisation and version. Refreshes run in the background (`start_maintenance`), never on a request, which also wipes keys past their hard lifetime and holds the cache to `kek_cache_max_entries`.
  - Root calls share a per-process budget (`kms_calls_per_s`, `kms_burst`), which also caps the burst of first unwraps after a start. Every value comes from `[server.keys]` in [`contracts/limits.toml`](../../contracts/limits.toml), and transient root failures retry under `[retry.kms_unwrap]`.
  - Each organisation is `Available`, `Degraded` (refresh failing, cached key still valid) or `KeyUnavailable` (no usable key, with the key mode that failed). Data is never touched: once the root answers again the organisation returns to `Available`. Only a customer-managed key refusing access counts toward deletion: `revocation_expired` reports when `revoked_to_deleting_days` have passed since the start the organisation lifecycle persisted. Expired tokens, missing key files and wrong addresses never count.
  - `evict` drops an organisation's cached keys at once, for revocation and crypto-shredding. Replacing a customer key evicts too.
  - One organisation's slow key never delays another's, nor reads of its own state.
- `KeyRing` blocks on root calls. From async code, call it through `tokio::task::spawn_blocking`.
- `OnlineKeySet`: the deployment's online signing keys (fleet, and the deployment `targets`, snapshot and timestamp roles), which `grdr server keys init --ceremony --phase place` creates. Each Ed25519 seed is sealed with AES-256-GCM under a deployment KEK bound to the deployment id, role and key id, and only the KEK goes to the root back end, so opening the set is one root call. `open` refuses a seed moved to another role or deployment, a public key that does not match its seed, and a set wrapped by another root key; `rewrap` moves the KEK to the current root version after `rotate_root`. `open` also takes the role list and refuses a set with a role missing, repeated or added. The `grdr` CLI stores the set as `deployment-keys.json` in the server's state directory. The set alone holds nothing usable, but with the default `local` back end the `root.key` sits in that same directory, so a copy of the directory holds both halves; use a TPM-sealed systemd credential or `openbao_transit` for the root key in production.

Example settings:

```json
{ "backend": "openbao_transit", "address": "https://bao.internal:8200",
  "key_name": "grdr-root", "token_file": "/run/openbao/token" }
```

## Use it

```sh
cargo test -p grdr-keys --locked
```

Every back end must pass `assert_key_port_contract` from [`grdr-ports-testkit`](../grdr-ports-testkit/). The `testkit` feature adds `testkit::TransitServer`, an in-process OpenBao Transit API, so callers test the `openbao_transit` back end without a server. To run it against a real OpenBao dev server:

```sh
bao server -dev &
bao secrets enable transit && bao write -f transit/keys/grdr-root
GRDR_TEST_OPENBAO_ADDR=http://127.0.0.1:8200 GRDR_TEST_OPENBAO_TOKEN_FILE=~/.vault-token \
  cargo test -p grdr-keys --locked -- --ignored
```

## Status

The `local` and `openbao_transit` back ends and the KEK hierarchy are implemented. Still to come, each tracked in its own issue: AWS KMS and Google Cloud KMS back ends, the isolated PKCS#11 helper (`grdr-keys-pkcs11`), the server signing with the online deployment keys and wiring its stores to per-organisation KEKs, endpoint-sealed fields (K6), third-party checkpoint witnesses (K7), the portable organisation bundle (L4) and signed usage statements (L5).

## Related

- [Tenancy, keys and access design](../../docs/design/21-tenancy-keys-and-access.md), section 11.
- [`grdr-lake`](../grdr-lake/): stores objects under organisation data keys.
