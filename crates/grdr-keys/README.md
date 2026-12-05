# grdr-keys

The keys that protect each organisation's stored data, and the back ends that hold the root key above them.

## Who uses it

The server, which keeps one key-encryption key (KEK) per organisation and wraps every data key, session content key and stored secret under it. Operators pick where the root key lives in the server settings; with nothing set, the server creates a `root.key` file in its data directory on first start.

## What it offers

- Root key back ends implementing `KeyPort` from [`grdr-ports`](../grdr-ports/):
  - `local`: an owner-only file of versioned AES-256 root keys, or a read-only systemd credential (`systemd_credential`), which systemd can seal to the machine's TPM with `systemd-creds encrypt --with-key=tpm2`. Several processes may share the file: `rotate_root` takes an exclusive lock on `<file>.lock` and re-reads the file under it, and never writes a file larger than it can read back.
  - `openbao_transit`: an OpenBao (or Vault) Transit key. The root key never leaves OpenBao; the server sends only KEKs to encrypt and decrypt, bound to the organisation and version. At start the key is checked: it must be `aes256-gcm96` or `chacha20-poly1305` with `exportable`, `allow_plaintext_backup` and `deletion_allowed` off, and a probe proves that associated data is enforced. HTTPS is required except on loopback. The token file must be owner-only and is re-read on every call, so an OpenBao agent can renew it; `client_identity_file` adds TLS certificate auth.
  - `aws_kms`: an AWS KMS key, named by its key ARN (aliases are refused, because an alias can be pointed at another key). The region comes from the ARN; credentials come from the AWS SDK's default chain: environment, web identity (EKS and other OIDC federation), ECS task role, EC2 instance profile, shared config and `credential_process` (IAM Roles Anywhere). The AAD travels as the encryption context. At start the key must be the named key, `SYMMETRIC_DEFAULT` with key usage `ENCRYPT_DECRYPT`, and enabled, and a probe proves the encryption context is enforced. `rotate_root` calls `RotateKeyOnDemand`; the version it returns is one more than the key's completed rotations. The server needs `kms:DescribeKey`, `kms:Encrypt` and `kms:Decrypt` on the key, and `kms:RotateKeyOnDemand` and `kms:ListKeyRotations` to rotate.
  - `gcp_kms`: a Google Cloud KMS key, named `projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>`. Credentials come from Application Default Credentials (workload identity federation, the GKE or Compute Engine metadata server, or `GOOGLE_APPLICATION_CREDENTIALS`). The AAD travels as `additionalAuthenticatedData`. At start the key must have purpose `ENCRYPT_DECRYPT`, algorithm `GOOGLE_SYMMETRIC_ENCRYPTION` and an enabled primary version, and a probe proves the AAD is enforced. `rotate_root` creates a key version and makes it primary. The server needs `roles/cloudkms.cryptoKeyEncrypterDecrypter` and `cloudkms.cryptoKeys.get` on the key, and permission to create versions and update the primary version to rotate.
  - Both cloud back ends answer `Denied` only when the key itself refuses (AWS: disabled, pending deletion or another unusable key state; Cloud KMS: the version is disabled, destroyed or scheduled for destruction; either: the key is gone after a successful start). Expired or missing credentials, missing permissions, throttling and network faults are `Unavailable` and never count toward deletion; a wrong ARN or key name is a configuration error at start. The SDKs never retry on their own: transient unwraps retry under `[retry.kms_unwrap]`, and calls run on `kms_client_threads` workers within `kms_connect_timeout_ms` and `kms_request_timeout_ms`.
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

Example settings:

```json
{ "backend": "openbao_transit", "address": "https://bao.internal:8200",
  "key_name": "grdr-root", "token_file": "/run/openbao/token" }
{ "backend": "aws_kms",
  "key_arn": "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab" }
{ "backend": "gcp_kms",
  "key_name": "projects/acme/locations/europe-west1/keyRings/grdr/cryptoKeys/root" }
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

The cloud back ends pass the kit against in-process stand-ins that answer as AWS KMS and Cloud KMS do. To run it against real keys (free-tier accounts are enough), set `GRDR_TEST_AWS_KMS_KEY_ARN` with AWS credentials in the environment, or `GRDR_TEST_GCP_KMS_KEY_NAME` with Application Default Credentials, then run `cargo test -p grdr-keys --locked --test cloud_kms -- --ignored`. Each AWS run spends two of the key's on-demand rotations.

## Status

The `local`, `openbao_transit`, `aws_kms` and `gcp_kms` back ends and the KEK hierarchy are implemented. Still to come, each tracked in its own issue: the isolated PKCS#11 helper (`grdr-keys-pkcs11`), the `grdr server keys init --ceremony` command, wiring the server's stores to per-organisation KEKs, endpoint-sealed fields (K6), third-party checkpoint witnesses (K7), the portable organisation bundle (L4) and signed usage statements (L5).

## Related

- [Tenancy, keys and access design](../../docs/design/21-tenancy-keys-and-access.md), section 11.
- [`grdr-lake`](../grdr-lake/): stores objects under organisation data keys.
