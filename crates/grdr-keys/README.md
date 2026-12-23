# grdr-keys

The keys that protect each organisation's stored data, and the back ends that hold the root key above them.

## Who uses it

The server, which keeps one key-encryption key (KEK) per organisation and wraps every data key, session content key and stored secret under it. Operators pick where the root key lives in the server settings; with nothing set, `open_key_port` creates the `local` root key file the caller names (`root.key` in the server's state directory) on first use.

## What it offers

- Root key back ends implementing `KeyPort` from [`grdr-ports`](../grdr-ports/):
  - `local`: an owner-only file of versioned AES-256 root keys, or a read-only systemd credential (`systemd_credential`), which systemd can seal to the machine's TPM with `systemd-creds encrypt --with-key=tpm2`. Several processes may share the file: `rotate_root` takes an exclusive lock on `<file>.lock` and re-reads the file under it, and never writes a file larger than it can read back.
  - `openbao_transit`: an OpenBao (or Vault) Transit key. The root key never leaves OpenBao; the server sends only KEKs to encrypt and decrypt, bound to the organisation and version. At start the key is checked: it must be `aes256-gcm96` or `chacha20-poly1305` with `exportable`, `allow_plaintext_backup` and `deletion_allowed` off, and a probe proves that associated data is enforced. HTTPS is required except on loopback. The token file must be owner-only and is re-read on every call, so an OpenBao agent can renew it; `client_identity_file` adds TLS certificate auth.
  - `pkcs11`: a hardware security module, reached through the [`grdr-keys-pkcs11`](../../programs/grdr-keys-pkcs11/) helper over its Unix socket (`socket`), so no vendor PKCS#11 library is loaded into the server. Each call opens its own connection, and the whole call is bounded by `kms_request_timeout_ms` and `kms_max_response_bytes`; a stopped helper reads as `Unavailable` and the next call after it restarts succeeds. The helper reports only the class of a failure, which the server words itself; the detail stays in the helper's log. The request and reply types live in `pkcs11_wire`.
  - `aws_kms`: an AWS KMS key, named by its key ARN (aliases are refused, because an alias can be pointed at another key). The region comes from the ARN; credentials come from the AWS SDK's default chain: environment, web identity (EKS and other OIDC federation), ECS task role, EC2 instance profile, shared config and `credential_process` (IAM Roles Anywhere). `endpoint` replaces the regional endpoint, for a FIPS or VPC interface endpoint. The binding travels as the encryption context `grdr:org` (the organisation ID) and `grdr:kek_version`, which AWS KMS records in CloudTrail for every unwrap. At start the key must be the named key, `SYMMETRIC_DEFAULT` with key usage `ENCRYPT_DECRYPT`, and enabled, and a probe proves the encryption context is enforced. `rotate_root` calls `RotateKeyOnDemand`, which only starts a rotation, then waits within `kms_rotation_timeout_s` until AWS KMS reports it finished; the version it returns is one more than the key's completed rotations. AWS KMS caps on-demand rotations per key; once they are used up, `rotate_root` reports a configuration error and the key's automatic rotation takes over. The server needs `kms:DescribeKey`, `kms:Encrypt` and `kms:Decrypt` on the key, and `kms:RotateKeyOnDemand`, `kms:GetKeyRotationStatus` and `kms:ListKeyRotations` to rotate.
  - `gcp_kms`: a Google Cloud KMS key, named `projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>`, called over the Cloud KMS REST API. Credentials come from Application Default Credentials (workload identity federation, the GKE or Compute Engine metadata server, or `GOOGLE_APPLICATION_CREDENTIALS`). `endpoint` replaces `https://cloudkms.googleapis.com/`, for Private Service Connect. The binding travels as `additionalAuthenticatedData`, and every encrypt and decrypt sends and checks Cloud KMS's CRC32C fields and that the version that encrypted belongs to the named key; a mismatch is a transient fault. At start the key must have purpose `ENCRYPT_DECRYPT`, algorithm `GOOGLE_SYMMETRIC_ENCRYPTION` and an enabled primary version, and a probe proves the AAD is enforced; HSM and Cloud EKM (`EXTERNAL`, `EXTERNAL_VPC`) keys are accepted. `rotate_root` creates a key version, waits within `kms_rotation_timeout_s` until it is `ENABLED`, and makes it primary. The server needs `roles/cloudkms.cryptoKeyEncrypterDecrypter` and `cloudkms.cryptoKeys.get` on the key, and `cloudkms.cryptoKeyVersions.create`, `cloudkms.cryptoKeyVersions.get` and `cloudkms.cryptoKeys.update` to rotate.
  - Both cloud back ends answer `Denied` only when the key's own state says its owner turned it off: AWS `Disabled`, `PendingDeletion`, `PendingReplicaDeletion` or `PendingImport`; a Cloud KMS primary version `DISABLED`, `DESTROYED` or `DESTROY_SCHEDULED`; or the key gone after a successful start. `KMSInvalidStateException` and `FAILED_PRECONDITION` also come from passing states (creating, updating, a version still generating) and from custom key store, external key manager and Key Access Justifications faults, so the back end reads the key's state before deciding. Expired or missing credentials, missing permissions, throttling and network faults are `Unavailable` and never count toward deletion; a wrong ARN or key name is a configuration error at start. Removing the server's role or service account from the key policy or IAM therefore keeps the organisation key-unavailable without starting deletion: to revoke for good, the key owner disables the key or schedules its deletion (AWS), or disables or destroys its versions (Cloud KMS). Showing withdrawn access as its own state is tracked in #885. A record wrapped under an older Cloud KMS version that the owner disabled while the primary stays enabled is `Unavailable`.
  - Neither cloud back end retries on its own: transient unwraps retry under `[retry.kms_unwrap]`. Calls run on `kms_client_threads` workers, and each call, credential lookup included, must finish within `kms_connect_timeout_ms` plus `kms_request_timeout_ms`. `kms_max_response_bytes` bounds OpenBao and Cloud KMS replies; the AWS SDK reads AWS KMS replies itself. A failure that reaches no service keeps only its category (timeout, connection, credentials, malformed reply), never the SDK's or credential provider's detail.
  - A hosted organisation that brings its own AWS KMS key can pin it to its organisation in the key policy, so no other tenant served by the same cell role can use it:

    ```json
    { "Effect": "Allow", "Principal": { "AWS": "arn:aws:iam::<cell account>:role/<cell role>" },
      "Action": ["kms:Encrypt", "kms:Decrypt"], "Resource": "*",
      "Condition": { "StringEquals": {
        "kms:EncryptionContext:grdr:org": ["<organisation ID>", "grdr:probe"] } } }
    ```

    `grdr:probe` is the start-up probe's organisation, which no organisation ID can spell. Add a second statement allowing `kms:DescribeKey` for the same role.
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
- `CustodianKeyRecord`: a root ceremony custodian's Ed25519 signing key held through any back end. The seed is wrapped by the back end bound to the role and key id, and only the wrapped form is stored (`<role>.custody.json`), so `grdr server keys init --ceremony` (`contribute`, `sign`) and `grdr airgap sign-manifest` with `--keys-config` need no key file. `open` unwraps the seed once, refuses a record made by another back end or root key, moved to another role, or whose public key does not match, and the caller signs in memory: the Keys port has no sign call.
- `OnlineKeySet`: the deployment's online signing keys (fleet, and the deployment `targets`, snapshot and timestamp roles), which `grdr server keys init --ceremony --phase place` creates. Each Ed25519 seed is sealed with AES-256-GCM under a deployment KEK bound to the deployment id, role and key id, and only the KEK goes to the root back end, so opening the set is one root call. `open` refuses a seed moved to another role or deployment, a public key that does not match its seed, and a set wrapped by another root key; `rewrap` moves the KEK to the current root version after `rotate_root`. `open` also takes the role list and refuses a set with a role missing, repeated or added. `open_role` unseals one role only, in the same single root call, for a server that signs with just the fleet key; `read` loads the file with the key-file permission checks and tells a missing file apart from a malformed one. The `grdr` CLI stores the set as `deployment-keys.json` in the server's state directory. The set alone holds nothing usable, but with the default `local` back end the `root.key` sits in that same directory, so a copy of the directory holds both halves; use a TPM-sealed systemd credential or `openbao_transit` for the root key in production.

- `ServerSecrets`: the server's signing key and lake KEK for the `ha` and `distributed` profiles. Each is an Ed25519 seed wrapped by `root_wrap`, bound to its own name so a record opens only as the secret it holds, and kept as a record in the shared database's key-value store (`SERVER_SECRETS_NAMESPACE`). `open_or_create` reads each record, creating and inserting one the first time any replica starts; a replica that loses the insert race opens the winner's record, so replicas converge on one key. A record wrapped by another root key, or altered, refuses to open and is never replaced. `import_secret` stores an existing key (the embedded server's) the same way and returns the key the database holds, which a caller compares with its own. Wrapping goes through the `SecretRecords` trait; `KvSecretRecords` implements it over any `KvSnapshotRepo`. The root back end is called twice at start, once per secret.

Example settings:

```json
{ "backend": "openbao_transit", "address": "https://bao.internal:8200",
  "key_name": "grdr-root", "token_file": "/run/openbao/token" }
{ "backend": "pkcs11", "socket": "/run/grdr/keys/pkcs11.sock" }
{ "backend": "aws_kms",
  "key_arn": "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab" }
{ "backend": "gcp_kms",
  "key_name": "projects/acme/locations/europe-west1/keyRings/grdr/cryptoKeys/root" }
{ "backend": "aws_kms", "endpoint": "https://kms-fips.us-east-1.amazonaws.com",
  "key_arn": "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab" }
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

The cloud back ends pass the kit end to end through the shipped AWS SDK and Cloud KMS REST adapters, against loopback stand-ins that answer in each service's wire format (AWS `awsJson1_1` with `__type` exceptions, Cloud KMS REST errors and CRC32C fields), including rotations that finish after the call returns. To run it against real keys (free-tier accounts are enough), set `GRDR_TEST_AWS_KMS_KEY_ARN` with AWS credentials in the environment, or `GRDR_TEST_GCP_KMS_KEY_NAME` with Application Default Credentials, then run `cargo test -p grdr-keys --locked --test cloud_kms -- --ignored`. The permissions each live test needs are listed on it; each AWS run spends two of the key's on-demand rotations, and each Cloud KMS run adds two key versions.

## Status

The `local`, `openbao_transit`, `pkcs11`, `aws_kms` and `gcp_kms` back ends and the KEK hierarchy are implemented. The server signs check-in replies with the placed fleet key. Still to come, each tracked in its own issue: wiring its stores to per-organisation KEKs, endpoint-sealed fields (K6), third-party checkpoint witnesses (K7), the portable organisation bundle (L4) and signed usage statements (L5).

## Related

- [Tenancy, keys and access design](../../docs/design/21-tenancy-keys-and-access.md), section 11.
- [`grdr-lake`](../grdr-lake/): stores objects under organisation data keys.
