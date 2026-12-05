# grdr-keys-pkcs11

Keeps the server's root key in a hardware security module (HSM) without loading the HSM vendor's library into the server.

## Who uses it

Operators of air-gapped and regulated installations whose root key must live in an HSM. The helper runs beside the server (a sidecar container on Kubernetes, a second service on a host), loads the vendor's PKCS#11 module, and answers the server's `pkcs11` Keys back end over a local Unix socket. A crash or flaw in the vendor library stays in the helper. While the helper is stopped, organisations ride on their cached keys and then show `key-unavailable`; nothing is lost, and they recover on their own once it is back.

## What it does

- Holds the root key as AES-256 keys on one token, one per version, all labelled `grdr-root` (or `--key-label`) with the version number in `CKA_ID` as four big-endian bytes. On first start, with no such key on the token, it creates version 1: sensitive, never extractable, allowed only to encrypt and decrypt.
- Refuses to start when a root key version could leave the HSM (extractable, or not sensitive), is not AES-256, or when a probe shows the token ignores AES-GCM associated data.
- Wraps and unwraps the server's organisation keys with AES-GCM inside the HSM, a fresh 96-bit IV from the HSM for each wrap, bound to the organisation and version the server names. Rotation adds the next version; earlier versions keep unwrapping.
- Serves one request per connection, one connection at a time, each bounded by `server.keys.kms_request_timeout_ms` and `kms_max_response_bytes` in [`contracts/limits.toml`](../../contracts/limits.toml).
- Accepts a connection only when the kernel reports the caller as its own user or one listed with `--allow-uid`. The socket is owner-only unless other users are allowed.
- Reopens its HSM session and logs in again after the device, session or login is lost, so a restarted HSM needs no helper restart.

The root key's identity is the PKCS#11 URI `pkcs11:token=<token label>;object=<key label>`, recorded beside every wrapped key.

## Use it

```sh
grdr-keys-pkcs11 --socket /run/grdr/keys/pkcs11.sock \
  --module /usr/lib/grdr/pkcs11/libvendor-pkcs11.so \
  --token-label grdr --pin-file /etc/grdr/hsm.pin
```

| Setting | Environment variable | Meaning |
|---|---|---|
| `--socket` | `GRDR_KEYS_PKCS11_SOCKET` | Socket the server's `keys.pkcs11_socket` names |
| `--module` | `GRDR_PKCS11_MODULE` | The HSM vendor's PKCS#11 library |
| `--token-label` | `GRDR_PKCS11_TOKEN_LABEL` | Label of the token holding the root key |
| `--pin-file` | `GRDR_PKCS11_PIN_FILE` | Owner-only file with the token's user PIN |
| `--key-label` | `GRDR_PKCS11_KEY_LABEL` | Label of the root key versions (default `grdr-root`) |
| `--allow-uid` | `GRDR_PKCS11_ALLOW_UIDS` | Further users that may connect, comma-separated |

Put the socket in a directory only the helper and the server can reach. Rotate from one place at a time: if two helpers on one token add the same version together, one of them withdraws its key and asks for a retry.

The helper runs on Linux and other Unix systems, linked against the C library your vendor's module needs; [`deploy/docker/Containerfile.keys-pkcs11`](../../deploy/docker/Containerfile.keys-pkcs11) builds the image.

## Test it

```sh
cargo test -p grdr-keys-pkcs11 --locked
```

The tests against a real token need [SoftHSM2](https://github.com/softhsm/SoftHSMv2) (`softhsm2-util` on `PATH`):

```sh
GRDR_TEST_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so \
  cargo test -p grdr-keys-pkcs11 --locked -- --ignored
```

They run the `KeyPort` contract through the helper, kill and restart it under a live `KeyRing`, and check that it refuses foreign key references, extractable keys, unknown tokens, a wrong PIN and a socket path that is not its own.

## Related

- [`grdr-keys`](../../crates/grdr-keys/): the `pkcs11` back end that calls this helper, and the wire protocol.
- [Tenancy, keys and access design](../../docs/design/21-tenancy-keys-and-access.md), section 11.
