# grdr-keys-pkcs11

Keeps the server's root key in a hardware security module (HSM) without loading the HSM vendor's library into the server.

## Who uses it

Operators of air-gapped and regulated installations whose root key must live in an HSM. The helper runs beside the server (a sidecar container on Kubernetes, a second service on a host), loads the vendor's PKCS#11 module, and answers the server's `pkcs11` Keys back end over a local Unix socket. A crash or flaw in the vendor library stays in the helper. While the helper is stopped, organisations ride on their cached keys and then show `key-unavailable`; nothing is lost, and they recover on their own once it is back.

## What it does

- Holds the root key as AES-256 keys on one token, one per version, all labelled `grdr-root` (or `--key-label`). Each key's `CKA_ID` is its version as four big-endian bytes followed by 16 random bytes, so every key is distinct and every wrapped key names the exact key that sealed it. `init` creates version 1 inside the HSM: sensitive, never extractable, not modifiable, allowed only to encrypt and decrypt. `serve` never creates a key.
- Refuses to start unless every root key version is an AES-256 key generated inside the HSM (`CKA_LOCAL`) that was always sensitive and never extractable, so a key whose value was imported or ever copied out is never used. It also refuses a token whose probe shows it ignores AES-GCM associated data.
- Wraps and unwraps the server's organisation keys with AES-GCM inside the HSM, bound to the organisation and version the server names. The IV comes from the HSM, and the one recorded is the one the token used, including tokens that generate it themselves in FIPS mode. Rotation adds the next version; earlier versions keep unwrapping. No root key is ever destroyed: helpers that rotate at the same moment each add a key, and the highest version with the lowest ID becomes current.
- Serves one request per connection, one connection at a time. Each connection gets `server.keys.kms_request_timeout_ms` from accept, and frames are bounded by `kms_max_response_bytes` (both in [`contracts/limits.toml`](../../contracts/limits.toml)). A request whose caller has hung up or whose time has run out is dropped before it reaches the HSM, so a timed-out rotation the server retries is not also run late.
- Accepts a connection only when the kernel reports the caller as its own user or one listed with `--allow-uid`. The socket is owner-only (`0600`) by default, or group-accessible (`0660`) when `--allow-uid` is set; run the server in the socket's group and place the socket in a directory only the helper and the server can reach.
- After the module, token, session or a key handle is lost, finalises the module and on the next call loads it again, finds the token and logs in, so a restarted or failed-over HSM needs no helper restart.
- Reads the PIN file at every login. When the token refuses the PIN, the helper never offers that PIN again, so it cannot lock the token by retrying; write the current PIN to the file and the next call logs in with it.
- Replies to the server with only the class of a failure; the detail is printed to the helper's standard error with its `GRDR-KEYS-*` code.

The root key's identity is the PKCS#11 URI `pkcs11:token=<token label>;object=<key label>;id=<CKA_ID of version 1>`, recorded beside every wrapped key. Pointed at another partition or HSM whose token has the same label, the helper names a different identity, and the server refuses to mix the two.

## Use it

Create the root key once, then serve it:

```sh
grdr-keys-pkcs11 init --module /usr/lib/grdr/pkcs11/libvendor-pkcs11.so \
  --token-label grdr --pin-file /etc/grdr/hsm.pin

grdr-keys-pkcs11 serve --socket /run/grdr/keys/pkcs11.sock \
  --module /usr/lib/grdr/pkcs11/libvendor-pkcs11.so \
  --token-label grdr --pin-file /etc/grdr/hsm.pin
```

`init` prints the root key's identity and refuses a token that already holds a root key.

| Setting | Environment variable | Meaning |
|---|---|---|
| `--socket` (`serve`) | `GRDR_KEYS_PKCS11_SOCKET` | Socket the server connects to: the `socket` of its `pkcs11` Keys back end |
| `--module` | `GRDR_PKCS11_MODULE` | The HSM vendor's PKCS#11 library |
| `--token-label` | `GRDR_PKCS11_TOKEN_LABEL` | Label of the token holding the root key |
| `--pin-file` | `GRDR_PKCS11_PIN_FILE` | Owner-only file with the token's user PIN |
| `--key-label` | `GRDR_PKCS11_KEY_LABEL` | Label of the root key versions (default `grdr-root`) |
| `--allow-uid` (`serve`) | `GRDR_PKCS11_ALLOW_UIDS` | Further users that may connect, comma-separated |

Put the socket in a directory only the helper and the server can reach. Several helpers may serve one token, for example one sidecar per server replica; each follows the others' rotations.

The helper runs on Linux and other Unix systems, linked against the C library your vendor's module needs; [`deploy/docker/Containerfile.keys-pkcs11`](../../deploy/docker/Containerfile.keys-pkcs11) builds the image.

## Test it

```sh
cargo test -p grdr-keys-pkcs11 --locked
```

The tests against a real token need [SoftHSM2](https://github.com/softhsm/SoftHSMv2) (`softhsm2-util` on `PATH`); CI runs them in the `pkcs11-softhsm` job of `verify.yml`:

```sh
GRDR_TEST_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so \
  cargo test -p grdr-keys-pkcs11 --locked -- --include-ignored
```

They run the `KeyPort` contract through the helper, kill and restart it under a live `KeyRing`, follow a rotation across two helpers on one token, and check that it refuses foreign key references, imported and AES-128 root keys, a token without a root key, a second `init`, unknown tokens, a wrong PIN and a socket path that is not its own.

## Related

- [`grdr-keys`](../../crates/grdr-keys/): the `pkcs11` back end that calls this helper, and the wire protocol.
- [Tenancy, keys and access design](../../docs/design/21-tenancy-keys-and-access.md), section 11.
