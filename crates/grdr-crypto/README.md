# grdr-crypto

The one place in Guardrails that does cryptography: hashing, signing, message authentication and authenticated encryption.

## Who uses it

Every crate that signs or verifies something: Receipts, audit logs, packs, updates and wire frames. Other crates call this one instead of using cryptography libraries directly, and `node scripts/check-architecture.mjs` checks that.

## What it offers

- SHA-256 digests and domain-separated digests (`sha256_hex`, `domain_sha256_digest`).
- HMAC (keyed hashing)-SHA-256 and PBKDF2-HMAC-SHA-256.
- Ed25519 signing keys, signature checks, and owner-only key file enforcement (`SigningKeypair`, `verify_bytes`, `load_or_create_keypair`, `load_or_create_keypair_with_scope`, `KeyFileScope`).
- ChaCha20-Poly1305 sealing of short tokens (`seal_token`, `open_token`).
- AES-256-GCM sealing for key hierarchies (`Aes256GcmKey`), used by [`grdr-keys`](../grdr-keys/) for root and KEK wraps.
- Constant-time comparison, random bytes and lower-case hex encoding.
- `GRDR-CRYPTO-NNNN` error codes.

## Use it

```toml
grdr-crypto = { workspace = true }
```

```sh
cargo test -p grdr-crypto --locked
```

## Limits

It supports only the algorithms listed above. There is no key rotation or hardware-key support in this crate; key storage lives in [`grdr-identity`](../grdr-identity/).

## Related

- [`grdr-model`](../grdr-model/): signs and verifies Receipts with it.
- [`grdr-update`](../grdr-update/): verifies signed update metadata with it.
