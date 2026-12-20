# grdr-identity

Who an agent is, and what credentials it may use: agent identities, short-lived credentials handed out under a limit, and the safe storage of secrets.

## Who uses it

The server and the network proxy, and the conformance suite.

## What it does

- **Agent identity**: records of agent instances with a sponsoring person and the device each is bound to, signed local attestations, identifiers in the SPIFFE style (a standard way to name a workload), and federated workload claims.
- **Credential broker**: hands out short-lived credentials to a session under a ceiling that can only narrow (`CredentialBroker`, `Ceiling`, `LeaseState`), and revokes them for a session. Issuers cover AWS STS (temporary credentials), GCP STS and OAuth 2.0 token exchange (RFC 8693).
- **Device key custody (`device_keystore`)**: uniform `DeviceKeyStore` hardware key custody across Windows CNG TPM 2.0 (`WindowsCngTpmStore`), Linux `/dev/tpmrm0` (`LinuxTpm2Store`), macOS Secure Enclave (`MacOsSecureEnclaveStore`), and owner-only ACL `SoftwareDeviceKeyStore` fallback, reported via `DeviceKeyReport` (`hardware-tpm` / `secure-enclave` / `software-fallback`) and bound to `contracts/support.toml`.
- **Secret storage**: a common `SecretStore` trait with back ends for Windows DPAPI (the built-in Windows secret store), the macOS Keychain, the Linux kernel keyring and OpenBao, and an identity vault.
- **Credential locator**: finds where credentials live on a machine and checks hygiene rules (`locator`).
- **SSH**: a sign-only SSH agent that never exposes the private key.
- **Pseudonyms**: stable per-device pseudonyms and quarterly disclosure entries, so reports need not show a real name.
- Standards helpers for ID-JAG claims and client metadata documents.

## Use it

```sh
cargo test -p grdr-identity --locked
```

## Limits

- DPAPI storage works on Windows only, the Keychain on macOS only and the kernel keyring on Linux only. OpenBao works on any platform but needs your own OpenBao server.

## Related

- [`grdr-proxy`](../../programs/grdr-proxy/): injects brokered credentials into outgoing requests.
- [`packs/credential-locator`](../../packs/credential-locator/): the locator data.
