# scim

The single contract for the server's SCIM 2.0 provisioning surface: protocol bounds, `ServiceProviderConfig`, `ResourceTypes`, `Schemas` (including attribute mutability, uniqueness, case-sensitivity, and filterability), and mounted endpoints.

## Who uses it

Identity provider administrators integrating Okta or Microsoft Entra ID, and [`grdr-schema`](../../crates/grdr-schema/) / [`grdr-server`](../../programs/grdr-server/) so discovery endpoints, filter parsing, and HTTP routes always agree.

## What is here

- `schema.json`: protocol limits (`mediaType`, `maxResults`, filter depth/terms/length, PATCH cap), RFC 7643 discovery definitions (`ServiceProviderConfig`, `User`, `Group`, `Agent`), and route-to-method manifest. Documentation paths resolve at load time against the brand domain in [`brand.toml`](../interface/brand/brand.toml).

## Use it

Validate contracts and SCIM schema parity:

```sh
cargo test -p grdr-schema --locked scim
cargo test -p grdr-server --locked scim
```

## Status

`v1alpha1` contract aligned with RFC 7643 and RFC 7644. Changes follow [`docs/design/21-tenancy-keys-and-access.md`](../../docs/design/21-tenancy-keys-and-access.md).
