# openapi

Hand-maintained OpenAPI 3.1 specifications for HTTP endpoints whose URL paths, HTTP methods, and payloads are fixed by external open standards rather than Connect RPC.

## Who uses it

Integrators implementing SCIM 2.0 directory provisioning or OAuth 2.0 and OpenID Connect federation clients, and contributors updating standards-fixed routes.

## What is here

- [`scim.openapi.json`](scim.openapi.json): SCIM 2.0 provisioning API (RFC 7643, RFC 7644, RFC 9865) for users, groups, agents and the discovery documents (`ServiceProviderConfig`, `ResourceTypes`, `Schemas`) under `/scim/v2/*`. The discovery documents are served from [`contracts/scim/schema.json`](../scim/schema.json), which a test checks against the routes in `http-routes.toml`.
- [`oauth-oidc.openapi.json`](oauth-oidc.openapi.json): OAuth 2.0 and OpenID Connect standards API covering discovery (`/.well-known/openid-configuration`), JWKS (`/.well-known/jwks.json`), RFC 9728 protected resource metadata (`/.well-known/oauth-protected-resource`), RFC 8628 device authorization (`/oauth2/device_authorization`, `/oauth2/device_authorize`), token issuance (`/oauth2/token`), OAuth Token Status List (`/oauth2/status-list`), and Transaction Tokens (`/oauth2/transaction-token`).

## Use it

Every operation and path in these specifications must match the matching `openapi` entries in [`contracts/http-routes.toml`](../http-routes.toml). Check schema and route parity with:

```sh
cargo test --locked -p grdr-server http_routes
```

## Related

- [`contracts/http-routes.toml`](../http-routes.toml): Single manifest of all non-Connect HTTP routes served by `grdr-server`.
- [Design 23](../../docs/design/23-api-policy-as-code-and-mcp-server.md): Control-plane API contract, Connect RPC rule, and standards-fixed HTTP route qualification.
- [`contracts/proto/`](../proto/): Protobuf contracts and generated OpenAPI specifications for all Connect RPC services.
