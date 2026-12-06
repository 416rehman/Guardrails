# Browser sign-in

Guardrails creates a browser session when you sign in to the Console or Operator Plane. Console sessions give your team access to its organisation. Operator sessions give deployment staff access to deployment health, verification keys, and configuration revisions on a different hostname.

## Connect an identity provider

Set `GRDR_BROWSER_AUTH_FILE` or pass `--browser-auth-file` with the path to a JSON file. Each listener you configure has its own origin and provider settings. You can omit a provider or a listener that you do not use.

| Field | Value |
| --- | --- |
| `console.origin`, `operator.origin` | The exact origin used in the browser. Use distinct HTTPS hostnames. For an embedded loopback listener, HTTP on loopback is also available. For passkeys, use a hostname such as `localhost`. |
| `session_key_env` | An environment variable containing a base64url-encoded 32-byte random key without padding. Use a different key per listener and share that listener's key across its HA or distributed replicas. An embedded server can use its saved deployment key. |
| `oidc.issuer`, `oidc.authorization_endpoint`, `oidc.token_endpoint`, `oidc.jwks_uri` | Values from the provider's OpenID Connect configuration. Create an authorization-code client with S256 PKCE. Register `/auth/callback` on the listener's origin as the exact redirect URI. |
| `oidc.client_id`, `oidc.client_secret_env` | The provider's client ID and, for confidential clients, the environment variable containing the client secret. The default `client_secret_method` is `basic`. Set it to `post` when the provider requires `client_secret_post`. |
| `saml.idp_entity_id`, `saml.idp_metadata_file` | The identity provider's entity ID and a local, administrator-installed metadata file containing its signing certificate. Import `/auth/saml/metadata` from the configured origin into your provider. Configure it to issue persistent NameIDs and send signed assertions to `/auth/saml/acs` with HTTP POST. |
| `oidc.accounts`, `saml.accounts` | Maps from the provider's stable subject or NameID to objects with an `id`, `tenant`, and `scopes`. Use an `acc_` ID and `org-default` for the Console, or an `opr_` ID and `operator-realm` for the Operator Plane. The Operator Plane has its own provider. |

Send the browser to `/auth/login` for OIDC or `/auth/saml/login` for SAML. The proxy must forward the browser-facing host without rewriting it. Serve the Console and Operator sites over HTTPS and use authenticated, private links from each proxy to its server listener.

When a Console browser origin is configured, the server also uses it for its public URL. If you set `--public-url` explicitly, give it the same origin. The Operator hostname must differ from the Console hostname, even when they use different ports.

## Register the first Operator passkey

Enable `operator.bootstrap` for a deployment that uses a first Operator passkey. The server prints a token once. Copy it from the local server terminal and submit it in the JSON body of `POST /auth/operator/bootstrap/start` on the Operator origin. Use the returned options with the browser's passkey prompt, then send the challenge ID and resulting credential to `POST /auth/operator/bootstrap/finish`. Completion spends the token and signs in the new Operator. From then on, as after any first Operator sign-in through OIDC or SAML, the shared `--operator-token` is refused; each operator signs in with their own account, and automation uses its own principal in `--principals-file`. Use `/auth/webauthn/login/start` and `/auth/webauthn/login/finish` for subsequent passkey sign-ins.

## Use a session

- The browser sends its session cookie automatically on same-origin requests. By default, sessions expire after 12 hours or one hour of inactivity. `GET /bff/session` returns the account, scopes, expiry times and the CSRF token. Send that token as `X-Grdr-Csrf` on mutations.
- Removing a provider account or changing its configured permissions ends sessions issued under that binding when the updated configuration is loaded. In HA, load the updated configuration across every serving replica.
- `GET /bff/live` streams Console events for the authenticated organisation and scopes. The stream closes after session expiry or revocation.
- `POST /auth/logout` with an empty JSON object ends the current session. Send `{"all_sessions":true}` to end every session for the same principal in that plane.
- Signed-in users can register a passkey via `/auth/webauthn/register/start` and `/auth/webauthn/register/finish`. To confirm a protected action, send its method, path and query, `if_match` and `content_type` values if present, and `body_sha256` to `/auth/webauthn/step-up/start`. Submit the credential and challenge ID to `/auth/webauthn/step-up/finish`. Use the returned value once as `X-Grdr-Passkey-Proof` on that exact operation. Registration, step-up, and logout all require the CSRF header.
