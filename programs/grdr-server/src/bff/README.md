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

Enable `operator.bootstrap` for a deployment that uses a first Operator passkey. While no Operator passkey exists, the server issues a one-time token and writes it to `operator-bootstrap-token` in its data directory (the state directory in HA and distributed), readable only by the account that runs the server. The server's terminal names the file and the time the token expires; read it on the host, or through `kubectl exec` in a cluster. The server never logs a token it writes to a file. Only an embedded server with no data directory and a loopback Operator listener prints the token in its terminal instead. With no data directory and an Operator listener off loopback, the server refuses to start with `GRDR-AUTH-0006`.

The token expires after `server.operator.bootstrap_ttl_s` in `contracts/limits.toml` (24 hours by default); an expired token is refused with `GRDR-AUTH-0004`, and the sign-in page stops offering it. The running server issues a new token within a second or two of the old one expiring, and when its file or its record goes missing, and names the file again in its terminal. The token is issued until the first Operator passkey is registered, even when Operators also sign in through OIDC or SAML, so turn `operator.bootstrap` off once Operators sign in another way.

In HA and distributed deployments the replicas share the token record, and only the replica that issued the token holds its file. That replica's terminal names the file; every other replica names the replica that holds it (its `HOSTNAME`, the pod name in Kubernetes) and the file's path on that replica, so run `kubectl exec <that pod> -- cat <that file>`; replicas need not share a state directory path. The holder renews a lease on the token every third of `server.operator.bootstrap_holder_lease_s` (a 90-second lease by default, so every 30 seconds). If the holding pod goes away, for example after a rollout, another running replica issues a new token once it has seen no renewal for a whole lease, timed on its own clock, and names its own file; the other replicas then name it in their terminals. A replica that has just started trusts the holder the record names, so for up to one lease and one renewal interval (about two minutes by default) it can name a holder that is gone, including its own host name after a restart that lost its state directory; it then issues a new token and names its own file. Replicas that share a host name still tell each other apart, because each server process identifies itself with a random ID drawn at start. A replica that cannot resolve its host name refuses to start with `GRDR-AUTH-0005`.

Submit the token in the JSON body of `POST /auth/operator/bootstrap/start` on the Operator origin. Use the returned options with the browser's passkey prompt, then send the challenge ID and resulting credential to `POST /auth/operator/bootstrap/finish`. Completion spends the token and signs in the new Operator. The replica that served the registration removes its token file at once, and the holding replica removes its file within one lease renewal. Use `/auth/webauthn/login/start` and `/auth/webauthn/login/finish` for subsequent passkey sign-ins.

A deployment that has no Operator passkey yet and was last run on a build from before token expiry refuses to start with `GRDR-AUTH-0002`, because the server cannot read its earlier bootstrap record and never overwrites a record it cannot read. The server does not recover on its own: with every replica stopped, delete the row with namespace `bff.operator.v1` and key `bootstrap` from the `tenant_kv` table of the server's database, then start the server again to issue a new token. Do this only before the first Operator passkey is registered; a registered passkey is stored under the same key, and deployments that have one start normally.

## Use a session

- The browser sends its session cookie automatically on same-origin requests. By default, sessions expire after 12 hours or one hour of inactivity. `GET /bff/session` returns the account, scopes, expiry times and the CSRF token. Send that token as `X-Grdr-Csrf` on mutations.
- Removing a provider account or changing its configured permissions ends sessions issued under that binding when the updated configuration is loaded. In HA, load the updated configuration across every serving replica.
- `GET /bff/live` streams Console events for the authenticated organisation and scopes. The stream closes after session expiry or revocation.
- `POST /auth/logout` with an empty JSON object ends the current session. Send `{"all_sessions":true}` to end every session for the same principal in that plane.
- Signed-in users can register a passkey via `/auth/webauthn/register/start` and `/auth/webauthn/register/finish`. To confirm a protected action, send its method, path and query, `if_match` and `content_type` values if present, and `body_sha256` to `/auth/webauthn/step-up/start`. Submit the credential and challenge ID to `/auth/webauthn/step-up/finish`. Use the returned value once as `X-Grdr-Passkey-Proof` on that exact operation. Registration, step-up, and logout all require the CSRF header.
