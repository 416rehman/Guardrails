# Guardrails SDKs

Client libraries for the control plane REST API (`/v1`), for agents that report to Guardrails, and
for Terraform.

| Path | What it is | Use it to |
|---|---|---|
| `typescript/grdr-api` | `@grdr/api` | Call every `/v1` operation, verify signed webhooks |
| `python/grdr-api` | `grdr-api` | Call every `/v1` operation, verify signed webhooks |
| `go/grdr` | Go module | Call every `/v1` operation, verify signed webhooks |
| `typescript/grdr-sdk`, `python/grdr` | Agent SDKs | Declare an agent, ask for a decision before a tool call, report the outcome |
| `terraform-provider-grdr` | Terraform provider (plugin protocol 6, `terraform-plugin-framework`) | Manage webhook endpoints and deployment keys as code, and read devices, agents, MCP servers, policy packs and the GitOps binding |

## One source for every client

The server describes its REST API once, in `programs/grdr-server/src/rest/endpoints.json`. It
serves that description as OpenAPI 3.1 at `/v1/openapi.json` and a test keeps a copy in
`openapi/grdr-v1.openapi.json`. The generator turns the copy into the operation tables and typed
methods of every client:

```
node sdk/tools/generate.mjs           # rewrite the generated files
node sdk/tools/generate.mjs --check   # fail when a generated file is stale
```

Generated files carry a header and are never edited by hand: `typescript/grdr-api/src/generated/`,
`typescript/grdr-sdk/src/generated/`, `python/grdr-api/grdr_api/_generated.py`,
`python/grdr/grdr/_endpoints.py` and `go/grdr/operations_generated.go`. The hand-written part of
each client is only its transport: authentication, redirect refusal, idempotency keys, ETag caching
and pagination.

Terraform resources and data sources are declared in `endpoints.json` too: an operation with a
`terraform` binding (`resource` and `role`, or `data_source`) becomes a lifecycle step or a data
source in `terraform-provider-grdr/provider/resources_generated.go`. Each resource keeps its request
body in `body_json` and the one-time create response (for example a webhook secret) in the sensitive
`created_json`.

The Go modules are checked against the repository's licence allow-list by
`node sdk/tools/go-licences.mjs sdk/go/grdr sdk/terraform-provider-grdr`.

Every endpoint starts from `GRDR_ENDPOINT` (and `GRDR_TOKEN`); there is no built-in default.

When an endpoint changes, update `endpoints.json`, then:

```
GRDR_WRITE_OPENAPI=1 cargo test -p grdr-server openapi_artifact
node sdk/tools/generate.mjs
```

## Checks

```
node --test sdk/tools/generate.test.mjs
node --experimental-strip-types --test sdk/typescript/grdr-api/test/api.test.ts
node --experimental-strip-types --test sdk/typescript/grdr-sdk/test/sdk.test.ts
python -I -B -m unittest discover -s sdk/python/grdr-api/tests -t sdk/python/grdr-api
python -I -B -m unittest discover -s sdk/python/grdr/tests -t sdk/python/grdr
go test ./...        # in sdk/go/grdr and sdk/terraform-provider-grdr
```

`conformance/` holds the shared test vectors every language checks: guard decisions, agent
declarations, GitOps transitions and webhook signatures.
