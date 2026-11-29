// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

export { ApiError, GrdrApiClient } from "./client.ts";
export type { ClientOptions, HttpResult, PageInfo } from "./client.ts";
export { API_PREFIX, API_VERSION, GeneratedOperations, OPERATIONS } from "./generated/operations.ts";
export type {
  CallOptions,
  HttpMethod,
  Invocation,
  JsonObject,
  ListQuery,
  Operation,
} from "./generated/operations.ts";
export {
  WebhookVerificationError,
  decodeWhsec,
  rawEd25519PubToSpkiDer,
  signV1Hmac,
  verifyWebhook,
} from "./webhooks.ts";
export type { VerifiedWebhook } from "./webhooks.ts";
