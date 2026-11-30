// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import * as crypto from "node:crypto";

import {
  API_PREFIX,
  API_VERSION,
  GeneratedOperations,
  type Invocation,
  type JsonObject,
  type ListQuery,
  type Operation,
} from "./generated/operations.ts";

const DEFAULT_TIMEOUT_MS = 10_000;
const BODY_METHODS: ReadonlySet<string> = new Set(["POST", "PUT", "PATCH"]);

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly reason: string;
  readonly details: JsonObject;

  constructor(status: number, code: string, reason: string, message: string, details: JsonObject) {
    super(`HTTP ${status} [${code}/${reason}]: ${message}`);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.reason = reason;
    this.details = details;
  }
}

export interface PageInfo {
  nextPageToken?: string;
  prevPageToken?: string;
  totalSizeEstimate?: number;
  hasMore?: boolean;
}

export interface ClientOptions {
  baseUrl: string;
  token?: string;
  timeoutMs?: number;
  userAgent?: string;
}

export interface HttpResult {
  status: number;
  body: JsonObject;
  headers: Headers;
}

export class GrdrApiClient extends GeneratedOperations {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly userAgent: string;
  private readonly timeoutMs: number;
  private readonly etags = new Map<string, string>();

  constructor(opts: ClientOptions) {
    super();
    this.baseUrl = opts.baseUrl.replace(/\/+$/, "");
    this.token = opts.token ?? "";
    this.timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.userAgent = opts.userAgent ?? `grdr-api-ts/${API_VERSION}`;
  }

  protected async invoke(operation: Operation, call: Invocation): Promise<JsonObject> {
    const headers: Record<string, string> = {};
    if (operation.idempotent) {
      headers["Idempotency-Key"] = call.idempotencyKey ?? crypto.randomUUID();
    }
    const body = BODY_METHODS.has(operation.method) ? (call.body ?? {}) : undefined;
    const target = `${resolvePath(operation, call.pathParams)}${encodeQuery(call.query)}`;
    return (await this.request(operation.method, target, body, headers)).body;
  }

  async *iterate(
    operation: Operation,
    opts: { pathParams?: readonly string[]; pageSize?: number; filter?: string; orderBy?: string } = {},
  ): AsyncGenerator<JsonObject> {
    const itemsField = operation.itemsField;
    if (itemsField === null) {
      throw new Error(`operation ${operation.id} does not return a collection`);
    }
    const query: ListQuery = { pageSize: opts.pageSize, filter: opts.filter, orderBy: opts.orderBy };
    do {
      const page = await this.invoke(operation, { pathParams: opts.pathParams ?? [], query });
      const items = page[itemsField];
      if (Array.isArray(items)) {
        for (const item of items) {
          yield item as JsonObject;
        }
      }
      const info = (page.pageInfo ?? {}) as PageInfo;
      query.pageToken = operation.paginated ? info.nextPageToken || undefined : undefined;
    } while (query.pageToken !== undefined);
  }

  async getConditional(
    operation: Operation,
    pathParams: readonly string[] = [],
  ): Promise<{ modified: boolean; body: JsonObject | null }> {
    const target = resolvePath(operation, pathParams);
    const etag = this.etags.get(target);
    const res = await this.request(
      "GET",
      target,
      undefined,
      etag ? { "If-None-Match": etag } : undefined,
    );
    if (res.status === 304) {
      return { modified: false, body: null };
    }
    const nextEtag = res.headers.get("etag");
    if (nextEtag) {
      this.etags.set(target, nextEtag);
    }
    return { modified: true, body: res.body };
  }

  async request(
    method: string,
    reqPath: string,
    payload?: JsonObject,
    extraHeaders?: Record<string, string>,
  ): Promise<HttpResult> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const headers: Record<string, string> = {
        Accept: "application/json",
        "User-Agent": this.userAgent,
        ...extraHeaders,
      };
      if (this.token) {
        headers.Authorization = `Bearer ${this.token}`;
      }
      let serialized: string | undefined;
      if (payload !== undefined) {
        serialized = JSON.stringify(payload);
        headers["Content-Type"] = "application/json";
      }
      const resp = await fetch(`${this.baseUrl}${reqPath}`, {
        method,
        headers,
        body: serialized,
        redirect: "manual",
        signal: controller.signal,
      });
      if (resp.status === 304) {
        return { status: 304, body: {}, headers: resp.headers };
      }
      if ((resp.status >= 300 && resp.status < 400) || resp.type === "opaqueredirect") {
        throw new ApiError(
          resp.status || 302,
          "redirect_blocked",
          "REDIRECT_BLOCKED",
          "HTTP redirect blocked to protect Authorization header",
          { location: resp.headers.get("location") ?? "" },
        );
      }
      const text = await resp.text();
      const parsed: unknown = text ? JSON.parse(text) : {};
      const obj =
        parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
          ? (parsed as JsonObject)
          : { value: parsed };
      if (!resp.ok) {
        throw new ApiError(
          resp.status,
          typeof obj.code === "string" ? obj.code : "",
          typeof obj.reason === "string" ? obj.reason : "",
          typeof obj.message === "string" ? obj.message : text,
          obj,
        );
      }
      return { status: resp.status, body: obj, headers: resp.headers };
    } finally {
      clearTimeout(timer);
    }
  }
}

function resolvePath(operation: Operation, pathParams: readonly string[]): string {
  let index = 0;
  const path = operation.path.replace(/\{[^}]+\}/g, () => encodeURIComponent(pathParams[index++] ?? ""));
  return `${API_PREFIX}${path}`;
}

function encodeQuery(query: ListQuery | undefined): string {
  if (query === undefined) {
    return "";
  }
  const params = new URLSearchParams();
  if (query.pageSize !== undefined) {
    params.set("page_size", String(query.pageSize));
  }
  if (query.pageToken) {
    params.set("page_token", query.pageToken);
  }
  if (query.filter) {
    params.set("filter", query.filter);
  }
  if (query.orderBy) {
    params.set("order_by", query.orderBy);
  }
  const text = params.toString();
  return text ? `?${text}` : "";
}
