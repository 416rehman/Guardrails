// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { CONNECT_PATHS, JSON_CONTENT_TYPE, parseError } from "./connect";
import { normPageInfo, normSession, normSessionDetail, rec, recArr } from "./normalize";
import type { PagedResult, PageQuery, SessionDetailResponse, SessionSummary } from "./types";

const DEFAULT_PAGE_SIZE = 25;
const CONNECT_PROTOCOL_VERSION = "1";
const SLASH = 0x2f;

export interface TraceSourceOptions {
  /** Origin and path prefix of the Guardrails server, such as `https://grdr.partner.example`. */
  baseUrl: string;
  /** Returns the host credential's token; called on every request so a host can rotate it. */
  getToken: () => string | Promise<string>;
  fetchImpl?: typeof fetch;
}

// A scan rather than /\/+$/, which backtracks quadratically on a long run of slashes.
function withoutTrailingSlashes(url: string): string {
  let end = url.length;
  while (end > 0 && url.charCodeAt(end - 1) === SLASH) end -= 1;
  return url.slice(0, end);
}

/**
 * Reads traces from a Guardrails server with a host credential (a `trace-reader` service account).
 * The result is what `TraceViewer` in `@grdr/kit` takes as its `source`.
 */
export function createTraceSource(options: TraceSourceOptions) {
  const base = withoutTrailingSlashes(options.baseUrl);
  const doFetch = options.fetchImpl ?? ((input, init) => fetch(input, init));

  async function post(path: string, body: unknown): Promise<Record<string, unknown>> {
    const token = await options.getToken();
    const response = await doFetch(`${base}${path}`, {
      method: "POST",
      credentials: "omit",
      headers: {
        "Content-Type": JSON_CONTENT_TYPE,
        "Connect-Protocol-Version": CONNECT_PROTOCOL_VERSION,
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw await parseError(response);
    return rec(await response.json());
  }

  return {
    async listSessions(query: PageQuery): Promise<PagedResult<SessionSummary>> {
      const res = await post(CONNECT_PATHS.listSessions, {
        pageSize: query.page_size ?? DEFAULT_PAGE_SIZE,
        pageToken: query.page_token ?? "",
        filter: query.filter ?? "",
        orderBy: query.order_by ?? "",
      });
      return {
        items: recArr(res.sessions).map(normSession),
        page_info: normPageInfo(res.pageInfo ?? res.page_info),
      };
    },
    async getSession(id: string): Promise<SessionDetailResponse> {
      return normSessionDetail(await post(CONNECT_PATHS.getSession, { id }));
    },
  };
}
