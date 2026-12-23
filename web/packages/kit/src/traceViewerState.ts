// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useEffect, useMemo, useState } from "react";
import type { TraceListState } from "./TraceSessionList";
import type { TraceDetail, TracePage, TraceSource } from "./traceTypes";

const SESSION_ORDER = "last_activity desc";

export type TraceDetailState =
  | { kind: "none" }
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; detail: TraceDetail };

type Fetched<T> = { kind: "loading" } | { kind: "error"; message: string } | { kind: "done"; value: T };

export function quoteFilterValue(value: string): string {
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/** The server filter that matches a session by id, agent, host or user. */
export function sessionFilter(query: string): string {
  const text = query.trim().toLowerCase();
  if (!text) return "";
  const q = quoteFilterValue(text);
  return `(id:${q} OR agent_name:${q} OR device_name:${q} OR user_id:${q})`;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function useFetched<T>(load: (() => Promise<T>) | null, deps: readonly unknown[]): Fetched<T> | null {
  const [result, setResult] = useState<Fetched<T> | null>(null);
  useEffect(() => {
    if (!load) {
      setResult(null);
      return;
    }
    let live = true;
    setResult({ kind: "loading" });
    load().then(
      (value) => live && setResult({ kind: "done", value }),
      (error: unknown) => live && setResult({ kind: "error", message: errorMessage(error) }),
    );
    return () => {
      live = false;
    };
  }, deps);
  return result;
}

export interface TraceViewerModel {
  list: TraceListState;
  filter: string;
  setFilter: (filter: string) => void;
  selectedId: string | null;
  select: (id: string) => void;
  next: () => void;
  previous: () => void;
  detail: TraceDetailState;
}

/** Loads one page of sessions at a time, and the selected session in full. */
export function useTraceViewer(source: TraceSource, pageSize: number): TraceViewerModel {
  const [filter, setFilterText] = useState("");
  const [tokens, setTokens] = useState<string[]>([""]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const serverFilter = useMemo(() => sessionFilter(filter), [filter]);
  const pageToken = tokens[tokens.length - 1] ?? "";

  const page = useFetched<TracePage>(
    () => source.listSessions({ page_size: pageSize, page_token: pageToken, filter: serverFilter, order_by: SESSION_ORDER }),
    [source, pageSize, pageToken, serverFilter],
  );
  const firstId = page?.kind === "done" ? (page.value.items[0]?.id ?? null) : null;
  const activeId = selectedId ?? firstId;
  const detailFetch = useFetched<TraceDetail>(
    activeId ? () => source.getSession(activeId) : null,
    [source, activeId],
  );

  const list: TraceListState =
    page === null || page.kind === "loading"
      ? { kind: "loading" }
      : page.kind === "error"
        ? page
        : {
            kind: "ready",
            sessions: page.value.items,
            totalSize: page.value.page_info.total_size_estimate,
            hasPrevious: tokens.length > 1,
            hasNext: page.value.page_info.next_page_token !== "",
          };
  const detail: TraceDetailState =
    detailFetch === null
      ? { kind: "none" }
      : detailFetch.kind === "done"
        ? { kind: "ready", detail: detailFetch.value }
        : detailFetch;

  return {
    list,
    filter,
    setFilter: (next) => {
      setFilterText(next);
      setTokens([""]);
    },
    selectedId: activeId,
    select: setSelectedId,
    next: () => {
      if (page?.kind === "done" && page.value.page_info.next_page_token) {
        const token = page.value.page_info.next_page_token;
        setTokens((prev) => [...prev, token]);
      }
    },
    previous: () => setTokens((prev) => (prev.length > 1 ? prev.slice(0, -1) : prev)),
    detail,
  };
}
