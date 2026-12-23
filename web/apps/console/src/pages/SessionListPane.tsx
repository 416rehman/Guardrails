// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useEffect, useMemo, useState } from "react";
import { api, type Device, type SessionSummary } from "@grdr/api";
import {
  type EntityTarget,
  sessionFilter,
  TraceSessionList,
  type TraceListState,
} from "@grdr/kit";
import { CursorPagerBar } from "../components/PagerBar";
import { useServerPage } from "../components/useServerPage";
import type { ConsoleSearchParams } from "../searchSchema";

export function SessionListPane({
  devices,
  searchQuery,
  urlSearch,
  onUpdateSearch,
  selectedId,
  onSelectSession,
  onOpenEntity,
}: {
  devices: Device[];
  searchQuery: string;
  urlSearch?: ConsoleSearchParams;
  onUpdateSearch?: (patch: Partial<ConsoleSearchParams>) => void;
  selectedId: string | null;
  onSelectSession: (id: string) => void;
  onOpenEntity?: (target: EntityTarget) => void;
}) {
  const [fallbackQuery, setFallbackQuery] = useState("");
  const localQuery = urlSearch?.q ?? fallbackQuery;
  const setLocalQuery = (q: string) => {
    setFallbackQuery(q);
    onUpdateSearch?.({
      q: q.trim() ? q : undefined,
      pageToken: undefined,
      page: undefined,
    });
  };

  const aipFilter = useMemo(
    () => sessionFilter(`${searchQuery} ${localQuery}`),
    [searchQuery, localQuery],
  );

  const sessionsPage = useServerPage(
    api.listSessionsPage,
    aipFilter,
    "last_activity desc",
    25,
    0,
    onUpdateSearch
      ? {
          resource: "sessionsPage",
          pageToken: urlSearch?.pageToken ?? "",
          pageIndex: urlSearch?.page ?? 0,
          pageSize: urlSearch?.pageSize ?? 25,
          onPageChange: ({ pageToken, pageIndex }) =>
            onUpdateSearch({
              pageToken: pageToken || undefined,
              page: pageIndex > 0 ? pageIndex : undefined,
            }),
          onPageSizeChange: (nextSize) =>
            onUpdateSearch({
              pageSize: nextSize === 25 ? undefined : nextSize,
              pageToken: undefined,
              page: undefined,
            }),
        }
      : { resource: "sessionsPage" },
  );

  const displayedSessions: SessionSummary[] = sessionsPage.items;
  const totalCount = sessionsPage.pageInfo.total_size_estimate || displayedSessions.length;
  const firstSessionId = displayedSessions[0]?.id ?? null;

  useEffect(() => {
    if (!selectedId && firstSessionId) {
      onSelectSession(firstSessionId);
    }
  }, [firstSessionId, selectedId, onSelectSession]);

  const state: TraceListState = sessionsPage.error
    ? { kind: "error", message: sessionsPage.error }
    : sessionsPage.loading && displayedSessions.length === 0
      ? { kind: "loading" }
      : {
          kind: "ready",
          sessions: displayedSessions,
          totalSize: totalCount,
          hasPrevious: Boolean(sessionsPage.pageInfo.prev_page_token),
          hasNext: Boolean(sessionsPage.pageInfo.next_page_token),
        };

  return (
    <TraceSessionList
      state={state}
      filter={localQuery}
      onFilterChange={setLocalQuery}
      selectedId={selectedId}
      onSelect={onSelectSession}
      pager={{
        kind: "custom",
        footer: (
          <CursorPagerBar
            pageIndex={sessionsPage.pageIndex}
            pageSize={sessionsPage.pageSize}
            itemCount={displayedSessions.length}
            pageInfo={sessionsPage.pageInfo}
            label="Sessions pagination"
            onNext={sessionsPage.goNext}
            onPrev={sessionsPage.goPrev}
            onPageSizeChange={sessionsPage.setPageSize}
          />
        ),
      }}
      devices={devices}
      onOpenEntity={onOpenEntity}
    />
  );
}
