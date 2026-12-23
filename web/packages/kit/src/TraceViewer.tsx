// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useState } from "react";
import { t } from "@grdr/i18n";
import { HStack, Text, useGrdrLocale, VStack } from "@grdr/ui";
import { EntityLink, type EntityTarget } from "./EntityLink";
import { TraceSessionList } from "./TraceSessionList";
import { TraceWaterfall } from "./TraceWaterfall";
import type { TraceDetail, TraceSource } from "./traceTypes";
import { useTraceViewer } from "./traceViewerState";
import { ViewStateFrame } from "./ViewStateFrame";

const DEFAULT_PAGE_SIZE = 25;

export interface TraceViewerProps {
  source: TraceSource;
  pageSize?: number;
  onOpenEntity?: (target: EntityTarget) => void;
}

function SessionTrace({
  detail,
  onOpenEntity,
}: {
  detail: TraceDetail;
  onOpenEntity?: (target: EntityTarget) => void;
}) {
  const [activeTurn, setActiveTurn] = useState<number | null>(null);
  const [attemptId, setAttemptId] = useState<string | null>(null);
  const { locale } = useGrdrLocale();
  return (
    <VStack gap={3}>
      <HStack gap={1} align="center">
        <EntityLink kind="agent" label={detail.session.agent_name} onSelect={onOpenEntity} />
        <Text size="sm" color="secondary">
          {t("kit.trace.on_device", undefined, locale)}
        </Text>
        <EntityLink
          kind="device"
          id={detail.session.device_id}
          label={detail.session.device_name}
          onSelect={onOpenEntity}
        />
      </HStack>
      <TraceWaterfall
        attempts={detail.attempts}
        receipts={detail.receipts}
        turns={detail.turns ?? []}
        activeTurn={activeTurn}
        selectedAttemptId={attemptId}
        onSelectTurn={setActiveTurn}
        onSelectAttempt={setAttemptId}
        onOpenEntity={onOpenEntity}
      />
    </VStack>
  );
}

/** Sessions of a Guardrails organisation and the trace of the selected one, from any page. */
export function TraceViewer({ source, pageSize = DEFAULT_PAGE_SIZE, onOpenEntity }: TraceViewerProps) {
  const model = useTraceViewer(source, pageSize);
  const { locale } = useGrdrLocale();
  const { detail } = model;
  return (
    <HStack gap={4} align="start" style={{ flexWrap: "wrap" }}>
      <div style={{ flex: "1 1 20rem", minWidth: 0 }}>
        <TraceSessionList
          state={model.list}
          filter={model.filter}
          onFilterChange={model.setFilter}
          selectedId={model.selectedId}
          onSelect={model.select}
          pager={{ kind: "buttons", onPrevious: model.previous, onNext: model.next }}
          onOpenEntity={onOpenEntity}
        />
      </div>
      <div style={{ flex: "3 1 28rem", minWidth: 0 }}>
        {detail.kind === "none" && <Text color="secondary">{t("kit.trace.detail_empty", undefined, locale)}</Text>}
        {detail.kind === "loading" && <ViewStateFrame state="loading" title={t("kit.trace.loading", undefined, locale)} />}
        {detail.kind === "error" && (
          <ViewStateFrame state="error" title={t("kit.trace.could_not_load", undefined, locale)} description={detail.message} />
        )}
        {detail.kind === "ready" && <SessionTrace detail={detail.detail} onOpenEntity={onOpenEntity} />}
      </div>
    </HStack>
  );
}
