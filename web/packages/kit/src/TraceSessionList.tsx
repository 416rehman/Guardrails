// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ReactNode } from "react";
import { pluralize, t } from "@grdr/i18n";
import {
  Badge,
  Button,
  Card,
  GrdrIcon,
  Heading,
  HStack,
  Text,
  TextInput,
  useGrdrLocale,
  VStack,
} from "@grdr/ui";
import { EntityLink, type EntityTarget } from "./EntityLink";
import { SessionLabelBadge } from "./VerdictBadge";
import type { TraceDevice, TraceSession } from "./traceTypes";
import { ViewStateFrame } from "./ViewStateFrame";

export type TraceListState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | {
      kind: "ready";
      sessions: TraceSession[];
      totalSize: number;
      hasPrevious: boolean;
      hasNext: boolean;
    };

/** The built-in previous and next buttons, or the host's own pager. */
export type TracePager =
  | { kind: "buttons"; onPrevious: () => void; onNext: () => void }
  | { kind: "custom"; footer: ReactNode };

export interface TraceSessionListProps {
  state: TraceListState;
  filter: string;
  onFilterChange: (filter: string) => void;
  selectedId: string | null;
  onSelect: (id: string) => void;
  pager: TracePager;
  devices?: TraceDevice[];
  onOpenEntity?: (target: EntityTarget) => void;
}

function SessionRow({
  session,
  selected,
  devices,
  onSelect,
  onOpenEntity,
}: {
  session: TraceSession;
  selected: boolean;
  devices: TraceDevice[];
  onSelect: (id: string) => void;
  onOpenEntity?: (target: EntityTarget) => void;
}) {
  const { locale } = useGrdrLocale();
  const os = devices.find((d) => d.id === session.device_id || d.hostname === session.device_name)?.os;
  return (
    <Card padding={2}>
      <VStack gap={1}>
        <HStack gap={1} align="center">
          <EntityLink kind="agent" label={session.agent_name} compact onSelect={onOpenEntity} />
          <Text size="sm" color="secondary">
            {t("kit.trace.on_device", undefined, locale)}
          </Text>
          <EntityLink
            kind="device"
            id={session.device_id}
            label={session.device_name}
            os={os}
            compact
            onSelect={onOpenEntity}
          />
        </HStack>
        <HStack gap={2} align="center">
          {session.user_display && (
            <EntityLink
              kind="user"
              id={session.user_id ?? session.user_display}
              label={session.user_display}
              compact
              onSelect={onOpenEntity}
            />
          )}
          <Button
            size="sm"
            variant={selected ? "primary" : "ghost"}
            aria-pressed={selected}
            label={session.id}
            onClick={() => onSelect(session.id)}
          />
          <Text size="sm" color="secondary" hasTabularNumbers>
            {`${pluralize(session.total_actions, "call")} · ${pluralize(session.turn_count ?? 1, "turn")}`}
          </Text>
        </HStack>
        <HStack gap={1}>
          {session.blocked_count > 0 && (
            <Badge
              variant="error"
              icon={<GrdrIcon name="ban" size={11} />}
              label={t("kit.trace.list_denied", { count: session.blocked_count }, locale)}
            />
          )}
          {session.step_up_count > 0 && (
            <Badge
              variant="warning"
              icon={<GrdrIcon name="hand" size={11} />}
              label={t("kit.trace.list_asked", { count: session.step_up_count }, locale)}
            />
          )}
          {(session.labels ?? []).map((label) => (
            <SessionLabelBadge key={label} label={label} />
          ))}
        </HStack>
      </VStack>
    </Card>
  );
}

export function TraceSessionList({
  state,
  filter,
  onFilterChange,
  selectedId,
  onSelect,
  pager,
  devices = [],
  onOpenEntity,
}: TraceSessionListProps) {
  const { locale } = useGrdrLocale();
  return (
    <VStack gap={2}>
      <Heading level={2}>{t("kit.trace.list_title", undefined, locale)}</Heading>
      <TextInput
        label={t("kit.trace.list_search_label", undefined, locale)}
        isLabelHidden
        size="sm"
        placeholder={t("kit.trace.list_search_placeholder", undefined, locale)}
        startIcon={<GrdrIcon name="search" size={13} />}
        value={filter}
        onChange={onFilterChange}
        width="100%"
      />
      {state.kind === "loading" && <ViewStateFrame state="loading" title={t("kit.trace.loading", undefined, locale)} />}
      {state.kind === "error" && (
        <ViewStateFrame state="error" title={t("kit.trace.could_not_load", undefined, locale)} description={state.message} />
      )}
      {state.kind === "ready" && state.sessions.length === 0 && (
        <ViewStateFrame
          state="empty"
          title={t(filter.trim() ? "kit.trace.list_no_match" : "kit.trace.list_empty", undefined, locale)}
        />
      )}
      {state.kind === "ready" && state.sessions.length > 0 && (
        <>
          {state.sessions.map((session) => (
            <SessionRow
              key={session.id}
              session={session}
              selected={selectedId === session.id}
              devices={devices}
              onSelect={onSelect}
              onOpenEntity={onOpenEntity}
            />
          ))}
          {pager.kind === "custom" ? (
            pager.footer
          ) : (
            <HStack gap={2} justify="between" align="center">
              <Button
                size="sm"
                variant="secondary"
                label={t("kit.trace.list_previous", undefined, locale)}
                isDisabled={!state.hasPrevious}
                onClick={pager.onPrevious}
              />
              <Text size="sm" color="secondary" hasTabularNumbers>
                {pluralize(Math.max(state.totalSize, state.sessions.length), "session")}
              </Text>
              <Button
                size="sm"
                variant="secondary"
                label={t("kit.trace.list_next", undefined, locale)}
                isDisabled={!state.hasNext}
                onClick={pager.onNext}
              />
            </HStack>
          )}
        </>
      )}
    </VStack>
  );
}
