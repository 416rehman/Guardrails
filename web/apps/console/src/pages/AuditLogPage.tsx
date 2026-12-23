// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useState } from "react";
import { api, type AuditEntry } from "@grdr/api";
import {
  CONSOLE_ROUTES,
  formatTimestamp,
  routePurpose,
  routeTitle,
  t,
  type ConsoleRouteId,
  type MessageKey,
} from "@grdr/i18n";
import { EntityLink, ViewStateFrame, type EntityKind, type EntityTarget } from "@grdr/kit";
import {
  Badge,
  Banner,
  Button,
  DateInput,
  GrdrIcon,
  GrdrSelect,
  Heading,
  HStack,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";
import { CursorPagerBar } from "../components/PagerBar";
import { useServerPage } from "../components/useServerPage";
import {
  AUDIT_ACTOR_KIND_OPTIONS,
  EMPTY_AUDIT_FILTERS,
  auditFilterExpression,
  auditPeriod,
  hasAuditFilters,
  type AuditFilters,
} from "./auditLogFilters";

const ENTITY_KINDS: ReadonlySet<string> = new Set<EntityKind>([
  "device",
  "agent",
  "session",
  "rule",
  "mcp",
  "user",
  "artifact",
]);

/** Console pages that list the objects an entry targets, for kinds with no page of their own. */
const TARGET_ROUTES: Readonly<Record<string, ConsoleRouteId>> = {
  approval: "respond.approvals",
  finding: "respond.findings",
};

const DEFAULT_PAGE_SIZE = 50;

/** Time stays on one line and every cell starts at the top of its row. */
const CELL_STYLE = { verticalAlign: "top" } as const;
const WHEN_STYLE = { ...CELL_STYLE, whiteSpace: "nowrap" } as const;

type ExportState = { kind: "idle" } | { kind: "running" } | { kind: "failed" };

function TargetCell({
  entry,
  onOpenEntity,
  onNavigateRoute,
}: {
  entry: AuditEntry;
  onOpenEntity: (target: EntityTarget) => void;
  onNavigateRoute: (route: ConsoleRouteId) => void;
}) {
  if (!entry.target) return <Text color="secondary">{t("console.audit.no_target")}</Text>;
  if (ENTITY_KINDS.has(entry.target_kind)) {
    return (
      <EntityLink
        kind={entry.target_kind as EntityKind}
        id={entry.target}
        label={entry.target}
        compact
        onSelect={onOpenEntity}
      />
    );
  }
  const route = TARGET_ROUTES[entry.target_kind];
  if (route) {
    return (
      <Button
        size="sm"
        variant="ghost"
        label={entry.target}
        aria-label={t("console.audit.open_target", {
          target: entry.target,
          page: routeTitle(CONSOLE_ROUTES[route]),
        })}
        onClick={() => onNavigateRoute(route)}
      />
    );
  }
  return <span className="mono">{entry.target}</span>;
}

function ActorCell({ entry }: { entry: AuditEntry }) {
  return (
    <VStack gap={1}>
      <HStack gap={2} align="center" style={{ flexWrap: "wrap" }}>
        <strong className="mono">{entry.actor}</strong>
        <Badge label={t(`console.audit.actor_kind.${entry.actor_kind}` as MessageKey)} />
      </HStack>
      {entry.acting_as && (
        <Text size="sm" color="secondary">
          {t("console.audit.acting_as", { organisation: entry.acting_as })}
        </Text>
      )}
    </VStack>
  );
}

function FilterBar({
  filters,
  onChange,
}: {
  filters: AuditFilters;
  onChange: (next: AuditFilters) => void;
}) {
  const set = (patch: Partial<AuditFilters>) => onChange({ ...filters, ...patch });
  return (
    <div className="facet-bar">
      <HStack gap={2} align="end" style={{ flexWrap: "wrap", flex: "1 1 auto" }}>
        <TextInput
          label={t("console.audit.filter_actor")}
          placeholder={t("console.audit.filter_actor_hint")}
          value={filters.actor}
          onChange={(actor) => set({ actor })}
          width={200}
        />
        <TextInput
          label={t("console.audit.filter_action")}
          placeholder={t("console.audit.filter_action_hint")}
          value={filters.action}
          onChange={(action) => set({ action })}
          width={200}
        />
        <TextInput
          label={t("console.audit.filter_target")}
          placeholder={t("console.audit.filter_target_hint")}
          value={filters.target}
          onChange={(target) => set({ target })}
          width={200}
        />
        <GrdrSelect
          label={t("console.audit.filter_actor_kind")}
          size="sm"
          value={filters.actorKind}
          options={[
            { value: "all", label: t("console.audit.actor_kind.all") },
            ...AUDIT_ACTOR_KIND_OPTIONS.map((kind) => ({
              value: kind,
              label: t(`console.audit.actor_kind.${kind}` as MessageKey),
            })),
          ]}
          onChange={(actorKind) => set({ actorKind: actorKind as AuditFilters["actorKind"] })}
          width={190}
        />
        <DateInput
          label={t("console.audit.filter_from")}
          value={filters.from}
          onChange={(from) => set({ from })}
          max={filters.until}
        />
        <DateInput
          label={t("console.audit.filter_until")}
          value={filters.until}
          onChange={(until) => set({ until })}
          min={filters.from}
        />
        {hasAuditFilters(filters) && (
          <Button
            variant="ghost"
            size="sm"
            label={t("console.audit.clear_filters")}
            onClick={() => onChange(EMPTY_AUDIT_FILTERS)}
          />
        )}
      </HStack>
    </div>
  );
}

export function AuditLogPage({
  onOpenEntity,
  onNavigateRoute,
}: {
  onOpenEntity: (target: EntityTarget) => void;
  onNavigateRoute: (route: ConsoleRouteId) => void;
}) {
  const [filters, setFilters] = useState<AuditFilters>(EMPTY_AUDIT_FILTERS);
  const [exportState, setExportState] = useState<ExportState>({ kind: "idle" });
  const page = useServerPage<AuditEntry>(
    (query) => api.listAuditEventsPage(query),
    auditFilterExpression(filters),
    "timestamp desc",
    DEFAULT_PAGE_SIZE,
    0,
    { resource: "auditLogPage" },
  );

  async function exportPeriod() {
    setExportState({ kind: "running" });
    try {
      await api.exportAuditJsonl(auditPeriod(filters));
      setExportState({ kind: "idle" });
    } catch {
      setExportState({ kind: "failed" });
    }
  }

  const route = CONSOLE_ROUTES["settings.audit_log"];
  const filtered = hasAuditFilters(filters);
  const rows = page.items;
  return (
    <VStack gap={4}>
      <div className="page-header">
        <div>
          <Heading level={1}>{routeTitle(route)}</Heading>
          <Text color="secondary">{routePurpose(route)}</Text>
        </div>
        <Button
          label={t("console.audit.export")}
          icon={<GrdrIcon name="download" size={14} />}
          isDisabled={exportState.kind === "running"}
          onClick={() => void exportPeriod()}
        />
      </div>
      {exportState.kind === "failed" && (
        <Banner status="error" title={t("console.audit.export_failed")} collapsible={false} />
      )}
      <FilterBar filters={filters} onChange={setFilters} />
      {page.error ? (
        <ViewStateFrame
          state="error"
          title={t("console.audit.error")}
          description={page.error}
          actions={<Button label={t("console.audit.retry")} onClick={page.refresh} />}
        />
      ) : rows.length === 0 && !page.loading ? (
        <ViewStateFrame
          state="empty"
          title={filtered ? t("console.audit.empty_no_match") : t("console.audit.empty_nothing_yet")}
          description={filtered ? t("console.audit.empty_no_match_hint") : undefined}
        />
      ) : (
        <div className="table-wrap">
          <table className="responsive-table" aria-label={t("console.audit.table_label")}>
            <thead>
              <tr>
                <th>{t("console.audit.column_when")}</th>
                <th>{t("console.audit.column_who")}</th>
                <th>{t("console.audit.column_action")}</th>
                <th>{t("console.audit.column_target")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((entry) => (
                <tr key={entry.id}>
                  <td
                    data-label={t("console.audit.column_when")}
                    className="tabular"
                    style={WHEN_STYLE}
                  >
                    {formatTimestamp(entry.timestamp)}
                  </td>
                  <td data-label={t("console.audit.column_who")} style={CELL_STYLE}>
                    <ActorCell entry={entry} />
                  </td>
                  <td data-label={t("console.audit.column_action")} style={CELL_STYLE}>
                    <VStack gap={1}>
                      <span className="mono">{entry.kind}</span>
                      <Text size="sm" color="secondary" style={{ overflowWrap: "anywhere" }}>
                        {entry.summary}
                      </Text>
                      {entry.repeat_count > 1 && (
                        <Badge
                          variant="warning"
                          label={t("console.audit.repeat_count", { count: entry.repeat_count })}
                        />
                      )}
                    </VStack>
                  </td>
                  <td data-label={t("console.audit.column_target")} style={CELL_STYLE}>
                    <TargetCell
                      entry={entry}
                      onOpenEntity={onOpenEntity}
                      onNavigateRoute={onNavigateRoute}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <CursorPagerBar
        pageIndex={page.pageIndex}
        pageSize={page.pageSize}
        itemCount={rows.length}
        pageInfo={page.pageInfo}
        label={t("console.audit.pager_label")}
        onNext={page.goNext}
        onPrev={page.goPrev}
        onPageSizeChange={page.setPageSize}
      />
    </VStack>
  );
}
