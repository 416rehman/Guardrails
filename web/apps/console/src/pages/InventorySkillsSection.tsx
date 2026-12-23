// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useMemo, useState } from "react";
import {
  api,
  ARTIFACT_KIND_VALUES,
  ARTIFACT_SCOPE_VALUES,
  enumProtoValue,
} from "@grdr/api";
import {
  presentArtifactKind,
  presentArtifactScope,
} from "@grdr/i18n";
import { EntityLink, type EntityTarget, Quoted } from "@grdr/kit";
import {
  Badge,
  Button,
  Card,
  GrdrIcon,
  GrdrSelect,
  Heading,
  HStack,
  StatusInline,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";
import { CursorPagerBar, formatRangeLabel } from "../components/PagerBar";
import { aipQuote, useServerPage } from "../components/useServerPage";
import {
  detailText,
  totalText,
  useInventorySummary,
} from "../components/useInventorySummary";
import type { ConsoleSearchParams } from "../searchSchema";
import {
  SIGNAL_ALL,
  SIGNAL_CLEAN,
  SIGNAL_FLAGGED,
  signalClause,
} from "./inventorySignals";

function signalOptions(selected: string) {
  const options = [
    { value: SIGNAL_ALL, label: "Signals: All" },
    { value: SIGNAL_FLAGGED, label: "Flagged only" },
    { value: SIGNAL_CLEAN, label: "Clean only" },
  ];
  if (
    selected !== SIGNAL_ALL &&
    selected !== SIGNAL_FLAGGED &&
    selected !== SIGNAL_CLEAN &&
    signalClause(selected) !== null
  ) {
    options.push({ value: selected, label: selected });
  }
  return options;
}

export function SkillsAndRulesView({
  globalQuery,
  urlSearch,
  onUpdateSearch,
  onSelectDevice,
  onOpenEntity,
}: {
  globalQuery: string;
  urlSearch?: ConsoleSearchParams;
  onUpdateSearch?: (patch: Partial<ConsoleSearchParams>) => void;
  onSelectDevice: (deviceId: string) => void;
  onOpenEntity?: (target: EntityTarget) => void;
}) {
  const [fallbackQuery, setFallbackQuery] = useState("");
  const [fallbackKind, setFallbackKind] = useState("all");
  const [fallbackScope, setFallbackScope] = useState("all");
  const [fallbackSignal, setFallbackSignal] = useState(SIGNAL_ALL);

  const localQuery = urlSearch?.q ?? fallbackQuery;
  const kindFilter = urlSearch?.kind ?? fallbackKind;
  const scopeFilter = urlSearch?.scope ?? fallbackScope;
  const signalFilter = urlSearch?.signal ?? fallbackSignal;

  const setLocalQuery = (q: string) => {
    setFallbackQuery(q);
    onUpdateSearch?.({
      q: q.trim() ? q : undefined,
      pageToken: undefined,
      page: undefined,
    });
  };
  const setKindFilter = (kind: string) => {
    setFallbackKind(kind);
    onUpdateSearch?.({
      kind: kind === "all" ? undefined : kind,
      pageToken: undefined,
      page: undefined,
    });
  };
  const setScopeFilter = (scope: string) => {
    setFallbackScope(scope);
    onUpdateSearch?.({
      scope: scope === "all" ? undefined : scope,
      pageToken: undefined,
      page: undefined,
    });
  };
  const setSignalFilter = (signal: string) => {
    setFallbackSignal(signal);
    onUpdateSearch?.({
      signal: signal === SIGNAL_ALL ? undefined : signal,
      pageToken: undefined,
      page: undefined,
    });
  };

  const summary = useInventorySummary();

  const combinedQuery = `${globalQuery} ${localQuery}`.trim().toLowerCase();
  const aipFilter = useMemo(() => {
    const clauses: string[] = [];
    if (combinedQuery) {
      clauses.push(
        `(name:${aipQuote(combinedQuery)} OR source_agent:${aipQuote(combinedQuery)} OR device_name:${aipQuote(combinedQuery)})`,
      );
    }
    if (kindFilter !== "all") {
      clauses.push(`kind = ${aipQuote(enumProtoValue(ARTIFACT_KIND_VALUES, kindFilter))}`);
    }
    if (scopeFilter !== "all") {
      clauses.push(`scope = ${aipQuote(enumProtoValue(ARTIFACT_SCOPE_VALUES, scopeFilter))}`);
    }
    const signal = signalClause(signalFilter);
    if (signal) clauses.push(signal);
    return clauses.join(" AND ");
  }, [combinedQuery, kindFilter, scopeFilter, signalFilter]);

  const artifactPage = useServerPage(
    api.listArtifactsPage,
    aipFilter,
    "detected_at desc",
    25,
    0,
    onUpdateSearch
      ? {
          resource: "artifactsPage",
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
      : { resource: "artifactsPage" },
  );
  const startIdx = artifactPage.pageIndex * artifactPage.pageSize;
  const pagedArtifacts = artifactPage.items;
  const totalArtifactsCount = artifactPage.pageInfo.total_size_estimate || pagedArtifacts.length;
  const hasFilters =
    Boolean(localQuery.trim()) ||
    kindFilter !== "all" ||
    scopeFilter !== "all" ||
    signalFilter !== SIGNAL_ALL;

  return (
    <VStack gap={4}>
      <div className="fleet-strip-3" aria-label="Skills and rules summary">
        <div className="fleet-card">
          <Text size="sm" color="secondary">Discovered artifacts</Text>
          <strong style={{ fontSize: 22 }} className="tabular">{totalText(summary, (t) => t.artifact_count)}</strong>
          <Text size="sm" color="secondary">Skills, standing rules, commands, and plugins</Text>
        </div>
        <div className="fleet-card">
          <Text size="sm" color="secondary">Risk signals</Text>
          <strong style={{ fontSize: 22 }} className="tabular">
            {totalText(summary, (t) => t.artifact_flagged_count)}
          </strong>
          <Text size="sm" color="secondary" className="tabular">
            {detailText(summary, (t) => `${t.artifact_count - t.artifact_flagged_count} clean artifacts`)}
          </Text>
        </div>
        <div className="fleet-card">
          <Text size="sm" color="secondary">Digest pinned</Text>
          <strong style={{ fontSize: 22 }} className="tabular">
            {totalText(summary, (t) => t.artifact_pinned_count)}
          </strong>
          <Text size="sm" color="secondary" className="tabular">
            {detailText(summary, (t) => `${t.artifact_count - t.artifact_pinned_count} unpinned`)}
          </Text>
        </div>
      </div>

      <div className="facet-bar">
        <HStack gap={2} align="center" style={{ flexWrap: "wrap", flex: 1 }}>
          <div style={{ minWidth: 220, flex: "1 1 220px", maxWidth: 320 }}>
            <TextInput
              label="Search skills and rules"
              isLabelHidden
              size="sm"
              placeholder="Filter by artifact name, path, or agent..."
              startIcon={<GrdrIcon name="search" size={13} color="var(--ink-muted)" />}
              value={localQuery}
              onChange={(val) => setLocalQuery(val)}
              width="100%"
            />
          </div>
          <GrdrSelect
            label="Filter by kind"
            isLabelHidden
            size="sm"
            variant="secondary"
            value={kindFilter}
            options={[
              { value: "all", label: "Kind: All" },
              { value: "skill", label: "Skill" },
              { value: "rule", label: "Rule" },
              { value: "plugin", label: "Plugin" },
              { value: "command", label: "Command" },
              { value: "subagent", label: "Subagent" },
            ]}
            onChange={(val) => setKindFilter(val)}
          />
          <GrdrSelect
            label="Filter by scope"
            isLabelHidden
            size="sm"
            variant="secondary"
            value={scopeFilter}
            options={[
              { value: "all", label: "Scope: All" },
              { value: "user", label: "User" },
              { value: "workspace", label: "Workspace" },
              { value: "managed", label: "Managed" },
            ]}
            onChange={(val) => setScopeFilter(val)}
          />
          <GrdrSelect
            label="Filter by risk signal"
            isLabelHidden
            size="sm"
            variant="secondary"
            value={signalFilter}
            options={signalOptions(signalFilter)}
            onChange={(val) => setSignalFilter(val)}
          />
          {hasFilters && (
            <Button
              size="sm"
              variant="ghost"
              label="Reset filters"
              onClick={() => {
                setFallbackQuery("");
                setFallbackKind("all");
                setFallbackScope("all");
                setFallbackSignal(SIGNAL_ALL);
                onUpdateSearch?.({
                  q: undefined,
                  kind: undefined,
                  scope: undefined,
                  signal: undefined,
                  pageToken: undefined,
                  page: undefined,
                });
              }}
            />
          )}
        </HStack>
      </div>

      <Card padding={3}>
        <VStack gap={3}>
          <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
            <HStack gap={2} align="center">
              <GrdrIcon name="file-code" size={16} />
              <Heading level={2}>{`Skills, rules & plugins (${totalArtifactsCount})`}</Heading>
            </HStack>
            <Text size="sm" color="secondary" className="tabular">
              {formatRangeLabel(startIdx, Math.max(pagedArtifacts.length, 1), totalArtifactsCount)}
            </Text>
          </HStack>

          {pagedArtifacts.length === 0 && !artifactPage.loading ? (
            <Text color="secondary">
              No skills, standing rules, commands, or subagents match the active filters.
            </Text>
          ) : (
            <div className="table-wrap">
              <table className="responsive-table">
                <thead>
                  <tr>
                    <th>Artifact</th>
                    <th>Kind</th>
                    <th>Scope</th>
                    <th>Agent & device</th>
                    <th>Digest</th>
                    <th>Usage</th>
                    <th>Signals</th>
                  </tr>
                </thead>
                <tbody>
                  {pagedArtifacts.map((artifact) => (
                    <tr key={artifact.id}>
                      <td data-label="Artifact">
                        <VStack gap={1}>
                          <EntityLink kind="artifact" id={artifact.id} label={artifact.name} compact onSelect={onOpenEntity} />
                          <Quoted text={artifact.path} />
                        </VStack>
                      </td>
                      <td data-label="Kind"><Badge variant="neutral" label={presentArtifactKind(artifact.kind)} /></td>
                      <td data-label="Scope"><Text size="sm">{presentArtifactScope(artifact.scope)}</Text></td>
                      <td data-label="Agent & device">
                        <HStack gap={1} align="center" style={{ flexWrap: "wrap", columnGap: 6 }}>
                          <EntityLink kind="agent" label={artifact.source_agent} compact onSelect={onOpenEntity} />
                          <EntityLink
                            kind="device"
                            id={artifact.device_id}
                            label={artifact.device_name}
                            compact
                            onSelect={() => onSelectDevice(artifact.device_id)}
                          />
                        </HStack>
                      </td>
                      <td data-label="Digest" className="nowrap-cell"><Quoted text={artifact.content_digest.slice(0, 8)} /></td>
                      <td data-label="Usage" className="tabular">{artifact.usage_count}</td>
                      <td data-label="Signals">
                        {artifact.risk_signals.length === 0 ? (
                          <StatusInline
                            tone="allow"
                            icon={<GrdrIcon name="check-circle" size={12} />}
                            label={artifact.pinned ? "Pinned" : "Clean"}
                          />
                        ) : (
                          <HStack gap={1} style={{ flexWrap: "wrap" }}>
                            {artifact.risk_signals.map((signal) => (
                              <Badge
                                key={signal.rule_id}
                                variant={
                                  signal.severity === "high" || signal.severity === "critical"
                                    ? "error"
                                    : "warning"
                                }
                                icon={<GrdrIcon name="alert-triangle" size={11} />}
                                label={signal.message}
                              />
                            ))}
                          </HStack>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <CursorPagerBar
            pageIndex={artifactPage.pageIndex}
            pageSize={artifactPage.pageSize}
            itemCount={pagedArtifacts.length}
            pageInfo={artifactPage.pageInfo}
            label="Skills and rules pagination"
            onNext={artifactPage.goNext}
            onPrev={artifactPage.goPrev}
            onPageSizeChange={artifactPage.setPageSize}
          />
        </VStack>
      </Card>
    </VStack>
  );
}
