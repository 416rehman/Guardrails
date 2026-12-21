// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useMemo, useState } from "react";
import {
  api,
  enumProtoValue,
  FINDING_LIFECYCLE_VALUES,
  FINDING_SEVERITY_VALUES,
  type Device,
  type Finding,
  type FindingLifecycle,
} from "@grdr/api";
import { capitalizeLabel, presentFindingTitle, presentHealthFinding } from "@grdr/i18n";
import { EntityLink, type EntityTarget, Quoted } from "@grdr/kit";
import {
  Banner,
  Button,
  Card,
  GrdrIcon,
  GrdrSelect,
  Heading,
  HStack,
  StatusInline,
  Text,
  VStack,
  useGrdrLocale,
} from "@grdr/ui";
import { CursorPagerBar } from "../components/PagerBar";
import { aipQuote, useServerPage } from "../components/useServerPage";
import type { ConsoleSearchParams } from "../searchSchema";
import { SuppressFindingDialog } from "./SuppressFindingDialog";

function deviceOsFor(devices: Device[], deviceId: string, deviceName: string): string | undefined {
  return devices.find((d) => d.id === deviceId || d.hostname === deviceName)?.os;
}

export function FindingsSection({
  devices,
  refreshKey,
  urlSearch,
  onUpdateSearch,
  onUpdateLifecycle,
  onOpenEntity,
  onOpenSessionTurn,
  onExplainReceipt,
  onSuppressed,
}: {
  devices: Device[];
  refreshKey: number;
  urlSearch?: ConsoleSearchParams;
  onUpdateSearch?: (patch: Partial<ConsoleSearchParams>) => void;
  onUpdateLifecycle: (id: string, lifecycle: FindingLifecycle) => Promise<void>;
  onOpenEntity?: (target: EntityTarget) => void;
  onOpenSessionTurn?: (sessionId: string, turnIndex: number) => void;
  onExplainReceipt?: (reference: string) => void;
  onSuppressed?: () => void;
}) {
  const { locale } = useGrdrLocale();
  const [fallbackSeverity, setFallbackSeverity] = useState("all");
  const [fallbackLifecycle, setFallbackLifecycle] = useState("all");
  const [suppressing, setSuppressing] = useState<Finding | null>(null);

  const severityFilter = urlSearch?.findingSeverity ?? fallbackSeverity;
  const lifecycleFilter = urlSearch?.findingLifecycle ?? fallbackLifecycle;

  const setSeverityFilter = (next: string) => {
    setFallbackSeverity(next);
    onUpdateSearch?.({
      findingSeverity: next === "all" ? undefined : next,
      findingsPageToken: undefined,
      findingsPage: undefined,
    });
  };
  const setLifecycleFilter = (next: string) => {
    setFallbackLifecycle(next);
    onUpdateSearch?.({
      findingLifecycle: next === "all" ? undefined : next,
      findingsPageToken: undefined,
      findingsPage: undefined,
    });
  };

  const aipFilter = useMemo(() => {
    const clauses: string[] = [];
    if (severityFilter !== "all") {
      clauses.push(`severity = ${aipQuote(enumProtoValue(FINDING_SEVERITY_VALUES, severityFilter))}`);
    }
    if (lifecycleFilter !== "all") {
      clauses.push(
        `lifecycle = ${aipQuote(enumProtoValue(FINDING_LIFECYCLE_VALUES, lifecycleFilter))}`,
      );
    }
    return clauses.join(" AND ");
  }, [severityFilter, lifecycleFilter]);

  const findingsPage = useServerPage<Finding>(
    api.listFindingsPage,
    aipFilter,
    "detected_at desc",
    25,
    refreshKey,
    onUpdateSearch
      ? {
          resource: "findingsPage",
          pageToken: urlSearch?.findingsPageToken ?? "",
          pageIndex: urlSearch?.findingsPage ?? 0,
          pageSize: urlSearch?.pageSize ?? 25,
          onPageChange: ({ pageToken, pageIndex }) =>
            onUpdateSearch({
              findingsPageToken: pageToken || undefined,
              findingsPage: pageIndex > 0 ? pageIndex : undefined,
            }),
          onPageSizeChange: (nextSize) =>
            onUpdateSearch({
              pageSize: nextSize === 25 ? undefined : nextSize,
              findingsPageToken: undefined,
              findingsPage: undefined,
            }),
        }
      : { resource: "findingsPage" },
  );
  const findings = findingsPage.items;
  const totalCount = findingsPage.pageInfo.total_size_estimate || findings.length;

  return (
    <Card padding={3}>
      <VStack gap={3}>
        <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 10 }}>
          <Heading level={2}>{`Findings (${totalCount})`}</Heading>
          <HStack gap={2} align="center" style={{ flexWrap: "wrap" }}>
            <GrdrSelect
              label="Finding severity"
              isLabelHidden
              size="sm"
              value={severityFilter}
              options={[
                { value: "all", label: "All severities" },
                { value: "critical", label: "Critical" },
                { value: "high", label: "High" },
                { value: "medium", label: "Medium" },
                { value: "low", label: "Low" },
              ]}
              onChange={setSeverityFilter}
              width={150}
            />
            <GrdrSelect
              label="Finding status"
              isLabelHidden
              size="sm"
              value={lifecycleFilter}
              options={[
                { value: "all", label: "All statuses" },
                { value: "open", label: "Open" },
                { value: "acknowledged", label: "Acknowledged" },
                { value: "contained", label: "Contained" },
                { value: "resolved", label: "Resolved" },
              ]}
              onChange={setLifecycleFilter}
              width={150}
            />
          </HStack>
        </HStack>

        {findingsPage.error && (
          <Banner status="error" title={findingsPage.error} collapsible={false} />
        )}

        {findings.length === 0 ? (
          <Text color="secondary">
            {findingsPage.loading ? "Loading findings..." : "No findings match the active filters."}
          </Text>
        ) : (
          <div className="table-wrap">
            <table className="responsive-table">
              <thead>
                <tr>
                  <th>Finding</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Transition</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => {
                  const health = presentHealthFinding(f, locale);
                  const titleText = health?.title ?? presentFindingTitle(f.title, f.agent_name);
                  return (
                    <tr key={f.id}>
                      <td data-label="Finding">
                        <VStack gap={1}>
                          <strong>{titleText}</strong>
                          <HStack gap={1} align="center" style={{ flexWrap: "wrap", columnGap: 6, rowGap: 2 }}>
                            {!health && (
                              <>
                                <EntityLink kind="agent" label={f.agent_name} compact onSelect={onOpenEntity} />
                                <span style={{ color: "var(--ink-muted)" }}>on</span>
                              </>
                            )}
                            <EntityLink
                              kind="device"
                              id={f.device_id}
                              label={f.device_name}
                              os={deviceOsFor(devices, f.device_id, f.device_name)}
                              compact
                              onSelect={onOpenEntity}
                            />
                            {f.rule_id && (
                              <>
                                <span style={{ color: "var(--ink-muted)" }} aria-hidden="true">·</span>
                                <EntityLink
                                  kind="rule"
                                  id={f.rule_id}
                                  label={f.rule_id}
                                  compact
                                  onSelect={onOpenEntity}
                                />
                              </>
                            )}
                          </HStack>
                          {health && (
                            <>
                              <Text size="sm" color="secondary">{health.reason}</Text>
                              <Text size="sm">{health.fix}</Text>
                            </>
                          )}
                          <Quoted text={f.target} />
                        </VStack>
                      </td>
                      <td data-label="Severity">
                        <StatusInline
                          tone={f.severity === "critical" || f.severity === "high" ? "block" : "ask"}
                          dot
                          label={capitalizeLabel(f.severity)}
                        />
                      </td>
                      <td data-label="Status">
                        <StatusInline
                          tone={f.lifecycle === "resolved" ? "allow" : "neutral"}
                          dot
                          label={capitalizeLabel(f.lifecycle)}
                        />
                      </td>
                      <td data-label="Transition">
                        <HStack gap={1} style={{ flexWrap: "wrap" }}>
                          {!health && onExplainReceipt && (
                            <Button
                              size="sm"
                              variant="ghost"
                              icon={<GrdrIcon name="info" size={12} />}
                              label="Why?"
                              onClick={() => onExplainReceipt(f.id)}
                            />
                          )}
                          {!health && onOpenSessionTurn && (
                            <Button
                              size="sm"
                              variant="ghost"
                              icon={<GrdrIcon name="route" size={12} />}
                              label="Inspect trace"
                              onClick={() => onOpenSessionTurn(f.session_id, 1)}
                            />
                          )}
                          {f.lifecycle === "open" && (
                            <Button
                              size="sm"
                              label="Acknowledge"
                              onClick={() => void onUpdateLifecycle(f.id, "acknowledged")}
                            />
                          )}
                          {f.rule_id && f.lifecycle === "open" && (
                            <Button
                              size="sm"
                              variant="ghost"
                              icon={<GrdrIcon name="circle-off" size={12} />}
                              label="Suppress"
                              onClick={() => setSuppressing(f)}
                            />
                          )}
                          {f.lifecycle !== "resolved" && (
                            <Button
                              size="sm"
                              label="Resolve"
                              icon={<GrdrIcon name="check" size={12} />}
                              onClick={() => void onUpdateLifecycle(f.id, "resolved")}
                            />
                          )}
                        </HStack>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <SuppressFindingDialog
          finding={suppressing}
          onClose={() => setSuppressing(null)}
          onCreated={() => {
            findingsPage.refresh();
            onSuppressed?.();
          }}
        />

        <CursorPagerBar
          pageIndex={findingsPage.pageIndex}
          pageSize={findingsPage.pageSize}
          itemCount={findings.length}
          pageInfo={findingsPage.pageInfo}
          label="Findings pagination"
          onNext={findingsPage.goNext}
          onPrev={findingsPage.goPrev}
          onPageSizeChange={findingsPage.setPageSize}
        />
      </VStack>
    </Card>
  );
}
