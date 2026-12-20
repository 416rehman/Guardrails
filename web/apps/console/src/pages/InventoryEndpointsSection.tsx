// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useMemo, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api, type Device, type DeviceLifecycle, type DiscoveredAgent, type InventorySummary } from "@grdr/api";
import { pluralize, type ConsoleRouteId } from "@grdr/i18n";
import { EntityLink, OsLabel } from "@grdr/kit";
import {
  Button,
  Card,
  CheckboxInput,
  type FleetHexCell,
  GrdrCoverageRing,
  GrdrFleetHexMap,
  GrdrIcon,
  GrdrSelect,
  HarnessIcon,
  Heading,
  HStack,
  StatusInline,
  Text,
  UiSdkSegmentedControl,
  VStack,
} from "@grdr/ui";
import { CursorPagerBar, formatRangeLabel } from "../components/PagerBar";
import { CONSOLE_SCOPE } from "../queries";
import { DeviceRetireDialog } from "./DeviceRetireDialog";
import { aipQuote, useServerPage } from "../components/useServerPage";
import {
  detailText,
  type InventorySummaryState,
  totalText,
  useInventorySummary,
} from "../components/useInventorySummary";
import type { ConsoleSearchParams } from "../searchSchema";
import { EnrolmentRulesSection } from "./EnrolmentRulesSection";

type InventoryView = "hexmap" | "table";
type LifecycleView = "current" | DeviceLifecycle | "all";

const LIFECYCLE_FILTERS: Record<LifecycleView, string> = {
  current: "lifecycle != retired",
  pending: "lifecycle = pending",
  active: "lifecycle = active",
  stale: "lifecycle = stale",
  retired: "lifecycle = retired",
  all: "",
};

const LIFECYCLE_OPTIONS: Array<{ value: LifecycleView; label: string }> = [
  { value: "current", label: "Status: Not retired" },
  { value: "active", label: "Active" },
  { value: "pending", label: "Waiting for approval" },
  { value: "stale", label: "Stale" },
  { value: "retired", label: "Retired" },
  { value: "all", label: "All statuses" },
];

const LIFECYCLE_STATUS: Record<
  DeviceLifecycle,
  { tone: "allow" | "ask" | "neutral"; label: string }
> = {
  active: { tone: "allow", label: "Active" },
  pending: { tone: "ask", label: "Waiting for approval" },
  stale: { tone: "ask", label: "Stale" },
  retired: { tone: "neutral", label: "Retired" },
};

const PROTECTION_SEGMENTS = [
  { color: "var(--tone-allow)", count: (t: InventorySummary) => t.agent_sandboxed_count },
  { color: "var(--tone-ask)", count: (t: InventorySummary) => t.agent_hook_count },
  { color: "var(--ink-muted)", count: (t: InventorySummary) => t.agent_discovery_only_count },
];

function agentMatches(agent: DiscoveredAgent, term: string): boolean {
  return agent.name.toLowerCase().includes(term) || agent.kind.toLowerCase().includes(term);
}

function onlinePct(state: InventorySummaryState): number {
  if (state.kind !== "ready" || state.summary.device_count === 0) return 0;
  return Math.round((state.summary.online_device_count / state.summary.device_count) * 100);
}

function ProtectionBar({ summary }: { summary: InventorySummaryState }) {
  const counts = summary.kind === "ready" ? summary.summary : null;
  const total = counts ? Math.max(1, counts.agent_count) : 1;
  return (
    <div className="kpi-bar" style={{ height: 4, marginTop: 2 }} aria-hidden="true">
      {counts &&
        PROTECTION_SEGMENTS.map((segment) => (
          <div
            key={segment.color}
            style={{ width: `${(segment.count(counts) / total) * 100}%`, background: segment.color }}
          />
        ))}
    </div>
  );
}

export function InventoryEndpointsSection({
  devices,
  searchQuery,
  urlSearch,
  onUpdateSearch,
  agentFilter,
  selectedDeviceId,
  onAgentFilterChange,
  onSelectDevice,
  onNavigatePage,
}: {
  devices: Device[];
  searchQuery: string;
  urlSearch?: ConsoleSearchParams;
  onUpdateSearch?: (patch: Partial<ConsoleSearchParams>) => void;
  agentFilter: string;
  selectedDeviceId: string | null;
  onAgentFilterChange: (next: string) => void;
  onSelectDevice: (deviceId: string | null) => void;
  onNavigatePage: (next: ConsoleRouteId) => void;
}) {
  const [fallbackView, setFallbackView] = useState<InventoryView>("hexmap");
  const [fallbackOs, setFallbackOs] = useState<string>("all");
  const [fallbackOutliers, setFallbackOutliers] = useState(false);
  const [lifecycleView, setLifecycleView] = useState<LifecycleView>("current");
  const [retireIds, setRetireIds] = useState<string[]>([]);
  const [checkedIds, setCheckedIds] = useState<ReadonlySet<string>>(new Set());
  const queryClient = useQueryClient();

  const viewMode: InventoryView =
    urlSearch?.view === "table" || urlSearch?.view === "hexmap" ? urlSearch.view : fallbackView;
  const osFilter = urlSearch?.os ?? fallbackOs;
  const outliersOnly = urlSearch?.outliers ?? fallbackOutliers;

  const setViewMode = (next: InventoryView) => {
    setFallbackView(next);
    onUpdateSearch?.({ view: next === "hexmap" ? undefined : next });
  };
  const setOsFilter = (next: string) => {
    setFallbackOs(next);
    onUpdateSearch?.({
      os: next === "all" ? undefined : next,
      pageToken: undefined,
      page: undefined,
    });
  };
  const toggleOutliers = () => {
    const next = !outliersOnly;
    setFallbackOutliers(next);
    onUpdateSearch?.({
      outliers: next ? true : undefined,
      pageToken: undefined,
      page: undefined,
    });
  };

  const query = searchQuery.trim().toLowerCase();
  const aipFilter = useMemo(() => {
    const clauses: string[] = [];
    const lifecycleClause = LIFECYCLE_FILTERS[lifecycleView];
    if (lifecycleClause) clauses.push(lifecycleClause);
    if (osFilter !== "all") clauses.push(`os:${aipQuote(osFilter)}`);
    if (outliersOnly) clauses.push("(online = false OR hook_effective = false)");
    if (query) clauses.push(`(hostname:${aipQuote(query)} OR os:${aipQuote(query)})`);
    return clauses.join(" AND ");
  }, [lifecycleView, osFilter, outliersOnly, query]);

  const devicePage = useServerPage(
    api.listDevicesPage,
    aipFilter,
    "hostname asc",
    25,
    0,
    onUpdateSearch
      ? {
          resource: "devicesPage",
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
      : { resource: "devicesPage" },
  );

  function changeLifecycleView(next: LifecycleView) {
    setLifecycleView(next);
    setCheckedIds(new Set());
    onUpdateSearch?.({ pageToken: undefined, page: undefined });
  }

  function toggleChecked(deviceId: string, on: boolean) {
    setCheckedIds((prev) => {
      const next = new Set(prev);
      if (on) next.add(deviceId);
      else next.delete(deviceId);
      return next;
    });
  }

  function afterRetire() {
    setRetireIds([]);
    setCheckedIds(new Set());
    void queryClient.invalidateQueries({ queryKey: [CONSOLE_SCOPE] });
  }

  const summary = useInventorySummary();

  const filteredDevices = useMemo(
    () =>
      devices.filter((d) => {
        const matchesQuery =
          !query ||
          d.hostname.toLowerCase().includes(query) ||
          d.os.toLowerCase().includes(query) ||
          d.agents.some((a) => agentMatches(a, query));
        const matchesOs = osFilter === "all" || d.os.toLowerCase().includes(osFilter);
        const matchesAgent =
          agentFilter === "all" || d.agents.some((a) => agentMatches(a, agentFilter));
        const hasOutlier = !d.online || !d.hook_effective || d.mcp_servers.some((m) => !m.pinned);
        return matchesQuery && matchesOs && matchesAgent && (!outliersOnly || hasOutlier);
      }),
    [devices, query, osFilter, agentFilter, outliersOnly],
  );

  const agentKinds = summary.kind === "ready" ? summary.summary.agent_kinds : [];

  const pagedDevices =
    devicePage.items.length > 0 || devicePage.pageInfo.total_size_estimate > 0
      ? devicePage.items
      : filteredDevices;
  const totalDevicesCount = Math.max(devicePage.pageInfo.total_size_estimate, pagedDevices.length);
  const startIdx = devicePage.pageIndex * devicePage.pageSize;

  const hexCells = useMemo<FleetHexCell[]>(() => {
    const cols = 12;
    return filteredDevices.map((dev, idx) => {
      const fullBoundary =
        dev.agents.length > 0 &&
        dev.agents.every(
          (a) => a.hook_installed && (a.assurance_level === "AL2" || a.assurance_level === "AL3" || a.assurance_level === "AL4"),
        );
      const status: FleetHexCell["status"] = !dev.online ? "blind" : dev.hook_effective && fullBoundary ? "boundary" : "partial";
      return {
        key: dev.id,
        col: idx % cols,
        row: Math.floor(idx / cols),
        deviceId: dev.id,
        status,
        label: `${dev.hostname} · ${pluralize(dev.agents.length, "agent")}`,
      };
    });
  }, [filteredDevices]);

  return (
    <>
      <div className="fleet-strip" aria-label="Fleet telemetry distribution">
        <div className="fleet-card">
          <HStack gap={2} align="center">
            <GrdrCoverageRing valuePct={onlinePct(summary)} size={56} tone="allow" compact />
            <VStack gap={0}>
              <Text size="sm" color="secondary">Active endpoints</Text>
              <strong style={{ fontSize: 20, whiteSpace: "nowrap" }} className="tabular">
                {totalText(summary, (t) => `${t.online_device_count} online`)}
              </strong>
              <Text size="sm" color="secondary" className="tabular">
                {detailText(summary, (t) => `${t.device_count - t.online_device_count} dormant`)}
              </Text>
            </VStack>
          </HStack>
        </div>

        <div className="fleet-card">
          <HStack justify="between" align="center">
            <Text size="sm" color="secondary">Agent types</Text>
            {agentFilter !== "all" && (
              <Button size="sm" variant="ghost" label="Reset" onClick={() => onAgentFilterChange("all")} />
            )}
          </HStack>
          <strong style={{ fontSize: 22 }} className="tabular">
            {totalText(summary, (t) => t.agent_kinds.length)}
          </strong>
          <HStack gap={2} align="center" style={{ flexWrap: "wrap" }}>
            {agentKinds.slice(0, 3).map(({ kind: name, count }) => {
              const isSelected = agentFilter === name.toLowerCase();
              return (
                <button
                  key={name}
                  type="button"
                  title={`Filter by ${name} (${count})`}
                  onClick={() => onAgentFilterChange(isSelected ? "all" : name.toLowerCase())}
                  style={{
                    border: "none",
                    background: "transparent",
                    padding: 0,
                    cursor: "pointer",
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 4,
                    fontSize: 12,
                    fontWeight: isSelected ? 600 : 500,
                    color: isSelected ? "var(--accent-primary)" : "var(--ink-secondary)",
                  }}
                >
                  <HarnessIcon name={name} size={12} />
                  <span>{`${name} (${count})`}</span>
                </button>
              );
            })}
          </HStack>
        </div>

        <div className="fleet-card">
          <Text size="sm" color="secondary">Protection breakdown</Text>
          <strong style={{ fontSize: 18 }} className="tabular">
            {totalText(
              summary,
              (t) =>
                `${t.agent_sandboxed_count} Sandboxed · ${t.agent_hook_count} Hook · ${t.agent_discovery_only_count} Discovery only`,
            )}
          </strong>
          <ProtectionBar summary={summary} />
          <HStack gap={3} align="center" style={{ marginTop: 2 }}>
            <StatusInline tone="allow" dot label="Sandboxed" />
            <StatusInline tone="ask" dot label="Hook" />
            <StatusInline tone="neutral" dot label="Discovery only" />
          </HStack>
        </div>

        <div className="fleet-card">
          <HStack justify="between" align="center">
            <Text size="sm" color="secondary">Discovered MCP servers</Text>
            <Button size="sm" variant="ghost" label="View all" onClick={() => onNavigatePage("inventory.mcp_servers")} />
          </HStack>
          <strong style={{ fontSize: 22 }} className="tabular">
            {totalText(summary, (t) => t.mcp_server_count)}
          </strong>
          <Text size="sm" color="secondary" className="tabular">
            {detailText(
              summary,
              (t) => `${t.mcp_pinned_count} pinned · ${t.mcp_server_count - t.mcp_pinned_count} unpinned`,
            )}
          </Text>
        </div>
      </div>

      <div className="facet-bar">
        <HStack gap={2} align="center" style={{ flexWrap: "wrap" }}>
          <GrdrIcon name="sliders-horizontal" size={14} color="var(--ink-muted)" />
          <GrdrSelect
            label="Filter by OS"
            isLabelHidden
            size="sm"
            variant="secondary"
            value={osFilter}
            options={[
              { value: "all", label: "OS: All platforms" },
              { value: "macos", label: "macOS" },
              { value: "linux", label: "Linux" },
              { value: "windows", label: "Windows" },
            ]}
            onChange={(val) => setOsFilter(val)}
          />
          <GrdrSelect
            label="Filter by status"
            isLabelHidden
            size="sm"
            variant="secondary"
            value={lifecycleView}
            options={LIFECYCLE_OPTIONS}
            onChange={(val) => changeLifecycleView(val as LifecycleView)}
          />
          <GrdrSelect
            label="Filter by agent type"
            isLabelHidden
            size="sm"
            variant="secondary"
            value={agentFilter}
            options={[
              { value: "all", label: "Agent type: All" },
              ...agentKinds.map(({ kind }) => ({ value: kind.toLowerCase(), label: kind })),
            ]}
            onChange={(val) => onAgentFilterChange(val)}
          />
          <Button
            size="sm"
            variant={outliersOnly ? "primary" : "secondary"}
            icon={<GrdrIcon name="alert-triangle" size={13} />}
            label="Outliers only"
            onClick={toggleOutliers}
          />
        </HStack>

        <UiSdkSegmentedControl<InventoryView>
          ariaLabel="Inventory view mode"
          value={viewMode}
          options={[
            { value: "hexmap", label: "Hex map", icon: <GrdrIcon name="layers" size={13} /> },
            { value: "table", label: "Table", icon: <GrdrIcon name="list" size={13} /> },
          ]}
          onChange={setViewMode}
        />
      </div>

      {viewMode === "hexmap" ? (
        <section className="hex-stage" aria-label="Fleet honeycomb cluster map">
          <HStack justify="between" align="center" style={{ marginBottom: 12, flexWrap: "wrap", gap: 8 }}>
            <VStack gap={0}>
              <Heading level={2}>{filteredDevices.length >= 25 ? "Fleet cohort cluster map" : "Fleet endpoint map"}</Heading>
              <Text size="sm" color="secondary">
                {filteredDevices.length >= 25
                  ? "Grouped by OS, device group, and assurance tier. Click a cluster or outlier host to inspect topology."
                  : "Click an endpoint hexagon to inspect its asset topology graph, agent assurance levels, and MCP pins."}
              </Text>
            </VStack>
            <HStack gap={3} align="center">
              <StatusInline tone="allow" dot label="Sandboxed" />
              <StatusInline tone="ask" dot label="Partly protected" />
              <StatusInline tone="block" dot label="Attention needed" />
            </HStack>
          </HStack>

          <GrdrFleetHexMap
            cells={hexCells}
            selectedDeviceId={selectedDeviceId}
            onSelectDevice={onSelectDevice}
            height={filteredDevices.length <= 6 ? 112 : 204}
          />
        </section>
      ) : null}

      <Card padding={3}>
        <VStack gap={3}>
          <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
            <HStack gap={2} align="center">
              <GrdrIcon name="hard-drive" size={16} />
              <Heading level={2}>{`Enrolled devices (${totalDevicesCount})`}</Heading>
            </HStack>
            <HStack gap={2} align="center">
              {checkedIds.size > 0 && (
                <Button
                  size="sm"
                  variant="destructive"
                  icon={<GrdrIcon name="trash" size={13} />}
                  label={`Retire ${checkedIds.size} selected`}
                  onClick={() => setRetireIds([...checkedIds])}
                />
              )}
              <Text size="sm" color="secondary" className="tabular">
                {formatRangeLabel(startIdx, Math.max(pagedDevices.length, 1), totalDevicesCount)}
              </Text>
            </HStack>
          </HStack>
          <div className="table-wrap">
            <table className="responsive-table">
              <thead>
                <tr>
                  <th aria-label="Select"></th>
                  <th>Hostname</th>
                  <th>Platform</th>
                  <th>Profile</th>
                  <th>Hook status</th>
                  <th>Agents / MCPs</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {pagedDevices.map((device) => (
                  <tr
                    key={device.id}
                    className={`selectable ${selectedDeviceId === device.id ? "selected" : ""}`}
                    onClick={() => onSelectDevice(device.id)}
                  >
                    <td data-label="Select" onClick={(e) => e.stopPropagation()}>
                      {device.lifecycle !== "retired" && (
                        <CheckboxInput
                          label={`Select ${device.hostname}`}
                          isLabelHidden
                          value={checkedIds.has(device.id)}
                          onChange={(on) => toggleChecked(device.id, on)}
                        />
                      )}
                    </td>
                    <td data-label="Hostname">
                      <EntityLink kind="device" id={device.id} label={device.hostname} os={device.os} onSelect={() => onSelectDevice(device.id)} />
                      <div className="mono" style={{ color: "var(--ink-muted)", marginTop: 3 }}>{device.id}</div>
                    </td>
                    <td data-label="Platform"><OsLabel os={device.os} arch={device.arch} size={14} /></td>
                    <td data-label="Profile">
                      <StatusInline
                        tone={device.install_profile === "protected" ? "watch" : "neutral"}
                        icon={<GrdrIcon name={device.install_profile === "protected" ? "shield-check" : "shield-half"} size={13} />}
                        label={device.install_profile === "protected" ? "Protected" : "User mode"}
                      />
                    </td>
                    <td data-label="Hook status">
                      <StatusInline
                        tone={device.hook_effective ? "allow" : "ask"}
                        icon={<GrdrIcon name={device.hook_effective ? "check-circle" : "alert-triangle"} size={13} />}
                        label={device.hook_effective ? "Hook active" : "Discovery only"}
                      />
                    </td>
                    <td data-label="Agents / MCPs" className="tabular">{device.agents.length} / {device.mcp_servers.length}</td>
                    <td data-label="Status">
                      <StatusInline
                        tone={LIFECYCLE_STATUS[device.lifecycle].tone}
                        dot
                        label={LIFECYCLE_STATUS[device.lifecycle].label}
                      />
                    </td>
                    <td data-label="Actions">
                      <HStack gap={2} align="center">
                        <Button
                          size="sm"
                          label="Inspect matrix"
                          icon={<GrdrIcon name="shield-check" size={13} />}
                          onClick={(e) => { e.stopPropagation(); onSelectDevice(device.id); }}
                        />
                        {device.lifecycle !== "retired" && (
                          <Button
                            size="sm"
                            variant="ghost"
                            label="Retire"
                            icon={<GrdrIcon name="trash" size={13} />}
                            onClick={(e) => { e.stopPropagation(); setRetireIds([device.id]); }}
                          />
                        )}
                      </HStack>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <DeviceRetireDialog
            deviceIds={retireIds}
            onClose={() => setRetireIds([])}
            onRetired={afterRetire}
          />
          <CursorPagerBar
            pageIndex={devicePage.pageIndex}
            pageSize={devicePage.pageSize}
            itemCount={pagedDevices.length}
            pageInfo={devicePage.pageInfo}
            label="Enrolled devices pagination"
            onNext={devicePage.goNext}
            onPrev={devicePage.goPrev}
            onPageSizeChange={devicePage.setPageSize}
          />
        </VStack>
      </Card>

      <EnrolmentRulesSection onSelectDevice={onSelectDevice} />
    </>
  );
}
