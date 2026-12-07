// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useEffect, useState } from "react";
import type { Device } from "@grdr/api";
import {
  CONSOLE_ROUTES,
  routePurpose,
  routeTitle,
  type ConsoleRouteId,
} from "@grdr/i18n";
import { DeviceAssuranceDrawer, type EntityTarget } from "@grdr/kit";
import { Button, GrdrIcon, Heading, HStack, Text, VStack } from "@grdr/ui";
import { consoleFlowsOf } from "../consoleRoutes";
import type { ConsoleSearchParams } from "../searchSchema";
import { ConnectSection } from "./ConnectSection";
import { InventoryAgentsSection } from "./InventoryAgentsSection";
import { InventoryEndpointsSection } from "./InventoryEndpointsSection";
import { InventoryMcpAndSkills } from "./InventoryMcpAndSkills";

/** The inventory routes this screen renders. */
export type InventoryPageId = Extract<
  ConsoleRouteId,
  | "inventory.devices"
  | "inventory.agents"
  | "inventory.mcp_servers"
  | "inventory.skills"
  | "inventory.devices.add"
>;

export function InventoryPage({
  devices,
  searchQuery,
  urlSearch,
  onUpdateSearch,
  page,
  onNavigatePage,
  selectedDeviceId,
  onSelectDevice,
  focusedEntity,
  onClearFocus,
  onOpenEntity,
  onRefresh,
}: {
  devices: Device[];
  searchQuery: string;
  urlSearch?: ConsoleSearchParams;
  onUpdateSearch?: (patch: Partial<ConsoleSearchParams>) => void;
  page: InventoryPageId;
  onNavigatePage: (next: ConsoleRouteId) => void;
  selectedDeviceId: string | null;
  onSelectDevice: (deviceId: string | null) => void;
  focusedEntity?: EntityTarget | null;
  onClearFocus?: () => void;
  onOpenEntity?: (target: EntityTarget) => void;
  onRefresh: () => void;
}) {
  const [fallbackAgentFilter, setFallbackAgentFilter] = useState<string>("all");
  const agentFilter = urlSearch?.agent ?? fallbackAgentFilter;

  function setAgentFilter(next: string) {
    setFallbackAgentFilter(next);
    onUpdateSearch?.({
      agent: next === "all" ? undefined : next,
      pageToken: undefined,
      page: undefined,
    });
  }

  useEffect(() => {
    if (!focusedEntity) return;
    if (focusedEntity.kind === "device") {
      const match = devices.find((d) => d.id === focusedEntity.id || d.hostname === focusedEntity.label);
      if (match) {
        onSelectDevice(match.id);
        setFallbackAgentFilter("all");
      }
      onNavigatePage("inventory.devices");
      onClearFocus?.();
    } else if (focusedEntity.kind === "agent") {
      setAgentFilter(focusedEntity.label.toLowerCase());
      onSelectDevice(null);
      onNavigatePage("inventory.agents");
      onClearFocus?.();
    } else if (focusedEntity.kind === "mcp") {
      onSelectDevice(null);
      onNavigatePage("inventory.mcp_servers");
      onClearFocus?.();
    } else if (focusedEntity.kind === "artifact") {
      onSelectDevice(null);
      onNavigatePage("inventory.skills");
      onClearFocus?.();
    }
  }, [focusedEntity, devices, onClearFocus, onNavigatePage, onSelectDevice]);

  const selectedDevice = devices.find((d) => d.id === selectedDeviceId) ?? null;

  return (
    <VStack gap={4}>
      <div className="page-header">
        <div>
          <Heading level={1}>{routeTitle(CONSOLE_ROUTES[page])}</Heading>
          <Text color="secondary">{routePurpose(CONSOLE_ROUTES[page])}</Text>
        </div>
        <HStack gap={2} align="center" style={{ flexWrap: "wrap" }}>
          <Button label="Refresh inventory" icon={<GrdrIcon name="refresh" size={14} />} onClick={onRefresh} />
          {consoleFlowsOf(page).map((flow) => (
            <Button
              key={flow}
              variant="primary"
              label={routeTitle(CONSOLE_ROUTES[flow])}
              icon={<GrdrIcon name="plus" size={14} />}
              onClick={() => onNavigatePage(flow)}
            />
          ))}
        </HStack>
      </div>

      {page === "inventory.devices.add" && <ConnectSection />}

      {page === "inventory.agents" && (
        <InventoryAgentsSection
          devices={devices}
          globalQuery={searchQuery}
          initialAgentFilter={agentFilter}
          urlSearch={urlSearch}
          onUpdateSearch={onUpdateSearch}
          onSelectDevice={(id) => onSelectDevice(id)}
          onOpenEntity={onOpenEntity}
        />
      )}

      {(page === "inventory.mcp_servers" || page === "inventory.skills") && (
        <InventoryMcpAndSkills
          mode={page === "inventory.skills" ? "skills" : "mcps"}
          devices={devices}
          globalQuery={searchQuery}
          urlSearch={urlSearch}
          onUpdateSearch={onUpdateSearch}
          onSelectDevice={(id) => onSelectDevice(id)}
          onOpenEntity={onOpenEntity}
        />
      )}

      {page === "inventory.devices" && (
        <InventoryEndpointsSection
          devices={devices}
          searchQuery={searchQuery}
          urlSearch={urlSearch}
          onUpdateSearch={onUpdateSearch}
          agentFilter={agentFilter}
          selectedDeviceId={selectedDevice?.id ?? null}
          onAgentFilterChange={setAgentFilter}
          onSelectDevice={onSelectDevice}
          onNavigatePage={onNavigatePage}
        />
      )}

      <DeviceAssuranceDrawer
        device={selectedDevice}
        onOpenEntity={onOpenEntity}
        onClose={() => onSelectDevice(null)}
      />
    </VStack>
  );
}
