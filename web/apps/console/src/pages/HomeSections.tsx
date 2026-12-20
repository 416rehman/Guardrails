// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import type { Device, SetupStep } from "@grdr/api";
import { CONSOLE_ROUTES, pluralize, routeTitle, type ConsoleRouteId } from "@grdr/i18n";
import { AssuranceBadge, EntityLink, type EntityTarget, OsLabel } from "@grdr/kit";
import { Badge, Button, EmptyState, GrdrIcon, HStack, ProgressBar, Text, VStack } from "@grdr/ui";
import { SetupChecklist, setupProgress } from "./SetupChecklist";

export function SetupReadinessCard({
  steps,
  onNavigate,
}: {
  steps: SetupStep[];
  onNavigate: (route: ConsoleRouteId) => void;
}) {
  const { done, total, pct } = setupProgress(steps);
  return (
    <div className="ledger-section">
      <div className="ledger-header">
        <h2 className="ledger-title">Setup readiness</h2>
        {total > 0 && (
          <Text size="sm" color="secondary" className="tabular">
            {`${done} of ${total} done`}
          </Text>
        )}
      </div>

      {total === 0 ? (
        <Text size="sm" color="secondary">
          Setup status has not loaded yet.
        </Text>
      ) : (
        <>
          <ProgressBar value={pct} max={100} label="Setup readiness" isLabelHidden />
          <SetupChecklist steps={steps} onNavigate={onNavigate} />
        </>
      )}
    </div>
  );
}

export function EnrolledEndpointsCard({
  devices,
  onNavigate,
  onOpenEntity,
}: {
  devices: Device[];
  onNavigate: (route: ConsoleRouteId) => void;
  onOpenEntity: (target: EntityTarget) => void;
}) {
  return (
    <div className="ledger-section">
      <div className="ledger-header">
        <h2 className="ledger-title">Enrolled endpoints</h2>
        <Button
          size="sm"
          variant="ghost"
          label="Inventory"
          endContent={<GrdrIcon name="arrow-right" size={13} />}
          onClick={() => onNavigate("inventory")}
        />
      </div>

      {devices.length === 0 ? (
        <EmptyState
          title="No endpoints enrolled yet"
          description="Connect your first workstation or push an MDM profile to begin monitoring AI agents."
          icon={<GrdrIcon name="server" size={20} />}
          actions={
            <Button
              size="sm"
              variant="primary"
              label={routeTitle(CONSOLE_ROUTES["inventory.devices.add"])}
              endContent={<GrdrIcon name="arrow-right" size={13} />}
              onClick={() => onNavigate("inventory.devices.add")}
            />
          }
        />
      ) : (
        <div className="checklist">
          {devices.map((device) => (
          <div
            key={device.id}
            className="check-row"
            style={{ alignItems: "flex-start", flexWrap: "wrap", gap: 8 }}
          >
            <VStack gap={1} style={{ flex: "1 1 220px", minWidth: 0 }}>
              <div>
                <EntityLink
                  kind="device"
                  id={device.id}
                  label={device.hostname}
                  os={device.os}
                  onSelect={onOpenEntity}
                />
              </div>
              <div
                style={{
                  display: "flex",
                  flexWrap: "wrap",
                  alignItems: "center",
                  columnGap: 10,
                  rowGap: 2,
                  color: "var(--ink-secondary)",
                  fontSize: 13,
                }}
              >
                <OsLabel os={device.os} arch={device.arch} size={13} />
                <span>{pluralize(device.agents.length, "agent")}</span>
                <span>{pluralize(device.mcp_servers.length, "MCP server")}</span>
              </div>
              <HStack gap={1} style={{ flexWrap: "wrap" }}>
                {device.agents.map((ag) => (
                  <AssuranceBadge
                    key={ag.id}
                    level={ag.assurance_level}
                    control={`${ag.name}: ${ag.assurance.control}`}
                  />
                ))}
              </HStack>
            </VStack>
            <Badge
              variant={device.hook_effective ? "success" : "warning"}
              icon={<GrdrIcon name={device.hook_effective ? "shield-check" : "shield-alert"} size={12} />}
              label={device.hook_effective ? "Hook active" : "User mode"}
            />
          </div>
        ))}
        </div>
      )}
    </div>
  );
}
