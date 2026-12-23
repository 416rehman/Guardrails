// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { AgentProtection, DiscoveredAgent } from "@grdr/api";
import { GrdrIcon, StatusInline, Text } from "@grdr/ui";

type Tone = "allow" | "ask" | "neutral";

interface ProtectionView {
  tone: Tone;
  icon: "check-circle" | "alert-triangle" | "shield-off";
  label: string;
  hasFix: boolean;
}

const VIEWS: Record<AgentProtection, ProtectionView> = {
  protected: { tone: "allow", icon: "check-circle", label: "Protected", hasFix: false },
  "needs-repair": { tone: "ask", icon: "alert-triangle", label: "Needs repair", hasFix: true },
  "not-protected": { tone: "ask", icon: "alert-triangle", label: "Not protected", hasFix: true },
  "no-hook-format": { tone: "neutral", icon: "shield-off", label: "No hook format", hasFix: false },
};

export function isProtected(agent: Pick<DiscoveredAgent, "protection">): boolean {
  return agent.protection === "protected";
}

/** The command that installs or repairs the hook of one agent. */
export function hookFixCommand(agent: Pick<DiscoveredAgent, "kind">): string {
  return `grdr hook install --agent ${agent.kind} --apply`;
}

export function AgentProtectionStatus({ agent }: { agent: Pick<DiscoveredAgent, "protection" | "kind"> }) {
  const view = VIEWS[agent.protection];
  return (
    <>
      <StatusInline tone={view.tone} icon={<GrdrIcon name={view.icon} size={13} />} label={view.label} />
      {view.hasFix ? (
        <Text size="sm" color="secondary">
          {hookFixCommand(agent)}
        </Text>
      ) : null}
    </>
  );
}
