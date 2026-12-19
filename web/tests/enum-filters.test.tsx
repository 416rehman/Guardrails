// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, waitFor } from "@testing-library/react";
import {
  ACTION_CLASS_VALUES,
  APPROVAL_STATUS_VALUES,
  ARTIFACT_KIND_VALUES,
  ARTIFACT_SCOPE_VALUES,
  ASSURANCE_LEVEL_VALUES,
  ENUM_VALUE_TABLES,
  FINDING_CLASS_VALUES,
  FINDING_LIFECYCLE_VALUES,
  FINDING_SEVERITY_VALUES,
  FILTERABLE_ENUM_FIELDS,
  RISK_TIER_VALUES,
  api,
  enumProtoValue,
  enumWireValue,
  type PagedResult,
} from "@grdr/api";
import { GrdrThemeProvider } from "@grdr/ui";
import { QueryClient, QueryClientProvider } from "../apps/console/src/queries";
import { normApproval, normFinding, normIncident } from "../packages/api/src/normalize-ops";
import { normArtifact, normDevice, normSession, normUser } from "../packages/api/src/normalize";
import { FindingsSection } from "../apps/console/src/pages/FindingsSection";
import { CorrelatedIncidentsSection } from "../apps/console/src/pages/RespondSections";
import { InventoryAgentsSection } from "../apps/console/src/pages/InventoryAgentsSection";
import { SkillsAndRulesView } from "../apps/console/src/pages/InventorySkillsSection";
import { UsersPage } from "../apps/console/src/pages/UsersPage";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function emptyPage<T>(): PagedResult<T> {
  return {
    items: [],
    page_info: {
      next_page_token: "",
      prev_page_token: "",
      total_size_estimate: 0,
      has_more: false,
    },
  };
}

function renderWithProviders(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <GrdrThemeProvider>
      <QueryClientProvider client={qc}>{ui}</QueryClientProvider>
    </GrdrThemeProvider>,
  );
}

describe("generated enum value tables and console filters", () => {
  it("resolves proto and wire enum values identically from generated tables", () => {
    expect(FILTERABLE_ENUM_FIELDS.length).toBeGreaterThanOrEqual(12);
    expect(ENUM_VALUE_TABLES.ApprovalStatus).toBe(APPROVAL_STATUS_VALUES);

    expect(enumWireValue(APPROVAL_STATUS_VALUES, "APPROVAL_STATUS_PENDING", "denied")).toBe("pending");
    expect(enumWireValue(APPROVAL_STATUS_VALUES, "pending", "denied")).toBe("pending");
    expect(enumProtoValue(APPROVAL_STATUS_VALUES, "pending")).toBe("APPROVAL_STATUS_PENDING");
    expect(enumProtoValue(ACTION_CLASS_VALUES, "file.read")).toBe("ACTION_CLASS_FILE_READ");
    expect(enumWireValue(ACTION_CLASS_VALUES, "ACTION_CLASS_FILE_READ", "exec")).toBe("file.read");
    expect(enumWireValue(FINDING_SEVERITY_VALUES, "FINDING_SEVERITY_HIGH", "low")).toBe("high");

    const finding = normFinding({
      id: "f-1",
      findingClass: "FINDING_CLASS_POLICY_VIOLATION",
      severity: "FINDING_SEVERITY_CRITICAL",
      lifecycle: "FINDING_LIFECYCLE_ACKNOWLEDGED",
    });
    expect(finding.class).toBe("policy_violation");
    expect(finding.severity).toBe("critical");
    expect(finding.lifecycle).toBe("acknowledged");

    const approval = normApproval({
      id: "a-1",
      actionClass: "ACTION_CLASS_FILE_READ",
      requiredGrade: "APPROVAL_GRADE_G2",
      status: "APPROVAL_STATUS_EXPIRED",
    });
    expect(approval.action_class).toBe("file.read");
    expect(approval.required_grade).toBe("G2");
    expect(approval.state.status).toBe("expired");

    const incident = normIncident({
      id: "i-1",
      severity: "FINDING_SEVERITY_HIGH",
      lifecycle: "FINDING_LIFECYCLE_CONTAINED",
    });
    expect(incident.severity).toBe("high");
    expect(incident.lifecycle).toBe("contained");

    const device = normDevice({
      id: "d-1",
      installProfile: "INSTALL_PROFILE_PROTECTED",
    });
    expect(device.install_profile).toBe("protected");

    const artifact = normArtifact({
      id: "art-1",
      kind: "ARTIFACT_KIND_SUBAGENT",
      scope: "ARTIFACT_SCOPE_WORKSPACE",
      riskSignals: [
        { ruleId: "has-scripts", severity: "FINDING_SEVERITY_MEDIUM", message: "Runs scripts." },
      ],
    });
    expect(artifact.kind).toBe("subagent");
    expect(artifact.scope).toBe("workspace");
    expect(artifact.risk_signals).toEqual([
      { rule_id: "has-scripts", severity: "medium", message: "Runs scripts." },
    ]);

    const session = normSession({ id: "s-1", assuranceLevel: "ASSURANCE_LEVEL_AL3" });
    expect(session.assurance_level).toBe("AL3");

    const user = normUser({ id: "u-1", riskTier: "RISK_TIER_ELEVATED" });
    expect(user.risk_tier).toBe("elevated");
  });

  it("sends generated enum proto values from console filter controls", async () => {
    const findingsSpy = vi.spyOn(api, "listFindingsPage").mockResolvedValue(emptyPage());
    renderWithProviders(
      <FindingsSection
        devices={[]}
        refreshKey={0}
        onUpdateLifecycle={async () => {}}
        urlSearch={{ findingSeverity: "critical", findingLifecycle: "acknowledged" }}
      />,
    );
    await waitFor(() => expect(findingsSpy).toHaveBeenCalled());
    const findingFilter = findingsSpy.mock.calls.at(-1)?.[0]?.filter ?? "";
    expect(findingFilter).toContain(FINDING_SEVERITY_VALUES.entries[3].protoName);
    expect(findingFilter).toContain(FINDING_LIFECYCLE_VALUES.entries[1].protoName);

    const incidentsSpy = vi.spyOn(api, "listIncidentsPage").mockResolvedValue(emptyPage());
    renderWithProviders(
      <CorrelatedIncidentsSection
        devices={[]}
        refreshKey={0}
        onExportOcsf={async () => {}}
        onExportAuditJsonl={async () => {}}
        urlSearch={{ incidentSeverity: "high" }}
      />,
    );
    await waitFor(() => expect(incidentsSpy).toHaveBeenCalled());
    expect(incidentsSpy.mock.calls.at(-1)?.[0]?.filter ?? "").toContain(
      FINDING_SEVERITY_VALUES.entries[2].protoName,
    );

    const agentsSpy = vi.spyOn(api, "listAgentsPage").mockResolvedValue(emptyPage());
    renderWithProviders(
      <InventoryAgentsSection
        devices={[]}
        globalQuery=""
        onSelectDevice={() => {}}
        urlSearch={{ assurance: "proxy" }}
      />,
    );
    await waitFor(() => expect(agentsSpy).toHaveBeenCalled());
    expect(agentsSpy.mock.calls.at(-1)?.[0]?.filter ?? "").toContain(
      ASSURANCE_LEVEL_VALUES.entries[2].protoName,
    );

    const artifactsSpy = vi.spyOn(api, "listArtifactsPage").mockResolvedValue(emptyPage());
    renderWithProviders(
      <SkillsAndRulesView
        devices={[]}
        globalQuery=""
        onSelectDevice={() => {}}
        urlSearch={{ kind: "rule", scope: "managed" }}
      />,
    );
    await waitFor(() => expect(artifactsSpy).toHaveBeenCalled());
    const artFilter = artifactsSpy.mock.calls.at(-1)?.[0]?.filter ?? "";
    expect(artFilter).toContain(ARTIFACT_KIND_VALUES.entries[1].protoName);
    expect(artFilter).toContain(ARTIFACT_SCOPE_VALUES.entries[2].protoName);
  });

  it("uses generated RiskTier values when filtering directory users", async () => {
    const usersSpy = vi.spyOn(api, "listUsersPage").mockResolvedValue(emptyPage());
    renderWithProviders(
      <UsersPage
        users={[]}
        privacyConfig={{ identity_mode: "named", user_risk_scoring: true }}
        searchQuery=""
        urlSearch={{ tier: "high" }}
        onOpenEntity={() => {}}
        onOpenSessionTurn={() => {}}
        onPrivacyUpdated={() => {}}
      />,
    );
    await waitFor(() => expect(usersSpy).toHaveBeenCalled());
    expect(usersSpy.mock.calls.at(-1)?.[0]?.filter ?? "").toContain(
      RISK_TIER_VALUES.entries[2].protoName,
    );
    expect(FINDING_CLASS_VALUES.entries[1].wireName).toBe("policy_violation");
  });
});
