// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { configure, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  CONNECT_PATHS,
  fetchBffSession,
  fetchLiveEventsUrl,
  fetchOperatorLiveEventsUrl,
  getApiToken,
  setApiToken,
  setPendingCsrfToken,
} from "@grdr/api";
import { CONSOLE_ROUTES } from "@grdr/i18n";
import { App } from "@grdr/console";
import { OperatorApp } from "@grdr/operator";
import { RELEASE_CHANNEL_OPTIONS } from "../apps/operator/src/operatorFormat";

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function installSurfacesMock(opts?: {
  bffUnauthenticated?: boolean;
  authMethods?: { oidc: boolean; saml: boolean; bootstrap_available: boolean; passkey_login: boolean };
  emptyHome?: boolean;
  failApplyConfig?: boolean;
}) {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const rawUrl = typeof input === "string" ? input : input.toString();
    const path = rawUrl.split("?")[0];
    if (new Headers(init?.headers).get("x-grdr-confirm-preview") === "true") {
      return jsonResp({
        nonce: `mock-nonce-${path}`,
        confirm_class: "consequence",
        method: path,
        request_digest: "sha256:mock",
        summary: `Preview ${path}`,
        expires_in_secs: 300,
      });
    }

    if (path === "/bff/session") {
      if (opts?.bffUnauthenticated) {
        return jsonResp({ code: "unauthenticated", message: "Sign in required" }, 401);
      }
      return jsonResp({
        account: { id: "operator", tenant: "org-default", roles: ["platform-operator"] },
        sign_in_method: "passkey",
        csrf_token: "test-csrf-token",
        expires_at: 2_000_000_000,
        idle_expires_at: 2_000_000_000,
      });
    }
    if (path === "/bff/auth-methods") {
      return jsonResp(
        opts?.authMethods ?? {
          oidc: true,
          saml: false,
          bootstrap_available: false,
          passkey_login: true,
        },
      );
    }
    if (path === "/auth/webauthn/credentials") {
      return jsonResp([
        { id: "cred-1", label: "Primary laptop passkey", created_at: 1_700_000_000, removable: false },
      ]);
    }
    if (path === CONNECT_PATHS.applyConfigRevision && opts?.failApplyConfig) {
      return jsonResp({ code: "permission_denied", message: "Passkey confirmation expired" }, 403);
    }

    if (path === CONNECT_PATHS.getHealth || path === CONNECT_PATHS.getDeploymentHealth) {
      const health = { status: "ok", version: "0.2.0", storage_mode: { kind: "memory" }, timestamp: "2026-11-24T00:00:00Z" };
      return jsonResp(path === CONNECT_PATHS.getDeploymentHealth ? { health } : health);
    }
    if (path === CONNECT_PATHS.getOverview) {
      return jsonResp({
        server_status: "ok",
        total_devices: opts?.emptyHome ? 0 : 1,
        online_devices: opts?.emptyHome ? 0 : 1,
        total_agents: opts?.emptyHome ? 0 : 1,
        total_mcp_servers: 0,
        active_sessions: opts?.emptyHome ? 0 : 1,
        pending_approvals: opts?.emptyHome ? 0 : 1,
        open_findings: 0,
        open_incidents: 0,
        kill_switch: { state: "inactive" },
        tiles: [],
        setup_steps: [{ id: "scan", label: "Scan", done: true, detail: "Ready", action: "" }],
      });
    }
    if (path === CONNECT_PATHS.listUsers) return jsonResp({ users: [], pageInfo: { totalSizeEstimate: 0 } });
    if (path === CONNECT_PATHS.getPrivacyConfig) return jsonResp({ config: { identity_mode: "named", user_risk_scoring: true } });
    if (path === CONNECT_PATHS.listDevices) {
      if (opts?.emptyHome) {
        return jsonResp({ devices: [], pageInfo: { totalSizeEstimate: 0 } });
      }
      return jsonResp({
        devices: [
          {
            id: "dev-1",
            hostname: "dev-macbook",
            os: "macos",
            arch: "aarch64",
            install_profile: "protected",
            daemon_version: "0.2.0",
            online: true,
            hook_effective: true,
            agents: [
              {
                id: "ag-1",
                name: "Claude Code",
                kind: "cli",
                config_path: "~/.claude.json",
                hook_installed: true,
                mcp_count: 0,
                assurance: { visibility: "full", control: "boundary", on_failure: "deny", tamper: "protected" },
                assurance_level: "AL3",
                sponsor: null,
                detected_at: "2026-11-24T00:00:00Z",
              },
            ],
            mcp_servers: [],
            artifacts: [],
            last_seen: "2026-11-24T00:00:00Z",
          },
        ],
        pageInfo: { totalSizeEstimate: 1 },
      });
    }
    if (path === CONNECT_PATHS.listSessions) return jsonResp({ sessions: [], pageInfo: { totalSizeEstimate: 0 } });
    if (path === CONNECT_PATHS.listPacks) return jsonResp({ packs: [] });
    if (path === CONNECT_PATHS.listApprovals) {
      if (opts?.emptyHome) {
        return jsonResp({ approvals: [], pageInfo: { totalSizeEstimate: 0 } });
      }
      return jsonResp({
        approvals: [
          {
            id: "apr-1",
            receipt_id: "rcpt-1",
            session_id: "sess-1",
            device_id: "dev-1",
            device_name: "dev-macbook",
            agent_name: "Claude Code",
            action_class: "file.read",
            target: "~/.ssh/id_rsa",
            rule_id: "essentials.cred-store.read",
            rule_title: "Guard credential stores",
            required_grade: "G1",
            reason: "Requires explicit approval.",
            requested_at: "2026-11-24T00:00:00Z",
            state: { status: "pending" },
          },
        ],
        pageInfo: { totalSizeEstimate: 1 },
      });
    }
    if (path === CONNECT_PATHS.listFindings) return jsonResp({ findings: [], pageInfo: { totalSizeEstimate: 0 } });
    if (path === CONNECT_PATHS.listIncidents) return jsonResp({ incidents: [], pageInfo: { totalSizeEstimate: 0 } });
    if (path === CONNECT_PATHS.getKillSwitch) return jsonResp({ killSwitch: { state: "inactive" } });
    if (path === CONNECT_PATHS.listKeys || path === CONNECT_PATHS.listDeploymentKeys) return jsonResp({ keys: [] });
    if (path === CONNECT_PATHS.listAuditEvents) return jsonResp({ entries: [], pageInfo: { totalSizeEstimate: 0 } });
    if (path === CONNECT_PATHS.issueLiveTicket) return jsonResp({ ticket: "test-live-ticket" });

    if (path === CONNECT_PATHS.explainReceipt) {
      return jsonResp({
        explanation: {
          reference: "apr-1",
          receipt_id: "rcpt-1",
          attempt_id: "att-1",
          heading: "Guardrails ADR asked before running this",
          verdict: "step_up",
          status_code: "GRDR-DEC-STEPUP",
          component: "Guardrails ADR",
          action_class: "file.read",
          rule_id: "essentials.cred-store.read",
          rule_title: "Guard credential stores",
          pack_id: "pack-essentials",
          agent_name: "Claude Code",
          device_id: "dev-1",
          device_name: "dev-macbook",
          session_id: "sess-1",
          target_quoted: "~/.ssh/id_rsa",
          reason: "Credential reads require one-time sign-off.",
          agent_told: "Guardrails ADR held this file.read [GRDR-DEC-STEPUP; ref apr-1].",
          timestamp: "2026-11-24T00:00:00Z",
          key_id: "key-local-1",
          signature_status: "verified",
          primary_action_label: "Review approval",
          primary_action_route: "/respond",
          approval_id: "apr-1",
          approver_label: "You",
        },
      });
    }
    if (path === CONNECT_PATHS.listReviewQueue) {
      return jsonResp({
        worth_a_look_count: 1,
        routine_count: 0,
        noise_count: 0,
        clusters: [
          {
            id: "rev-01",
            bucket: "worth_a_look",
            score: 88,
            rule_id: "essentials.cred-store.read",
            rule_title: "Guard credential stores",
            observable_digest: "deadbeef",
            agent_name: "Claude Code",
            device_id: "dev-1",
            device_name: "dev-macbook",
            session_id: "sess-1",
            receipt_ref: "rcpt-1",
            occurrence_count: 2,
            latest_timestamp: "2026-11-24T00:00:00Z",
            target_preview: "~/.ssh/id_rsa",
            current_mode: "watch",
            suggested_mode: "ask",
            risk_label: "High risk",
            status: "open",
            reason: "Repeated key reads in session",
            note: "",
          },
        ],
      });
    }
    if (path === CONNECT_PATHS.getComplianceWorkspace) {
      return jsonResp({
        frameworks: [{ framework_id: "nist-800-53", display_title: "NIST 800-53 Rev 5", total_controls: 10, addressed_controls: 8, coverage_percent: 80 }],
        evidence_items: [{ id: "ev-1", capability: "receipt.signing", statement: "Ed25519 signing enabled", result: "met", responsibility: "provider", control_refs: ["AU-9"], sample_ids: ["rcpt-1"], period_end: "2026-11-24", signature_status: "verified" }],
        retention: {
          organisation: "org-default",
          privacy_profile: "standard",
          presets: ["default"],
          content_days: 30,
          activity_days: 184,
          decision_days: 396,
          audit_days: 396,
          hot_days: 30,
          backup_days_max: 35,
          legal_basis: ["legitimate-interest"],
          conflict_note: "",
          capture_level: "metadata-only",
        },
        config_options: {
          install_profiles: [
            { value: "protected", label: "Protected" },
            { value: "user", label: "User" },
          ],
          capture_levels: [
            { value: "metadata-only", label: "Metadata only (strict)" },
            { value: "metadata-and-signals", label: "Metadata + anomaly signals" },
          ],
          operator_capture_levels: [
            { value: "metadata-only", label: "Metadata only" },
            { value: "metadata-and-signals", label: "Metadata and signals" },
            { value: "content-grant-only", label: "Content grant only" },
          ],
          privacy_profiles: [
            { value: "standard", label: "Standard" },
            { value: "works-council", label: "Works council" },
          ],
          retention_presets: [
            { value: "default", label: "Default baseline (396d decision)" },
            { value: "eu-ai-act-deployer", label: "EU AI Act Art. 26(6) (184d activity)" },
            { value: "pci-dss-4", label: "PCI DSS 4.0 (365d audit)" },
            { value: "hipaa", label: "HIPAA Security Rule" },
            { value: "nydfs-500", label: "NYDFS 23 NYCRR 500" },
            { value: "colorado-adm", label: "Colorado AI Act" },
            { value: "sox-itgc", label: "SOX ITGC" },
          ],
          release_channels: [
            { value: "stable", label: "Stable" },
            { value: "canary", label: "Canary" },
            { value: "airgap", label: "Air-gapped" },
          ],
          residency_zones: [
            { value: "eu-central", label: "EU Central" },
            { value: "us-east", label: "US East" },
            { value: "uk-london", label: "UK London" },
            { value: "on-prem-airgap", label: "Self-hosted isolated" },
          ],
          deployment_key_profiles: [
            { value: "standard", label: "Standard" },
            { value: "enforced", label: "Enforced boundary" },
            { value: "watch", label: "Watch baseline" },
          ],
        },
        setting_sources: [
          { key: "privacy.profile", value: "standard", source: "distribution" },
          { key: "retention.preset", value: "default", source: "shipped" },
          { key: "capture.level", value: "metadata-only", source: "install" },
        ],
        legal_holds: [],
        subject_requests: [],
        connectors: [{ id: "ciso-assistant", name: "CISO Assistant", kind: "grc", stability: "beta", circuit_state: "closed", queued_items: 0, delivered_items: 1, capture_ceiling: "metadata-only", assurance_label: "Signed", last_delivery_at: null, summary: "Connected" }],
        reid_requests: [],
        disclosures: [],
        disclosure_metrics: { quarter: "2026-Q4", total_reidentifications: 0, total_holds: 0, total_erasures: 0, total_exports: 1 },
        first_run: {
          selected_profile: "protected",
          confirmed: false,
          step_up_enabled: true,
          steps: [{ id: "s1", label: "Scan endpoints", detail: "Found Claude Code", done: true, action: "" }],
        },
      });
    }
    if (path === CONNECT_PATHS.getProviderWorkspace) {
      return jsonResp({
        acting_as_org_id: null,
        acting_as_org_name: null,
        acting_as_reason: null,
        orgs: [{ org_id: "org-acme", name: "Acme Corp", org_set: "global-enterprise", ring: "ring-1-early", devices_count: 14, open_findings: 2, pending_approvals: 1, coverage_pct: 92, floor_version: "1.2.0", delegated_overrides: 0, status: "healthy" }],
        rings: [{ ring: "ring-1-early", org_count: 3, target_version: "1.3.0", health_state: "healthy", soak_hours: 48 }],
      });
    }
    if (path === CONNECT_PATHS.getOperatorState) {
      return jsonResp({
        runtime_config: { revision_id: "rev-0001", version: 1, capture_level: "metadata-only", privacy_profile: "standard", retention_preset: "default", hot_days: 30, activity_days: 184, decision_days: 396, audit_days: 396, otlp_enabled: false, release_channel: "stable", summary: "Baseline config" },
        revisions: [
          { revision_id: "rev-0001", version: 1, state: "applied", author: "system", summary: "Baseline config", created_at: "2026-11-24T00:00:00Z", applied_at: "2026-11-24T00:00:00Z", diff_lines: [], config: { revision_id: "rev-0001", version: 1, capture_level: "metadata-only", privacy_profile: "standard", retention_preset: "default", hot_days: 30, activity_days: 184, decision_days: 396, audit_days: 396, otlp_enabled: false, release_channel: "stable", summary: "Baseline config" } },
          { revision_id: "rev-0002", version: 2, state: "draft", author: "operator", summary: "Widen telemetry", created_at: "2026-11-24T01:00:00Z", applied_at: null, diff_lines: [{ field: "capture_level", previous: "metadata-only", next: "metadata-and-signals" }], config: { revision_id: "rev-0002", version: 2, capture_level: "metadata-and-signals", privacy_profile: "standard", retention_preset: "default", hot_days: 30, activity_days: 184, decision_days: 396, audit_days: 396, otlp_enabled: false, release_channel: "stable", summary: "Widen telemetry" } },
        ],
        preflight_matrix: [{ component: "grdr-server", current_version: "1.2.0", target_version: "1.3.0", supported_range: "^1.2", status: "compatible", agreed_capabilities: ["oscal-1.2.3"], warnings: [], remediation: "" }],
        target_version: "1.3.0",
        overall_compatible: true,
        targets: [{ id: "tgt-ledger", name: "Local SQLite Ledger", tier: 0, kind: "sqlite", status: "healthy", circuit_state: "closed", failure_count: 0, latency_ms: 2, detail: "WAL nominal", last_checked_at: "2026-11-24T00:00:00Z" }],
        drills: [{ drill_id: "drl-01", kind: "backup", status: "passed", snapshot_digest: "abc123def456", record_count: 42, verified_tables: 6, duration_ms: 14, executed_at: "2026-11-24T00:00:00Z", actor: "system", note: "Baseline drill" }],
        default_residency_zone: "uk-london",
        config_options: {
          install_profiles: [{ value: "protected", label: "Protected" }],
          capture_levels: [{ value: "metadata-only", label: "Metadata only (strict)" }],
          operator_capture_levels: [
            { value: "metadata-only", label: "Metadata only" },
            { value: "metadata-and-signals", label: "Metadata and signals" },
          ],
          privacy_profiles: [
            { value: "standard", label: "Standard" },
            { value: "works-council", label: "Works council" },
          ],
          retention_presets: [
            { value: "default", label: "Default" },
            { value: "hipaa", label: "HIPAA Server Label" },
          ],
          release_channels: [
            { value: "stable", label: "Stable" },
            { value: "canary", label: "Canary" },
          ],
          residency_zones: [
            { value: "eu-central", label: "EU Central" },
            { value: "uk-london", label: "UK London" },
          ],
          deployment_key_profiles: [{ value: "standard", label: "Standard" }],
        },
        setting_sources: [
          { key: "privacy.profile", value: "standard", source: "shipped" },
          { key: "install.default_residency_zone", value: "uk-london", source: "organisation" },
        ],
      });
    }
    return jsonResp({ code: "not_found", message: `Unmocked RPC ${path}` }, 404);
  });
}

describe("Milestone 15b Web Console & Operator Surfaces", () => {
  beforeEach(() => {
    configure({ asyncUtilTimeout: 4_000 });
    vi.restoreAllMocks();
    class MockEventSource {
      addEventListener() {}
      removeEventListener() {}
      close() {}
    }
    vi.stubGlobal("EventSource", MockEventSource);
    Object.defineProperty(window, "matchMedia", {
      writable: true,
      value: () => ({
        matches: false,
        media: "",
        onchange: null,
        addListener: () => {},
        removeListener: () => {},
        addEventListener: () => {},
        removeEventListener: () => {},
        dispatchEvent: () => false,
      }),
    });
  });

  afterEach(() => {
    setApiToken("");
    setPendingCsrfToken(undefined);
    vi.restoreAllMocks();
  });

  it("opens WhyCardDrawer from Home waiting approval and navigates Review/Compliance/Settings/Provider", async () => {
    window.history.replaceState(null, "", "/");
    installSurfacesMock();
    const { unmount } = render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Guard credential stores")).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "Review" }));
    fireEvent.click(screen.getByRole("button", { name: "Why?" }));
    await waitFor(() => {
      expect(screen.getByText("What the agent was told (max 600 chars)")).toBeTruthy();
      expect(screen.getAllByText(/GRDR-DEC-STEPUP/).length).toBeGreaterThan(0);
    });
    unmount();

    for (const [routeId, expectedText] of [
      ["setup", "First run setup"],
      ["respond.review_queue", "Review queue"],
      ["settings.frameworks", "Compliance & integrations"],
      ["settings.privacy", "Settings, privacy & disclosure"],
      ["workbench", "Provider workbench"],
    ] as const) {
      window.history.replaceState(null, "", CONSOLE_ROUTES[routeId].path);
      const r = render(<App />);
      await waitFor(() => {
        expect(screen.getByRole("heading", { name: expectedText })).toBeTruthy();
      });
      r.unmount();
    }
  }, 15_000);

  it("renders Operator Plane Upgrades, Settings runtime revisions, and Backups for a bearer credential", async () => {
    setApiToken("operator-test-token");
    window.history.replaceState(null, "", "/upgrades");
    installSurfacesMock();
    const { unmount } = render(<OperatorApp />);
    await waitFor(() => {
      expect(screen.getByText("Upgrade compatibility preflight")).toBeTruthy();
      expect(screen.queryByText("Runtime configuration revisions")).toBeNull();
    });
    unmount();

    window.history.replaceState(null, "", "/settings");
    const settings = render(<OperatorApp />);
    await waitFor(() => {
      expect(screen.getByText("Runtime configuration revisions")).toBeTruthy();
    });
    expect(RELEASE_CHANNEL_OPTIONS.map((o) => o.value)).toEqual([
      "nightly",
      "canary",
      "beta",
      "stable",
      "lts",
      "airgap",
    ]);
    settings.unmount();

    window.history.replaceState(null, "", "/backups");
    const backups = render(<OperatorApp />);
    await waitFor(() => {
      expect(screen.getByText("Delivery targets and circuit breakers")).toBeTruthy();
      expect(screen.getByText("Signed backup and restore drills")).toBeTruthy();
    });
    backups.unmount();
    setApiToken("");
  });

  it("manages runtime revisions in Settings and shows bearer notice in Upgrades in a browser session", async () => {
    setApiToken("");
    window.history.replaceState(null, "", "/settings");
    installSurfacesMock({ failApplyConfig: true });
    const { unmount } = render(<OperatorApp />);

    expect(await screen.findByText("Runtime configuration revisions")).toBeTruthy();
    expect(screen.queryByLabelText("Rollback reason (when reverting)")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Rollback to previous" }));
    expect(await screen.findByText("Confirm configuration restore")).toBeTruthy();
    expect(screen.getByLabelText("Rollback reason")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

    fireEvent.click(screen.getByRole("button", { name: "Apply" }));
    expect(await screen.findByText("Confirm apply revision")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Verify with passkey" }));
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Retry passkey verification" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    unmount();

    window.history.replaceState(null, "", "/upgrades");
    const upgrades = render(<OperatorApp />);
    expect(await screen.findByText("Release preflight requires a dedicated operator credential")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Open runtime settings" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Backups" })).toBeNull();
    upgrades.unmount();

    window.history.replaceState(null, "", "/keys");
    const keysView = render(<OperatorApp />);
    expect(await screen.findByText("Operator passkeys")).toBeTruthy();
    expect(screen.getByText("Primary laptop passkey")).toBeTruthy();
    expect(screen.queryByLabelText("Step-up authorization token")).toBeNull();
    keysView.unmount();
  });

  it("renders OperatorSignInGate without protected navigation when BFF session is unauthenticated", async () => {
    setApiToken("");
    window.history.replaceState(null, "", "/");
    installSurfacesMock({
      bffUnauthenticated: true,
      authMethods: { oidc: true, saml: true, bootstrap_available: true, passkey_login: false },
    });
    render(<OperatorApp />);

    expect(await screen.findByRole("heading", { name: "Register the first operator" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Sign in with OIDC" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Sign in with SAML" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Settings" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Upgrades" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Trust keys" })).toBeNull();
  });

  it("renders Getting Started empty state on Console Home when no endpoints are enrolled", async () => {
    window.history.replaceState(null, "", "/");
    installSurfacesMock({ emptyHome: true });
    render(<App />);

    expect(await screen.findByRole("heading", { name: "Ready to protect your first endpoint" })).toBeTruthy();
    expect(within(screen.getByRole("main")).getByRole("button", { name: "Add devices" })).toBeTruthy();
  });

  it("keeps bearer tokens in memory without writing to Web Storage", () => {
    window.sessionStorage.clear();
    window.localStorage.clear();
    setApiToken("  operator-in-memory-token  ");

    expect(getApiToken()).toBe("operator-in-memory-token");
    expect(window.sessionStorage.length).toBe(0);
    expect(window.localStorage.length).toBe(0);

    setApiToken("");
    expect(getApiToken()).toBe("");
  });

  it("selects /bff/live for BFF sessions and IssueLiveTicket otherwise", async () => {
    setApiToken("");
    installSurfacesMock();
    expect(await fetchLiveEventsUrl()).toBe("/bff/live");

    vi.restoreAllMocks();
    installSurfacesMock({ bffUnauthenticated: true });
    expect(await fetchLiveEventsUrl()).toBe("/bff/live");

    vi.restoreAllMocks();
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const path = (typeof input === "string" ? input : input.toString()).split("?")[0];
      if (path === "/bff/session") {
        return new Response("<html></html>", {
          status: 200,
          headers: { "Content-Type": "text/html" },
        });
      }
      if (path === CONNECT_PATHS.issueLiveTicket) {
        return jsonResp({ ticket: "proxy-live-ticket" });
      }
      return jsonResp({}, 404);
    });
    expect(await fetchLiveEventsUrl()).toBe(`${CONNECT_PATHS.liveEvents}?ticket=proxy-live-ticket`);
    expect(fetchSpy.mock.calls.map((c) => String(c[0]).split("?")[0])).toEqual([
      "/bff/session",
      CONNECT_PATHS.issueLiveTicket,
    ]);
  });

  it("selects /bff/live for Operator BFF sessions and IssueLiveTicket otherwise", async () => {
    setApiToken("");
    installSurfacesMock();
    expect(await fetchOperatorLiveEventsUrl()).toBe("/bff/live");

    vi.restoreAllMocks();
    installSurfacesMock({ bffUnauthenticated: true });
    expect(await fetchOperatorLiveEventsUrl()).toBe("/bff/live");

    vi.restoreAllMocks();
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const path = (typeof input === "string" ? input : input.toString()).split("?")[0];
      if (path === "/bff/session") {
        return new Response("<html></html>", {
          status: 200,
          headers: { "Content-Type": "text/html" },
        });
      }
      if (path === CONNECT_PATHS.issueOperatorLiveTicket) {
        return jsonResp({ ticket: "operator-live-ticket" });
      }
      return jsonResp({}, 404);
    });
    expect(await fetchOperatorLiveEventsUrl()).toBe(
      `${CONNECT_PATHS.operatorLiveEvents}?ticket=operator-live-ticket`,
    );
    expect(fetchSpy.mock.calls.map((c) => String(c[0]).split("?")[0])).toEqual([
      "/bff/session",
      CONNECT_PATHS.issueOperatorLiveTicket,
    ]);
  });

  it("aborts /bff/session probes cleanly without falling through to IssueLiveTicket", async () => {
    setApiToken("");
    const controller = new AbortController();
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      if (init?.signal?.aborted) {
        throw new DOMException("Aborted", "AbortError");
      }
      return new Response("<html></html>", {
        status: 200,
        headers: { "Content-Type": "text/html" },
      });
    });

    controller.abort();
    await expect(fetchLiveEventsUrl(controller.signal)).rejects.toThrow();
    await expect(fetchBffSession(controller.signal)).rejects.toThrow();
    expect(
      fetchSpy.mock.calls.some((c) => String(c[0]).includes(CONNECT_PATHS.issueLiveTicket)),
    ).toBe(false);
  });

  it("renders setting source layers and server-supplied option catalogues in Settings and Operator", async () => {
    setApiToken("");
    window.history.replaceState(null, "", CONSOLE_ROUTES["settings.privacy"].path);
    installSurfacesMock();
    const privacyView = render(<App />);
    await waitFor(() => {
      expect(screen.getByText("Source: distribution")).toBeTruthy();
      expect(screen.getByText("Source: shipped")).toBeTruthy();
      expect(screen.getByText("Source: install")).toBeTruthy();
    });
    privacyView.unmount();

    setApiToken("operator-test-token");
    window.history.replaceState(null, "", "/settings");
    const opSettings = render(<OperatorApp />);
    await waitFor(() => {
      expect(screen.getByText("HIPAA Server Label")).toBeTruthy();
    });
    opSettings.unmount();

    window.history.replaceState(null, "", "/organisations");
    const opOrgs = render(<OperatorApp />);
    await waitFor(() => {
      expect(screen.getByText("Provision organization manifest")).toBeTruthy();
      expect(screen.getByText(/uk-london/)).toBeTruthy();
    });
    opOrgs.unmount();
    setApiToken("");
  });
});
