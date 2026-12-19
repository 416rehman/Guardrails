// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { afterEach, describe, expect, it, vi } from "vitest";
import { CONNECT_PATHS, api } from "@grdr/api";
import {
  normArtifact,
  normAttempt,
  normPageInfo,
  normSession,
  normTurn,
  normUser,
  num,
  optNum,
} from "../packages/api/src/normalize";
import {
  normBrowserPolicy,
  normConnectConfig,
  normIncident,
  normOverview,
  normReplay,
  normRule,
} from "../packages/api/src/normalize-ops";
import {
  normBackupDrill,
  normOperatorConfig,
  normProviderRing,
  normProviderWorkspace,
  normTargetHealth,
} from "../packages/api/src/normalize-surfaces";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("proto3 JSON uint64/int64 numeric normalization", () => {
  it("accepts finite numbers and canonical decimal integer strings within safe range", () => {
    expect(num(0)).toBe(0);
    expect(num(42)).toBe(42);
    expect(num(-7)).toBe(-7);
    expect(num(3.5)).toBe(3.5);
    expect(num(Number.NaN, 9)).toBe(9);
    expect(num(Number.POSITIVE_INFINITY, 9)).toBe(9);

    expect(num("0")).toBe(0);
    expect(num("12")).toBe(12);
    expect(num("-42")).toBe(-42);
    expect(num(String(Number.MAX_SAFE_INTEGER))).toBe(Number.MAX_SAFE_INTEGER);
    expect(num(String(Number.MIN_SAFE_INTEGER))).toBe(Number.MIN_SAFE_INTEGER);

    expect(num("9007199254740992", 5)).toBe(5);
    expect(num("-9007199254740992", 5)).toBe(5);
    expect(num("18446744073709551615", 5)).toBe(5);

    for (const bad of ["", " ", "-0", "01", "+5", "1e3", "0x10", "1.5", "12px", "abc"]) {
      expect(num(bad, 7)).toBe(7);
    }
    expect(num(null, 7)).toBe(7);
    expect(num(undefined, 7)).toBe(7);
    expect(num({}, 7)).toBe(7);
    expect(num(true, 7)).toBe(7);

    expect(optNum(14)).toBe(14);
    expect(optNum("14")).toBe(14);
    expect(optNum(null)).toBeNull();
    expect(optNum(undefined)).toBeNull();
    expect(optNum("9007199254740992")).toBeNull();
  });

  it("normalizes canonical Buffa uint64/int64 string fields across page, metrics, and role payloads", async () => {
    const pageInfo = normPageInfo({
      nextPageToken: "tok_2",
      prevPageToken: "",
      totalSizeEstimate: "12",
      hasMore: true,
    });
    expect(pageInfo).toEqual({
      next_page_token: "tok_2",
      prev_page_token: "",
      total_size_estimate: 12,
      has_more: true,
    });

    const artifact = normArtifact({
      id: "art_1",
      fileCount: "4",
      totalBytes: "8192",
      usageCount: "19",
    });
    expect(artifact.file_count).toBe(4);
    expect(artifact.total_bytes).toBe(8192);
    expect(artifact.usage_count).toBe(19);

    const session = normSession({
      id: "ses_1",
      turnCount: "7",
      totalActions: "33",
      blockedCount: "2",
      stepUpCount: "1",
      watchHits: "5",
    });
    expect(session.turn_count).toBe(7);
    expect(session.total_actions).toBe(33);
    expect(session.blocked_count).toBe(2);
    expect(session.step_up_count).toBe(1);
    expect(session.watch_hits).toBe(5);

    const attempt = normAttempt({ id: "att_1", durationMs: "150" });
    expect(attempt.duration_ms).toBe(150);

    const turn = normTurn({
      turnIndex: 2,
      spanCount: "6",
      durationMs: "240",
      blockedCount: "1",
      askedCount: "2",
    });
    expect(turn.span_count).toBe(6);
    expect(turn.duration_ms).toBe(240);
    expect(turn.blocked_count).toBe(1);
    expect(turn.asked_count).toBe(2);

    const user = normUser({
      id: "usr_1",
      artifactCount: "3",
      sessionCount: "9",
      blockedCount: "4",
      askedCount: "2",
      watchCount: "11",
      findingCount: "5",
    });
    expect(user.artifact_count).toBe(3);
    expect(user.session_count).toBe(9);
    expect(user.blocked_count).toBe(4);
    expect(user.asked_count).toBe(2);
    expect(user.watch_count).toBe(11);
    expect(user.finding_count).toBe(5);

    const overview = normOverview({
      totalDevices: "8",
      onlineDevices: "6",
      totalAgents: "14",
      totalMcpServers: "3",
      activeSessions: "2",
      pendingApprovals: "1",
      openFindings: "4",
      openIncidents: "1",
    });
    expect(overview.total_devices).toBe(8);
    expect(overview.online_devices).toBe(6);
    expect(overview.total_agents).toBe(14);
    expect(overview.total_mcp_servers).toBe(3);
    expect(overview.active_sessions).toBe(2);
    expect(overview.pending_approvals).toBe(1);
    expect(overview.open_findings).toBe(4);
    expect(overview.open_incidents).toBe(1);

    const rule = normRule({
      id: "r_1",
      hits: "21",
      wouldAskHits: "3",
      wouldBlockHits: "4",
    });
    expect(rule.hits).toBe(21);
    expect(rule.would_ask_hits).toBe(3);
    expect(rule.would_block_hits).toBe(4);

    const incident = normIncident({ id: "inc_1", findingCount: "6" });
    expect(incident.finding_count).toBe(6);

    const replay = normReplay({
      ruleId: "r_1",
      totalScanned: "500",
      matched: "45",
      wouldAsk: "10",
      wouldBlock: "5",
      notMatched: "455",
    });
    expect(replay.total_scanned).toBe(500);
    expect(replay.matched).toBe(45);
    expect(replay.would_ask).toBe(10);
    expect(replay.would_block).toBe(5);
    expect(replay.not_matched).toBe(455);

    const cfg = normConnectConfig({ otlp: { acceptedSpans24h: "4200" } });
    expect(cfg.otlp.accepted_spans_24h).toBe(4200);

    const bp = normBrowserPolicy({ id: "bp_1", events24h: "88", blocked24h: "7" });
    expect(bp.events_24h).toBe(88);
    expect(bp.blocked_24h).toBe(7);

    const ring = normProviderRing({ ring: "canary", orgCount: "4", soakHours: "48" });
    expect(ring.org_count).toBe(4);
    expect(ring.soak_hours).toBe(48);

    const pw = normProviderWorkspace({
      orgs: [{ orgId: "org_1", devicesCount: "15", openFindings: "2", pendingApprovals: "1" }],
    });
    expect(pw.orgs[0]?.devices_count).toBe(15);
    expect(pw.orgs[0]?.open_findings).toBe(2);
    expect(pw.orgs[0]?.pending_approvals).toBe(1);

    const opCfg = normOperatorConfig({ revisionId: "rev_1", version: "9" });
    expect(opCfg.version).toBe(9);
    expect(normTargetHealth({ id: "t_1", failureCount: "2", latencyMs: "18" }).latency_ms).toBe(18);
    expect(normBackupDrill({ drillId: "d_1", recordCount: "300", durationMs: "95" }).record_count).toBe(300);

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === CONNECT_PATHS.listRoles) {
        return new Response(
          JSON.stringify({ roles: [{ id: "custom", name: "Custom", version: "11" }], permissions: [] }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.startsWith(CONNECT_PATHS.listSupportGrants)) {
        return new Response(
          JSON.stringify({
            grants: [{ grantId: "g_1", durationHours: "24", readCount: "3" }],
            activity: [],
            defaultHours: "24",
            maxHours: "72",
            breakGlassHours: "4",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({ grants: [], pendingSupportCount: "2" }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    });

    const rolesRes = await api.listRoles();
    expect(rolesRes.roles[0]?.version).toBe(11);
    const grantsRes = await api.listSupportGrants();
    expect(grantsRes.grants[0]?.duration_hours).toBe(24);
    expect(grantsRes.grants[0]?.read_count).toBe(3);
    expect(grantsRes.max_hours).toBe(72);
    const activeRes = await api.listActiveSupportAccess();
    expect(activeRes.pending_support_count).toBe(2);
  });
});
