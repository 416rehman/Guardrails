// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

export type BrowserMode = "off" | "watch" | "ask" | "block";
export type BrowserVerdict = "allow" | "step_up" | "deny";
export type BrowserTarget = "chrome" | "edge" | "firefox";
export type ActionClass =
  | "net_request"
  | "llm_request"
  | "mcp.call"
  | "cred_use"
  | "data_flow";

export type NativeHostStatus =
  | {
      kind: "connected";
      hostVersion: string | null;
      protocolVersion: number;
      uiLocale: string;
      connectedAtMs: number;
      deviceId?: string | null;
      policyRevision?: string | null;
      policyEpoch?: number | null;
      floorDigest?: string | null;
      policyDigest?: string | null;
      failClosedOnDegraded?: boolean;
    }
  | { kind: "connecting"; startedAtMs: number }
  | {
      kind: "degraded";
      reason: "host_missing" | "host_disconnected" | "timeout" | "protocol_error";
      errorCode: string;
      message: string;
    };

export interface SyncedOrgPolicy {
  failClosedOnDegraded?: boolean;
  deviceId?: string;
  policyRevision?: string;
  policyEpoch?: number;
  floorDigest?: string;
  policyDigest?: string;
  floorSignerKeyId?: string;
  floorSignatureB64?: string;
  updatedAtMs: number;
}

export interface AiDestinationSpec {
  id: string;
  name: string;
  category: string;
  hosts: string[];
  wildcardHosts?: string[];
  contentScriptMatches: string[];
  requestMatches?: string[];
  uploadPathHints: string[];
  anonymousPathHints: string[];
  defaultMode: BrowserMode;
  blockFileUploads: boolean;
  blockSecretPayloads: boolean;
  tenantProviderId: string | null;
}

export interface AiDestinationsCatalog {
  schema: string;
  version: string;
  sensitiveFileExtensions: string[];
  destinations: AiDestinationSpec[];
}

export interface DnrProviderSpec {
  id: string;
  name: string;
  headerName: string;
  headerMatches: string[];
  headerOnlyHosts?: string[];
  multiValueSeparator: string;
  omitConsumerAccountsHeader: boolean;
  blockUrlFilters: string[];
  notes: string;
}

export interface TenantProvidersCatalog {
  schema: string;
  version: string;
  maxDnrRules: number;
  headerOperation: "set";
  providers: DnrProviderSpec[];
}

export type DlpCharset =
  | "upper_alnum"
  | "alnum"
  | "alnum_underscore"
  | "alnum_dash"
  | "alnum_dash_underscore";

export interface PrefixedTokenClause {
  type: "prefixed_token";
  prefixes: string[];
  charset: DlpCharset;
  minTailLen: number;
  maxTailLen: number;
  wordBoundary: boolean;
}

export interface FramedMarkerClause {
  type: "framed_marker";
  start: string;
  middleOptions: string[];
  end: string;
}

export interface DelimitedDigitsClause {
  type: "delimited_digits";
  segments: number[];
  delimiter: string;
  disallowedFirstPrefixes: string[];
  disallowAllZeroSegment: boolean;
  wordBoundary: boolean;
}

export type DlpMatcherClause =
  | PrefixedTokenClause
  | FramedMarkerClause
  | DelimitedDigitsClause;

export interface DlpDetectorRule {
  id: string;
  kind: "secret" | "pii";
  severity: "deny" | "stepup";
  label: string;
  clauses: DlpMatcherClause[];
}

export interface DlpDetectorsCatalog {
  schema: string;
  version: string;
  maxInspectBytes: number;
  rules: DlpDetectorRule[];
}

export type ManagedExtensionConfig = {
  organizationDomain: string;
  profileScope: "all" | "work-only";
  failClosedOnDegraded: boolean;
  /** Where `failClosedOnDegraded` came from: a managed setting, the host's policy, or the default. */
  failClosedSource: "managed" | "organisation-policy" | "default";
  blockAnonymousSessions: boolean;
  tenantRestrictions: Record<string, string[]>;
  appModes: Record<string, BrowserMode>;
} & (
  | { kind: "unconfigured" }
  | { kind: "configured"; organizationId: string; serverOrigin: string }
);

export type ProfileCoverage = "pending" | "active" | "excluded";
export type ExtensionSnapshot = ExtensionStateSnapshot | { coverage: "pending" | "excluded" };

export interface BrowserInspectRequest {
  requestId: string;
  tabId: number;
  url: string;
  hostname: string;
  method: string;
  transport: "fetch" | "xhr" | "websocket" | "beacon" | "eventsource" | "webmcp";
  actionClass: ActionClass;
  hasFileUpload: boolean;
  fileNames: string[];
  fileExtensions: string[];
  toolName?: string;
  toolDescription?: string;
  toolAnnotations?: Record<string, unknown>;
  bodyPreview: string;
}

export interface BrowserInspectDecision {
  requestId: string;
  verdict: BrowserVerdict;
  ruleId: string;
  reason: string;
  modeApplied: BrowserMode;
  appId: string | null;
  appName: string;
  source: "native_host" | "wasm_floor";
  hostDegraded: boolean;
  secretHits: string[];
  sensitiveExtensions: string[];
  flags: number;
}

export interface WebMcpToolEntry {
  tabId: number;
  origin: string;
  serverId: string;
  name: string;
  description: string;
  annotations: Record<string, unknown>;
  registeredAtMs: number;
  lastDecision?: BrowserVerdict;
}

export interface DecisionLedgerEntry {
  id: string;
  timestampMs: number;
  hostname: string;
  appName: string;
  transport: string;
  actionClass: ActionClass;
  verdict: BrowserVerdict;
  ruleId: string;
  reason: string;
  source: "native_host" | "wasm_floor";
  targetLabel: string;
}

export interface ExtensionStateSnapshot {
  coverage: "active";
  extensionVersion: string;
  browserTarget: BrowserTarget;
  nativeStatus: NativeHostStatus;
  wasmInfo: {
    ready: boolean;
    abiVersion: number;
    importCount: number;
    floorRulesLoaded: number;
  };
  managedConfig: ManagedExtensionConfig;
  dnrSummary: {
    ruleCount: number;
    maxRules: number;
    activeHeaders: Array<{ providerId: string; headerName: string; value: string; domains: string[] }>;
    blockedAnonymousFilters: string[];
  };
  destinations: AiDestinationSpec[];
  webMcpTools: WebMcpToolEntry[];
  recentDecisions: DecisionLedgerEntry[];
  counters: {
    inspectedSession: number;
    blockedSession: number;
    stepUpSession: number;
  };
}
