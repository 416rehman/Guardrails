// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

const BFF_LIVE_PATH = "/bff/live";
export const JSON_CONTENT_TYPE = "application/json";

let apiToken = "";
let pendingSession: Promise<string> | undefined;

export function setPendingCsrfToken(token?: string): void {
  pendingSession = token === undefined ? undefined : Promise.resolve(token);
}

export const CONNECT_PATHS = {
  getHealth: "/grdr.api.overview.v1alpha1.OverviewService/GetHealth",
  getOverview: "/grdr.api.overview.v1alpha1.OverviewService/GetOverview",
  listKeys: "/grdr.api.overview.v1alpha1.OverviewService/ListKeys",
  exportOcsf: "/grdr.api.overview.v1alpha1.OverviewService/ExportOcsf",
  exportAuditJsonl: "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl",
  liveEvents: "/grdr.api.overview.v1alpha1.OverviewService/LiveEvents",
  evaluate: "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate",
  evaluateDryRun: "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateDryRun",
  evaluateBrowser: "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateBrowser",
  listPacks: "/grdr.api.policy.v1alpha1.PolicyService/ListPacks",
  createRule: "/grdr.api.policy.v1alpha1.PolicyService/CreateRule",
  updateRule: "/grdr.api.policy.v1alpha1.PolicyService/UpdateRule",
  deleteRule: "/grdr.api.policy.v1alpha1.PolicyService/DeleteRule",
  updateRuleMode: "/grdr.api.policy.v1alpha1.PolicyService/UpdateRuleMode",
  replayRule: "/grdr.api.policy.v1alpha1.PolicyService/ReplayRule",
  listBrowserPolicies: "/grdr.api.policy.v1alpha1.PolicyService/ListBrowserPolicies",
  updateBrowserPolicy: "/grdr.api.policy.v1alpha1.PolicyService/UpdateBrowserPolicy",
  listDevices: "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices",
  listAgents: "/grdr.api.inventory.v1alpha1.InventoryService/ListAgents",
  listMcpServers: "/grdr.api.inventory.v1alpha1.InventoryService/ListMcpServers",
  listArtifacts: "/grdr.api.inventory.v1alpha1.InventoryService/ListArtifacts",
  getInventorySummary: "/grdr.api.inventory.v1alpha1.InventoryService/GetInventorySummary",
  getConnectConfig: "/grdr.api.inventory.v1alpha1.InventoryService/GetConnectConfig",
  createDeploymentKey: "/grdr.api.inventory.v1alpha1.InventoryService/CreateDeploymentKey",
  revokeDeploymentKey: "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDeploymentKey",
  renderMdmConfig: "/grdr.api.inventory.v1alpha1.InventoryService/RenderMdmConfig",
  listDeviceAdmissions: "/grdr.api.inventory.v1alpha1.InventoryService/ListDeviceAdmissions",
  approveDeviceAdmission: "/grdr.api.inventory.v1alpha1.InventoryService/ApproveDeviceAdmission",
  releaseDevice: "/grdr.api.inventory.v1alpha1.InventoryService/ReleaseDevice",
  retireDevice: "/grdr.api.inventory.v1alpha1.InventoryService/RetireDevice",
  checkIntegrationReadiness: "/grdr.api.inventory.v1alpha1.InventoryService/CheckIntegrationReadiness",
  listSessions: "/grdr.api.activity.v1alpha1.SessionService/ListSessions",
  getSession: "/grdr.api.activity.v1alpha1.SessionService/GetSession",
  listUsers: "/grdr.api.tenancy.v1alpha1.UserService/ListUsers",
  getUser: "/grdr.api.tenancy.v1alpha1.UserService/GetUser",
  getPrivacyConfig: "/grdr.api.tenancy.v1alpha1.UserService/GetPrivacyConfig",
  updatePrivacyConfig: "/grdr.api.tenancy.v1alpha1.UserService/UpdatePrivacyConfig",
  listRoles: "/grdr.api.tenancy.v1alpha1.RoleService/ListRoles",
  createRole: "/grdr.api.tenancy.v1alpha1.RoleService/CreateRole",
  updateRole: "/grdr.api.tenancy.v1alpha1.RoleService/UpdateRole",
  deleteRole: "/grdr.api.tenancy.v1alpha1.RoleService/DeleteRole",
  listApprovals: "/grdr.api.response.v1alpha1.ResponseService/ListApprovals",
  decideApproval: "/grdr.api.response.v1alpha1.ResponseService/DecideApproval",
  listFindings: "/grdr.api.response.v1alpha1.ResponseService/ListFindings",
  updateFinding: "/grdr.api.response.v1alpha1.ResponseService/UpdateFinding",
  listIncidents: "/grdr.api.response.v1alpha1.ResponseService/ListIncidents",
  getKillSwitch: "/grdr.api.response.v1alpha1.ResponseService/GetKillSwitch",
  setKillSwitch: "/grdr.api.response.v1alpha1.ResponseService/SetKillSwitch",
  listAuditEvents: "/grdr.api.response.v1alpha1.ResponseService/ListAuditEvents",
  listSuppressions: "/grdr.api.response.v1alpha1.ResponseService/ListSuppressions",
  createSuppression: "/grdr.api.response.v1alpha1.ResponseService/CreateSuppression",
  renewSuppression: "/grdr.api.response.v1alpha1.ResponseService/RenewSuppression",
  deleteSuppression: "/grdr.api.response.v1alpha1.ResponseService/DeleteSuppression",
  listRuleTunables: "/grdr.api.policy.v1alpha1.PolicyService/ListRuleTunables",
  setRuleTunable: "/grdr.api.policy.v1alpha1.PolicyService/SetRuleTunable",
  issueLiveTicket: "/grdr.api.overview.v1alpha1.OverviewService/IssueLiveTicket",
  issueOperatorLiveTicket: "/grdr.operator.v1alpha1.OperatorService/IssueLiveTicket",
  operatorLiveEvents: "/grdr.operator.v1alpha1.OperatorService/LiveEvents",
  explainReceipt: "/grdr.api.surfaces.v1alpha1.SurfaceService/ExplainReceipt",
  listReviewQueue: "/grdr.api.surfaces.v1alpha1.SurfaceService/ListReviewQueue",
  decideReviewCluster: "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
  getComplianceWorkspace: "/grdr.api.surfaces.v1alpha1.SurfaceService/GetComplianceWorkspace",
  updateCompliancePolicy: "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy",
  createLegalHold: "/grdr.api.surfaces.v1alpha1.SurfaceService/CreateLegalHold",
  approveLegalHold: "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveLegalHold",
  exportComplianceArtifact: "/grdr.api.surfaces.v1alpha1.SurfaceService/ExportComplianceArtifact",
  pushGrcEvidence: "/grdr.api.surfaces.v1alpha1.SurfaceService/PushGrcEvidence",
  requestReidentification: "/grdr.api.surfaces.v1alpha1.SurfaceService/RequestReidentification",
  approveReidentification: "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveReidentification",
  completeFirstRun: "/grdr.api.surfaces.v1alpha1.SurfaceService/CompleteFirstRun",
  getProviderWorkspace: "/grdr.api.surfaces.v1alpha1.SurfaceService/GetProviderWorkspace",
  switchProviderOrg: "/grdr.api.surfaces.v1alpha1.SurfaceService/SwitchProviderOrg",
  advanceProviderRing: "/grdr.api.surfaces.v1alpha1.SurfaceService/AdvanceProviderRing",
  getOperatorState: "/grdr.operator.v1alpha1.OperatorService/GetOperatorState",
  getDeploymentHealth: "/grdr.operator.v1alpha1.OperatorService/GetDeploymentHealth",
  listDeploymentKeys: "/grdr.operator.v1alpha1.OperatorService/ListDeploymentKeys",
  stageConfigRevision: "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
  applyConfigRevision: "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
  rollbackConfigRevision: "/grdr.operator.v1alpha1.OperatorService/RollbackConfigRevision",
  runUpgradePreflight: "/grdr.operator.v1alpha1.OperatorService/RunUpgradePreflight",
  resetTargetBreaker: "/grdr.operator.v1alpha1.OperatorService/ResetTargetBreaker",
  runBackupDrill: "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
  requestSupportAccess: "/grdr.operator.v1alpha1.OperatorService/RequestSupportAccess",
  approveBreakGlass: "/grdr.operator.v1alpha1.OperatorService/ApproveBreakGlass",
  endSupportAccess: "/grdr.operator.v1alpha1.OperatorService/EndSupportAccess",
  revokeBreakGlass: "/grdr.operator.v1alpha1.OperatorService/RevokeBreakGlass",
  getOrganisationOverview: "/grdr.operator.v1alpha1.OperatorService/GetOrganisationOverview",
  listOrganisationAuditEvents: "/grdr.operator.v1alpha1.OperatorService/ListOrganisationAuditEvents",
  listSupportGrants: "/grdr.operator.v1alpha1.OperatorService/ListSupportGrants",
  listSupportAccess: "/grdr.api.tenancy.v1alpha1.SupportAccessService/ListSupportAccess",
  listActiveSupportAccess: "/grdr.api.tenancy.v1alpha1.SupportAccessService/ListActiveSupportAccess",
  approveSupportAccess: "/grdr.api.tenancy.v1alpha1.SupportAccessService/ApproveSupportAccess",
  denySupportAccess: "/grdr.api.tenancy.v1alpha1.SupportAccessService/DenySupportAccess",
  revokeSupportAccess: "/grdr.api.tenancy.v1alpha1.SupportAccessService/RevokeSupportAccess",
  updateSupportAccessSettings: "/grdr.api.tenancy.v1alpha1.SupportAccessService/UpdateSupportAccessSettings",
} as const;

export interface ConnectErrorDetailEnvelope {
  type?: string;
  value?: string;
  debug?: {
    reason?: string;
    domain?: string;
    code?: string;
    metadata?: Record<string, string>;
  };
}

export class ConnectApiError extends Error {
  readonly code: string;
  readonly reason: string;
  readonly grdrCode: string;
  readonly requestId: string;

  constructor(opts: {
    code: string;
    reason: string;
    grdrCode: string;
    message: string;
    requestId: string;
  }) {
    const prefix = opts.grdrCode || opts.code;
    super(prefix ? `${prefix}: ${opts.message}` : opts.message);
    this.name = "ConnectApiError";
    this.code = opts.code;
    this.reason = opts.reason;
    this.grdrCode = opts.grdrCode;
    this.requestId = opts.requestId;
  }
}

export function getApiToken(): string {
  return apiToken;
}

export function setApiToken(token: string): void {
  apiToken = token.trim();
}

export function canUseBrowserPasskey(): boolean {
  return !getApiToken() && typeof PublicKeyCredential !== "undefined";
}

export type ConfirmAssertion = "confirmed" | "quorum";

export interface StepUpProofHeaders {
  challenge: string;
  proof: string;
}

export interface ConfirmPreview {
  nonce?: string;
  confirm_class: string;
  method: string;
  request_digest: string;
  expected_typed_name?: string;
  summary: string;
  expires_in_secs?: number;
}

export interface ConfirmPostOptions {
  typedText?: string;
  stepUpProof?: StepUpProofHeaders;
  quorum?: boolean;
  previewNonce?: string;
  idempotencyKey?: string;
  ifMatch?: string;
  onPreview?: (preview: ConfirmPreview) => Promise<boolean> | boolean | void;
}

export interface StepUpChallenge {
  challenge: string;
  expires_unix: number;
}

export interface StepUpProof {
  challenge: string;
  proof: string;
}

export interface StepUpMutationOptions {
  passkey?: boolean;
  step_up_proof?: StepUpProof;
}

export function connectLiveUrl(): string {
  return getApiToken() ? CONNECT_PATHS.liveEvents : BFF_LIVE_PATH;
}

type SessionProbeResult =
  | { status: "authenticated"; csrfToken: string }
  | { status: "unauthenticated" }
  | { status: "unavailable" };

async function probeBffSession(signal?: AbortSignal): Promise<SessionProbeResult> {
  try {
    const response = await fetch("/bff/session", {
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      ...(signal ? { signal } : {}),
    });
    if (response.ok) {
      const data = (await response.json()) as { csrf_token?: unknown };
      return {
        status: "authenticated",
        csrfToken: typeof data.csrf_token === "string" ? data.csrf_token : "",
      };
    }
    if (response.status === 401 || response.status === 403) {
      return { status: "unauthenticated" };
    }
    return { status: "unavailable" };
  } catch (err) {
    if (signal?.aborted) {
      throw err;
    }
    return { status: "unavailable" };
  }
}

async function fetchScopedLiveEventsUrl(
  issuePath: string,
  streamPath: string,
  requireTicket: boolean,
  signal?: AbortSignal,
): Promise<string> {
  let skipBffCsrf = false;
  if (!getApiToken()) {
    const probe = await probeBffSession(signal);
    if (signal?.aborted) {
      throw new DOMException("Aborted", "AbortError");
    }
    if (probe.status !== "unavailable") {
      if (probe.status === "authenticated" && probe.csrfToken) {
        setPendingCsrfToken(probe.csrfToken);
      }
      return BFF_LIVE_PATH;
    }
    // BFF is unavailable here, so skip a duplicate /bff/session probe on IssueLiveTicket.
    skipBffCsrf = true;
  }
  const res = await postJson<{ ticket?: string }>(
    issuePath,
    "{}",
    {},
    { skipBffCsrf, signal },
  );
  if (!res.ticket && requireTicket) {
    throw new Error("The server issued no live ticket.");
  }
  return res.ticket
    ? `${streamPath}?ticket=${encodeURIComponent(res.ticket)}`
    : streamPath;
}

export function fetchLiveEventsUrl(signal?: AbortSignal): Promise<string> {
  return fetchScopedLiveEventsUrl(
    CONNECT_PATHS.issueLiveTicket,
    CONNECT_PATHS.liveEvents,
    false,
    signal,
  );
}

export function fetchOperatorLiveEventsUrl(signal?: AbortSignal): Promise<string> {
  return fetchScopedLiveEventsUrl(
    CONNECT_PATHS.issueOperatorLiveTicket,
    CONNECT_PATHS.operatorLiveEvents,
    true,
    signal,
  );
}

async function readCsrfToken(): Promise<string> {
  const probe = await probeBffSession();
  return probe.status === "authenticated" ? probe.csrfToken : "";
}

function bearerHeaders(): Record<string, string> {
  const token = getApiToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

export async function mutationHeaders(): Promise<Record<string, string>> {
  const bearer = bearerHeaders();
  if (bearer.Authorization) return bearer;

  pendingSession ??= readCsrfToken().finally(() => {
    pendingSession = undefined;
  });
  const csrf = await pendingSession;
  return csrf ? { "X-Grdr-Csrf": csrf } : {};
}

export async function parseError(resp: Response): Promise<ConnectApiError> {
  const reqId = resp.headers?.get("grdr-request-id") ?? "";
  let code = `http_${resp.status}`;
  let message = `Request failed (${resp.status})`;
  let reason = "";
  let grdrCode = "";

  try {
    const parsed = (await resp.json()) as {
      code?: string;
      message?: string;
      details?: ConnectErrorDetailEnvelope[];
    };
    if (parsed.code) code = parsed.code;
    if (parsed.message) message = parsed.message;
    for (const d of parsed.details ?? []) {
      if (d.debug?.reason && !reason) reason = d.debug.reason;
      const metaCode = d.debug?.metadata?.code ?? d.debug?.code;
      if (metaCode && !grdrCode) grdrCode = metaCode;
    }
  } catch {
    // keep status fallback message
  }

  return new ConnectApiError({ code, reason, grdrCode, message, requestId: reqId });
}

export async function connectPost<T>(
  path: string,
  body: unknown = {},
  extraHeaders: Record<string, string> = {},
): Promise<T> {
  return postJson<T>(path, JSON.stringify(body), extraHeaders);
}

interface PostJsonOptions {
  signal?: AbortSignal;
  skipBffCsrf?: boolean;
}

async function postJson<T>(
  path: string,
  body: string,
  extraHeaders: Record<string, string>,
  opts?: PostJsonOptions,
): Promise<T> {
  const auth = opts?.skipBffCsrf ? bearerHeaders() : await mutationHeaders();
  const resp = await fetch(path, {
    method: "POST",
    credentials: auth.Authorization ? "omit" : "same-origin",
    headers: {
      "Content-Type": JSON_CONTENT_TYPE,
      "Connect-Protocol-Version": "1",
      ...auth,
      ...extraHeaders,
    },
    body,
    ...(opts?.signal ? { signal: opts.signal } : {}),
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as T;
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function requestStepUpChallenge(): Promise<StepUpChallenge> {
  const res = await connectPost<{
    challenge?: { challenge?: unknown; expiresUnix?: unknown; expires_unix?: unknown };
  }>("/v1/step-up:challenge", {});
  const nonce = typeof res.challenge?.challenge === "string" ? res.challenge.challenge.trim() : "";
  if (!nonce) {
    throw new Error("Server returned an invalid step-up challenge.");
  }
  const expiresRaw = res.challenge?.expiresUnix ?? res.challenge?.expires_unix;
  return {
    challenge: nonce,
    expires_unix: typeof expiresRaw === "number" ? expiresRaw : 0,
  };
}

export async function previewAction(
  path: string,
  body: unknown = {},
): Promise<ConfirmPreview> {
  return postJson<ConfirmPreview>(path, JSON.stringify(body), {
    "X-Grdr-Confirm-Preview": "true",
  });
}

export async function connectPasskeyPost<T>(
  path: string,
  body: unknown = {},
  opts?: ConfirmPostOptions,
): Promise<T> {
  if (typeof PublicKeyCredential === "undefined" || !PublicKeyCredential.parseRequestOptionsFromJSON) {
    throw new Error("This browser cannot confirm the action with a passkey.");
  }
  const confirmHeaders: Record<string, string> = {};
  if (!opts?.quorum) {
    if (opts?.previewNonce) {
      confirmHeaders["X-Grdr-Confirm-Nonce"] = opts.previewNonce;
    } else {
      const preview = await previewAction(path, body);
      if (opts?.onPreview && (await opts.onPreview(preview)) === false) {
        throw new Error("Confirmation cancelled.");
      }
      if (preview.nonce) {
        confirmHeaders["X-Grdr-Confirm-Nonce"] = preview.nonce;
      }
    }
  }
  const typedText = opts?.typedText?.trim();
  if (typedText) {
    confirmHeaders["X-Grdr-Confirm-Typed"] = typedText;
  }
  const payload = JSON.stringify(body);
  const body_sha256 = await sha256Hex(payload);
  const challenge = await connectPost<{
    id: string;
    options: { publicKey: PublicKeyCredentialRequestOptionsJSON };
  }>("/auth/webauthn/step-up/start", {
    method: "POST",
    path,
    content_type: JSON_CONTENT_TYPE,
    body_sha256,
  });
  const credential = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(challenge.options.publicKey),
  });
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error("Complete passkey verification to confirm the action.");
  }
  const { proof } = await connectPost<{ proof: string }>("/auth/webauthn/step-up/finish", {
    id: challenge.id,
    credential: credential.toJSON(),
  });
  return postJson<T>(path, payload, { ...confirmHeaders, "X-Grdr-Passkey-Proof": proof });
}

export async function connectConfirmedPost<T>(
  path: string,
  body: unknown = {},
  confirm: ConfirmAssertion = "confirmed",
  opts: ConfirmPostOptions = {},
): Promise<T> {
  const headers: Record<string, string> = {};
  if (confirm !== "quorum" && !opts.quorum) {
    if (opts.previewNonce) {
      headers["X-Grdr-Confirm-Nonce"] = opts.previewNonce;
    } else {
      const preview = await previewAction(path, body);
      if (opts.onPreview && (await opts.onPreview(preview)) === false) {
        throw new Error("Confirmation cancelled.");
      }
      if (preview.nonce) {
        headers["X-Grdr-Confirm-Nonce"] = preview.nonce;
      }
    }
  }
  const typedText = opts.typedText?.trim();
  if (typedText) {
    headers["X-Grdr-Confirm-Typed"] = typedText;
  }
  if (opts.stepUpProof) {
    headers["X-Grdr-Step-Up-Challenge"] = opts.stepUpProof.challenge;
    headers["X-Grdr-Step-Up-Proof"] = opts.stepUpProof.proof;
  }
  const idempotencyKey = opts.idempotencyKey?.trim();
  if (idempotencyKey) {
    headers["Idempotency-Key"] = idempotencyKey;
  }
  if (opts.ifMatch?.trim()) {
    headers["If-Match"] = opts.ifMatch.trim();
  }
  return connectPost<T>(path, body, headers);
}

export async function connectGet<T>(path: string, message?: unknown): Promise<T> {
  const query =
    message !== undefined
      ? `?encoding=json&message=${encodeURIComponent(JSON.stringify(message))}`
      : "?encoding=json";
  const headers = bearerHeaders();
  const resp = await fetch(`${path}${query}`, {
    method: "GET",
    credentials: headers.Authorization ? "omit" : "same-origin",
    headers,
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as T;
}

export * from "./bff";
