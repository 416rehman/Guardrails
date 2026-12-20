// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import aiDestinationsData from "../data/ai-destinations.json" with { type: "json" };
import dlpDetectorsData from "../data/dlp-detectors.json" with { type: "json" };
import tenantProvidersData from "../data/tenant-providers.json" with { type: "json" };
import { compileTenantDnrRules } from "./dnr-compiler.js";
import {
  DEFAULT_DECIDE_BUDGET_MS,
  DEFAULT_HELLO_TIMEOUT_MS,
  NativeHostBridge,
  boundAnnotations,
  buildRedactedDecidePayload,
  type NativeEventMessage,
  type NativeHelloAckMessage,
} from "./native-protocol.js";
import { inactiveDecision } from "./content-notice.js";
import type {
  AiDestinationsCatalog,
  BrowserInspectDecision,
  BrowserInspectRequest,
  BrowserMode,
  BrowserTarget,
  DecisionLedgerEntry,
  DlpDetectorsCatalog,
  ExtensionSnapshot,
  ExtensionStateSnapshot,
  ProfileCoverage,
  ManagedExtensionConfig,
  SyncedOrgPolicy,
  TenantProvidersCatalog,
  WebMcpToolEntry,
} from "./types.js";
import {
  applyOrganisationPolicy,
  parseManagedConfig,
  EXT_VERSION,
  MAX_LEDGER_ENTRIES,
  VALID_MODES,
  PROFILE_COVERAGE_KEY,
  detectBrowserTarget,
  getExtApi,
  loadSessionStorage,
  makeUnloadedDecision,
  readManagedConfig,
  sanitizeModesRecord,
  saveSessionStorage,
  resolveProfileCoverage,
  type ExtensionApiSurface,
} from "./service-worker-config.js";
import { registerAlarmListener, registerRuntimeMessageListener } from "./service-worker-messages.js";
import {
  MAX_EVENT_OUTBOX_ENTRIES,
  NativeOutboxAndReconnect,
  RECONNECT_ALARM_NAME,
  RECONNECT_BASE_DELAY_MS,
  RECONNECT_MAX_DELAY_MS,
  loadSyncedOrgPolicy,
  mergeSyncedOrgPolicy,
  saveSyncedOrgPolicy,
} from "./service-worker-outbox.js";
import { WasmPolicyEngine } from "./wasm-host.js";

export { parseManagedConfig } from "./service-worker-config.js";
export { registerAlarmListener, registerRuntimeMessageListener } from "./service-worker-messages.js";

export interface ExtensionRuntimeOptions {
  maxOutboxEntries?: number;
  reconnectBaseDelayMs?: number;
  reconnectMaxDelayMs?: number;
  decideBudgetMs?: number;
  helloTimeoutMs?: number;
}

export class ExtensionRuntimeController {
  readonly destinations = aiDestinationsData as AiDestinationsCatalog;
  readonly dlpCatalog = dlpDetectorsData as DlpDetectorsCatalog;
  readonly tenantCatalog = tenantProvidersData as TenantProvidersCatalog;
  readonly nativeBridge = new NativeHostBridge();

  private coverage: ProfileCoverage = "pending";
  private configurationReady: Promise<void> = Promise.resolve();
  private configurationRevision = 0;
  private engine: WasmPolicyEngine | null = null;
  private wasmBytesOverride?: Uint8Array;
  private managedConfig: ManagedExtensionConfig = parseManagedConfig({});
  private organisationPolicy: SyncedOrgPolicy | null = null;
  private localAppModes: Record<string, BrowserMode> = {};
  private webMcpTools: WebMcpToolEntry[] = [];
  private recentDecisions: DecisionLedgerEntry[] = [];
  private counters = { inspectedSession: 0, blockedSession: 0, stepUpSession: 0 };
  private dnrSummary: ExtensionStateSnapshot["dnrSummary"] = {
    ruleCount: 0,
    maxRules: (tenantProvidersData as TenantProvidersCatalog).maxDnrRules,
    activeHeaders: [],
    blockedAnonymousFilters: [],
  };
  private readonly browserTarget: BrowserTarget;
  private readonly api: ExtensionApiSurface | null;
  private readonly outbox: NativeOutboxAndReconnect;
  private readonly decideBudgetMs: number;
  private readonly helloTimeoutMs: number;

  constructor(api = getExtApi(), options: ExtensionRuntimeOptions = {}) {
    this.api = api;
    this.browserTarget = detectBrowserTarget(api);
    const maxOutbox = Math.max(1, options.maxOutboxEntries ?? MAX_EVENT_OUTBOX_ENTRIES);
    const baseDelay = Math.max(1, options.reconnectBaseDelayMs ?? RECONNECT_BASE_DELAY_MS);
    const maxDelay = Math.max(baseDelay, options.reconnectMaxDelayMs ?? RECONNECT_MAX_DELAY_MS);
    this.outbox = new NativeOutboxAndReconnect(api, maxOutbox, baseDelay, maxDelay);
    this.decideBudgetMs = Math.max(1, options.decideBudgetMs ?? DEFAULT_DECIDE_BUDGET_MS);
    this.helloTimeoutMs = Math.max(1, options.helloTimeoutMs ?? DEFAULT_HELLO_TIMEOUT_MS);
    this.nativeBridge.setCallbacks({
      onConnected: (ack) => {
        void this.handleNativeConnected(ack);
      },
      onDisconnected: () => {
        void this.outbox.scheduleReconnect();
      },
    });
  }

  initialize(wasmBytesOverride?: Uint8Array): Promise<void> {
    this.wasmBytesOverride = wasmBytesOverride;
    const preload = async () => {
      await this.outbox.load();
      this.organisationPolicy = await loadSyncedOrgPolicy(this.api);
    };
    this.configurationReady = this.configurationReady.then(preload, preload);
    return this.reloadConfiguration();
  }

  private async loadEngine(): Promise<void> {
    if (this.engine) return;
    let wasmBytes = this.wasmBytesOverride;
    if (!wasmBytes && this.api?.runtime?.getURL) {
      const url = this.api.runtime.getURL("wasm/grdr_browser_wasm.wasm");
      const resp = await fetch(url);
      wasmBytes = new Uint8Array(await resp.arrayBuffer());
    }
    if (wasmBytes) {
      this.engine = await WasmPolicyEngine.create(
        wasmBytes,
        this.destinations,
        this.dlpCatalog,
      );
      this.engine.loadDefaultBrowserFloor();
    }
  }

  reloadConfiguration(): Promise<void> {
    const revision = ++this.configurationRevision;
    const previous = this.coverage;
    this.coverage = "pending";
    const refresh = async () => {
      if (revision !== this.configurationRevision) return;
      await this.publishCoverage().catch(reportCoverageError);
      await this.clearDnrRules();
      let coverage: ProfileCoverage = "excluded";
      try {
        this.managedConfig = await readManagedConfig(this.api, this.organisationPolicy);
        coverage = await resolveProfileCoverage(this.managedConfig, this.api);
      } catch {
        // Unreadable policy cannot authorize inspection.
      }
      if (revision !== this.configurationRevision) return;
      if (coverage === "active") {
        await this.loadEngine();
        if (revision !== this.configurationRevision) return;
        const local = await this.api?.storage?.local?.get(["appModes"]).catch(() => undefined);
        this.localAppModes = sanitizeModesRecord(local?.appModes);
        await this.applyDnrRules();
        if (revision !== this.configurationRevision) return;
        if (previous !== "active") await this.loadSessionState();
      } else {
        this.nativeBridge.disconnect();
        this.counters = { inspectedSession: 0, blockedSession: 0, stepUpSession: 0 };
        this.recentDecisions = [];
        this.webMcpTools = [];
        await this.saveSessionState();
      }
      if (revision !== this.configurationRevision) return;
      this.coverage = coverage;
      await this.publishCoverage();
      if (this.coverage === "active") this.reconnectNativeHost();
    };
    this.configurationReady = this.configurationReady.then(refresh, refresh);
    return this.configurationReady;
  }

  async getCoverage(): Promise<ProfileCoverage> {
    let ready: Promise<void>;
    do {
      ready = this.configurationReady;
      await ready;
    } while (ready !== this.configurationReady);
    return this.coverage;
  }

  private async publishCoverage(): Promise<void> {
    await this.api?.storage?.local?.set({ [PROFILE_COVERAGE_KEY]: this.coverage });
  }

  private async clearDnrRules(): Promise<void> {
    const dnr = this.api?.declarativeNetRequest;
    if (!dnr) return;
    const dynamic = await dnr.getDynamicRules();
    if (dynamic.length > 0) {
      await dnr.updateDynamicRules({ removeRuleIds: dynamic.map((rule) => rule.id) });
    }
    const session = await dnr.getSessionRules();
    if (session.length > 0) {
      await dnr.updateSessionRules({ removeRuleIds: session.map((rule) => rule.id) });
    }
  }

  async setAppModeOverride(appId: string, mode: BrowserMode): Promise<boolean> {
    if (this.coverage !== "active" || !VALID_MODES.has(mode)) {
      return false;
    }
    if (!this.destinations.destinations.some((d) => d.id === appId)) {
      return false;
    }
    if (this.managedConfig.appModes[appId]) {
      return false;
    }
    this.localAppModes = { ...this.localAppModes, [appId]: mode };
    if (this.api?.storage?.local) {
      await this.api.storage.local.set({ appModes: this.localAppModes });
    }
    return true;
  }

  reconnectNativeHost(): void {
    if (this.coverage !== "active") return;
    const connector = this.api?.runtime?.connectNative;
    if (!connector || !this.api?.runtime) {
      this.nativeBridge.connect(
        () => null,
        EXT_VERSION,
        this.browserTarget,
        this.managedConfig,
        undefined,
        this.helloTimeoutMs,
      );
      return;
    }
    this.nativeBridge.connect(
      (name) => connector.call(this.api?.runtime, name) as never,
      EXT_VERSION,
      this.browserTarget,
      this.managedConfig,
      () => this.api?.runtime?.lastError?.message,
      this.helloTimeoutMs,
    );
  }

  handleAlarm(alarmName: string): void {
    if (alarmName !== RECONNECT_ALARM_NAME || this.coverage !== "active") return;
    if (this.nativeBridge.getStatus().kind !== "connected") this.reconnectNativeHost();
  }

  getOutboxLength(): number {
    return this.outbox.length;
  }

  getDroppedEvents(): number {
    return this.outbox.droppedEvents;
  }

  async enqueueOrSendEvent(event: NativeEventMessage): Promise<void> {
    await this.outbox.enqueue(event);
    void this.flushEventOutbox();
  }

  private flushEventOutbox(): Promise<void> {
    return this.outbox.flush(
      () => this.nativeBridge.getStatus().kind === "connected",
      ({ event, id }) => this.nativeBridge.sendEvent(event, id),
    );
  }

  private async applyDnrRules(): Promise<void> {
    const compiled = compileTenantDnrRules(this.tenantCatalog, this.managedConfig);
    this.dnrSummary = {
      ruleCount: compiled.rules.length,
      maxRules: this.tenantCatalog.maxDnrRules,
      activeHeaders: compiled.activeHeaders,
      blockedAnonymousFilters: compiled.blockedAnonymousFilters,
    };

    if (compiled.rules.length > 0) {
      await this.api?.declarativeNetRequest?.updateSessionRules({ addRules: compiled.rules });
    }
  }

  async inspectAction(req: BrowserInspectRequest): Promise<BrowserInspectDecision> {
    if (this.coverage !== "active") return inactiveDecision(req.requestId);
    const combinedModes = {
      ...this.localAppModes,
      ...this.managedConfig.appModes,
    };
    const dest = this.engine?.matchDestination(req.hostname) ?? null;
    const effectiveMode: BrowserMode = dest
      ? (combinedModes[dest.id] ?? dest.defaultMode)
      : "watch";

    if (!this.engine) {
      const unloadedDecision = makeUnloadedDecision(
        req,
        effectiveMode,
        this.managedConfig.failClosedOnDegraded,
        dest,
      );
      this.recordDecision(req, unloadedDecision);
      await this.updateBadge(req.tabId, unloadedDecision);
      return unloadedDecision;
    }

    const hostStatusBefore = this.nativeBridge.getStatus();
    const hostDegradedBefore = hostStatusBefore.kind === "degraded";
    let finalDecision = this.engine.evaluateLocally(
      req,
      combinedModes,
      this.managedConfig.failClosedOnDegraded,
      hostDegradedBefore,
    );

    if (!hostDegradedBefore) {
      const decideMsg = buildRedactedDecidePayload(
        req,
        finalDecision.secretHits,
        this.decideBudgetMs,
      );
      const nativeVerdict = await this.nativeBridge.requestDecision(
        decideMsg,
        this.decideBudgetMs,
      );
      if (nativeVerdict) {
        finalDecision = {
          ...finalDecision,
          verdict: finalDecision.verdict === "deny" ? "deny" : nativeVerdict.verdict,
          ruleId: finalDecision.verdict === "deny" ? finalDecision.ruleId : nativeVerdict.rule_id,
          reason: finalDecision.verdict === "deny" ? finalDecision.reason : nativeVerdict.reason,
          source: "native_host",
          hostDegraded: false,
        };
      } else {
        finalDecision = this.engine.evaluateLocally(
          req,
          combinedModes,
          this.managedConfig.failClosedOnDegraded,
          true,
        );
      }
    }

    if (this.coverage !== "active") return inactiveDecision(req.requestId);
    this.recordDecision(req, finalDecision);
    await this.updateBadge(req.tabId, finalDecision);
    return finalDecision;
  }

  recordWebMcpRegistration(
    tabId: number,
    hostname: string,
    toolName: string,
    description: string,
    annotations: Record<string, unknown>,
  ): void {
    const cleanHostname = hostname.trim().toLowerCase().slice(0, 256);
    const cleanAnnotations = boundAnnotations(annotations) ?? {};
    const serverId = `webmcp:${cleanHostname}`;
    const existingIdx = this.webMcpTools.findIndex(
      (entry) => entry.tabId === tabId && entry.serverId === serverId && entry.name === toolName,
    );
    const nextEntry: WebMcpToolEntry = {
      tabId,
      origin: `https://${cleanHostname}`,
      serverId,
      name: toolName,
      description: description.slice(0, 500),
      annotations: cleanAnnotations,
      registeredAtMs: Date.now(),
    };
    if (existingIdx >= 0) {
      this.webMcpTools[existingIdx] = nextEntry;
    } else {
      this.webMcpTools = [nextEntry, ...this.webMcpTools].slice(0, MAX_LEDGER_ENTRIES);
    }
    void this.saveSessionState();
    void this.enqueueOrSendEvent({
      type: "event",
      kind: "mcp.call",
      hostname,
      transport: "webmcp",
      tool_name: toolName,
      server_id: serverId,
      secret_rule_ids: [],
      file_extensions: [],
    });
  }

  getSnapshot(): ExtensionSnapshot {
    if (this.coverage !== "active") return { coverage: this.coverage };
    const combinedModes = {
      ...this.localAppModes,
      ...this.managedConfig.appModes,
    };
    return {
      coverage: "active",
      extensionVersion: EXT_VERSION,
      browserTarget: this.browserTarget,
      nativeStatus: this.nativeBridge.getStatus(),
      wasmInfo: {
        ready: this.engine !== null,
        abiVersion: this.engine?.abiVersion ?? 0,
        importCount: this.engine?.importCount ?? 0,
        floorRulesLoaded: this.engine?.loadedFloorRules ?? 0,
      },
      managedConfig: this.managedConfig,
      dnrSummary: this.dnrSummary,
      destinations: this.destinations.destinations.map((d) => ({
        ...d,
        defaultMode: combinedModes[d.id] ?? d.defaultMode,
      })),
      webMcpTools: this.webMcpTools,
      recentDecisions: this.recentDecisions,
      counters: { ...this.counters },
    };
  }

  private async handleNativeConnected(ack: NativeHelloAckMessage): Promise<void> {
    await this.outbox.onConnected();
    const nextPolicy = mergeSyncedOrgPolicy(this.organisationPolicy, ack);
    this.organisationPolicy = nextPolicy;
    this.managedConfig = applyOrganisationPolicy(this.managedConfig, nextPolicy);
    await saveSyncedOrgPolicy(this.api, nextPolicy);
    await this.flushEventOutbox();
  }

  private async loadSessionState(): Promise<void> {
    const loaded = await loadSessionStorage(this.api);
    if (!loaded) return;
    this.counters = loaded.counters;
    this.recentDecisions = loaded.recentDecisions;
    this.webMcpTools = loaded.webMcpTools;
  }

  private async saveSessionState(): Promise<void> {
    await saveSessionStorage(this.api, {
      counters: this.counters,
      recentDecisions: this.recentDecisions,
      webMcpTools: this.webMcpTools,
    });
  }

  private recordDecision(req: BrowserInspectRequest, decision: BrowserInspectDecision): void {
    this.counters.inspectedSession += 1;
    if (decision.verdict === "deny") this.counters.blockedSession += 1;
    if (decision.verdict === "step_up") this.counters.stepUpSession += 1;

    if (req.actionClass === "mcp.call" && req.toolName) {
      this.webMcpTools = this.webMcpTools.map((tool) =>
        tool.tabId === req.tabId && tool.name === req.toolName
          ? { ...tool, lastDecision: decision.verdict }
          : tool,
      );
    }

    const entry: DecisionLedgerEntry = {
      id: decision.requestId,
      timestampMs: Date.now(),
      hostname: req.hostname,
      appName: decision.appName,
      transport: req.transport,
      actionClass: req.actionClass,
      verdict: decision.verdict,
      ruleId: decision.ruleId,
      reason: decision.reason,
      source: decision.source,
      targetLabel: req.toolName
        ? `webmcp:${req.toolName}`
        : (req.fileNames[0] ?? req.hostname),
    };
    this.recentDecisions = [entry, ...this.recentDecisions].slice(0, MAX_LEDGER_ENTRIES);
    void this.saveSessionState();
  }

  private async updateBadge(tabId: number, decision: BrowserInspectDecision): Promise<void> {
    if (!this.api?.action) return;
    const text =
      decision.verdict === "deny"
        ? "BLK"
        : decision.verdict === "step_up"
          ? "ASK"
          : decision.hostDegraded
            ? "DEG"
            : "OK";
    try {
      await this.api.action.setBadgeText({ text, tabId: tabId > 0 ? tabId : undefined });
    } catch {
      // Ignore closed tab badge update races.
    }
  }
}

export function startExtension(runtimeApi: ExtensionApiSurface | null): void {
  if (!runtimeApi?.runtime?.onMessage) return;
  const controller = new ExtensionRuntimeController(runtimeApi);
  void controller.initialize().catch(reportCoverageError);
  registerRuntimeMessageListener(runtimeApi, controller);
  registerAlarmListener(runtimeApi, controller);
  const waitForCoverage = () => {
    void controller.getCoverage().catch(reportCoverageError);
  };
  runtimeApi.runtime.onStartup?.addListener(waitForCoverage);
  runtimeApi.runtime.onInstalled?.addListener(waitForCoverage);
  runtimeApi.storage?.onChanged?.addListener((_changes, area) => {
    if (area === "managed") void controller.reloadConfiguration().catch(reportCoverageError);
  });
  runtimeApi.identity?.onSignInChanged?.addListener(() => {
    void controller.reloadConfiguration().catch(reportCoverageError);
  });
}

function reportCoverageError(): void {
  console.error("GRDR-EXT-0305 Browser coverage could not be refreshed.");
}
