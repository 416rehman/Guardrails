// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { NativeEventMessage, NativeHelloAckMessage } from "./native-protocol.js";
import type { ExtensionApiSurface } from "./service-worker-config.js";
import type { SyncedOrgPolicy } from "./types.js";

export const MAX_EVENT_OUTBOX_ENTRIES = 256;
export const EVENT_OUTBOX_STORAGE_KEY = "eventOutbox";
export const SYNCED_ORG_POLICY_STORAGE_KEY = "syncedOrgPolicy";
export const RECONNECT_ALARM_NAME = "grdr.native.reconnect";
export const RECONNECT_BASE_DELAY_MS = 30_000;
export const RECONNECT_MAX_DELAY_MS = 300_000;
const MAX_BACKOFF_DOUBLINGS = 16;

export interface EventOutboxEntry {
  id: string;
  queuedAtMs: number;
  event: NativeEventMessage;
}

export class NativeOutboxAndReconnect {
  private entries: EventOutboxEntry[] = [];
  private droppedCount = 0;
  private reconnectAttempt = 0;
  private storageWrite = Promise.resolve();
  private delivery: Promise<void> | null = null;

  constructor(
    private readonly api: ExtensionApiSurface | null,
    private readonly maxEntries = MAX_EVENT_OUTBOX_ENTRIES,
    private readonly baseDelayMs = RECONNECT_BASE_DELAY_MS,
    private readonly maxDelayMs = RECONNECT_MAX_DELAY_MS,
  ) {}

  get length(): number {
    return this.entries.length;
  }

  get droppedEvents(): number {
    return this.droppedCount;
  }

  async load(): Promise<void> {
    this.entries = await loadEventOutbox(this.api, this.maxEntries);
  }

  async enqueue(event: NativeEventMessage): Promise<void> {
    if (this.entries.length >= this.maxEntries) {
      this.droppedCount += 1;
      return;
    }
    this.entries.push({
      id: crypto.randomUUID(),
      queuedAtMs: Date.now(),
      event,
    });
    await this.persist();
  }

  flush(
    isConnected: () => boolean,
    sendNow: (entry: EventOutboxEntry) => Promise<boolean>,
  ): Promise<void> {
    this.delivery ??= this.deliver(isConnected, sendNow).finally(() => {
      this.delivery = null;
    });
    return this.delivery;
  }

  private async deliver(
    isConnected: () => boolean,
    sendNow: (entry: EventOutboxEntry) => Promise<boolean>,
  ): Promise<void> {
    await this.storageWrite;
    while (isConnected()) {
      const next = this.entries[0];
      if (!next || !(await sendNow(next))) return;
      this.entries.shift();
      await this.persist();
    }
  }

  private persist(): Promise<void> {
    const snapshot = this.entries.slice();
    this.storageWrite = this.storageWrite.then(() =>
      saveEventOutbox(this.api, snapshot, this.maxEntries),
    );
    return this.storageWrite;
  }

  async onConnected(): Promise<void> {
    this.reconnectAttempt = 0;
    try {
      await this.api?.alarms?.clear(RECONNECT_ALARM_NAME);
    } catch {
      // Ignore transient alarm clear errors.
    }
  }

  async scheduleReconnect(): Promise<void> {
    if (!this.api?.alarms || !this.api?.runtime?.connectNative) {
      return;
    }
    const delayMs = computeReconnectDelayMs(
      this.reconnectAttempt,
      this.baseDelayMs,
      this.maxDelayMs,
    );
    this.reconnectAttempt += 1;
    try {
      await this.api.alarms.create(RECONNECT_ALARM_NAME, { when: Date.now() + delayMs });
    } catch {
      // Ignore transient alarm scheduling errors.
    }
  }
}

// Refuse unverified true -> false downgrades until floor.pub is pinned for WebCrypto Ed25519 checks.
export function mergeSyncedOrgPolicy(
  prev: SyncedOrgPolicy | null,
  ack: NativeHelloAckMessage,
  options?: { signatureVerified?: boolean },
): SyncedOrgPolicy {
  const blockedDowngrade =
    prev?.failClosedOnDegraded === true &&
    ack.fail_closed_on_degraded === false &&
    options?.signatureVerified !== true;
  if (blockedDowngrade) {
    return { ...prev, updatedAtMs: Date.now() };
  }
  return {
    failClosedOnDegraded:
      typeof ack.fail_closed_on_degraded === "boolean"
        ? ack.fail_closed_on_degraded
        : prev?.failClosedOnDegraded,
    deviceId: ack.device_id ?? prev?.deviceId,
    policyRevision: ack.policy_revision ?? prev?.policyRevision,
    policyEpoch: ack.policy_epoch ?? prev?.policyEpoch,
    floorDigest: ack.floor_digest ?? prev?.floorDigest,
    policyDigest: ack.policy_digest ?? prev?.policyDigest,
    floorSignerKeyId: ack.floor_signer_key_id ?? prev?.floorSignerKeyId,
    floorSignatureB64: ack.floor_signature_b64 ?? prev?.floorSignatureB64,
    updatedAtMs: Date.now(),
  };
}

export function computeReconnectDelayMs(
  attempt: number,
  baseDelayMs = RECONNECT_BASE_DELAY_MS,
  maxDelayMs = RECONNECT_MAX_DELAY_MS,
): number {
  const doublings = Math.max(0, Math.min(attempt, MAX_BACKOFF_DOUBLINGS));
  return Math.min(baseDelayMs * 2 ** doublings, maxDelayMs);
}

export async function loadEventOutbox(
  api: ExtensionApiSurface | null,
  maxEntries = MAX_EVENT_OUTBOX_ENTRIES,
): Promise<EventOutboxEntry[]> {
  try {
    const stored = await api?.storage?.local?.get([EVENT_OUTBOX_STORAGE_KEY]);
    const raw = stored?.[EVENT_OUTBOX_STORAGE_KEY];
    if (!Array.isArray(raw)) return [];
    const valid: EventOutboxEntry[] = [];
    for (const item of raw) {
      if (valid.length >= maxEntries) break;
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const rec = item as Record<string, unknown>;
      const evt = rec.event as Record<string, unknown> | undefined;
      if (
        typeof rec.id === "string" &&
        typeof rec.queuedAtMs === "number" &&
        evt &&
        evt.type === "event" &&
        typeof evt.kind === "string" &&
        typeof evt.hostname === "string"
      ) {
        valid.push(item as EventOutboxEntry);
      }
    }
    return valid;
  } catch {
    return [];
  }
}

export async function saveEventOutbox(
  api: ExtensionApiSurface | null,
  entries: EventOutboxEntry[],
  maxEntries = MAX_EVENT_OUTBOX_ENTRIES,
): Promise<void> {
  try {
    await api?.storage?.local?.set({
      [EVENT_OUTBOX_STORAGE_KEY]: entries.slice(0, maxEntries),
    });
  } catch {
    // Ignore transient storage.local outbox persistence errors.
  }
}

export async function loadSyncedOrgPolicy(
  api: ExtensionApiSurface | null,
): Promise<SyncedOrgPolicy | null> {
  try {
    const stored = await api?.storage?.local?.get([SYNCED_ORG_POLICY_STORAGE_KEY]);
    const raw = stored?.[SYNCED_ORG_POLICY_STORAGE_KEY];
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
    const obj = raw as Record<string, unknown>;
    return {
      failClosedOnDegraded:
        typeof obj.failClosedOnDegraded === "boolean" ? obj.failClosedOnDegraded : undefined,
      deviceId: typeof obj.deviceId === "string" ? obj.deviceId : undefined,
      policyRevision: typeof obj.policyRevision === "string" ? obj.policyRevision : undefined,
      policyEpoch: typeof obj.policyEpoch === "number" ? obj.policyEpoch : undefined,
      floorDigest: typeof obj.floorDigest === "string" ? obj.floorDigest : undefined,
      policyDigest: typeof obj.policyDigest === "string" ? obj.policyDigest : undefined,
      floorSignerKeyId:
        typeof obj.floorSignerKeyId === "string" ? obj.floorSignerKeyId : undefined,
      floorSignatureB64:
        typeof obj.floorSignatureB64 === "string" ? obj.floorSignatureB64 : undefined,
      updatedAtMs: typeof obj.updatedAtMs === "number" ? obj.updatedAtMs : 0,
    };
  } catch {
    return null;
  }
}

export async function saveSyncedOrgPolicy(
  api: ExtensionApiSurface | null,
  policy: SyncedOrgPolicy,
): Promise<void> {
  try {
    await api?.storage?.local?.set({
      [SYNCED_ORG_POLICY_STORAGE_KEY]: policy,
    });
  } catch {
    // Ignore transient storage.local org policy persistence errors.
  }
}
