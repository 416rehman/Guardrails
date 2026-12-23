// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { KillScope } from "./types";

export type ContainmentAction = "freeze" | "kill";

export type ContainmentStatus = "pending" | "in_force" | "released" | "expired";

export interface ContainmentDeviceAck {
  device_id: string;
  enforced_at: string;
}

export interface ContainmentRecord {
  id: string;
  scope: KillScope;
  target_id: string;
  action: ContainmentAction;
  reason: string;
  actor: string;
  issued_at: string;
  expires_at: string | null;
  status: ContainmentStatus;
  enforced_at: string | null;
  released_at: string | null;
  released_by: string | null;
  expired_at: string | null;
  device_acks: ContainmentDeviceAck[];
}

export interface SetContainmentRequest {
  action: ContainmentAction;
  scope: KillScope;
  target_id: string;
  reason: string;
  duration_minutes?: number;
  typed_text?: string;
}

export interface ReleaseContainmentRequest {
  id: string;
  reason: string;
  typed_text?: string;
}

export function isContainmentActive(
  record: ContainmentRecord,
  nowMs: number = Date.now(),
): boolean {
  if (record.status !== "pending" && record.status !== "in_force") {
    return false;
  }
  if (record.expires_at === null) {
    return true;
  }
  const expiresMs = Date.parse(record.expires_at);
  return Number.isNaN(expiresMs) ? true : expiresMs > nowMs;
}
