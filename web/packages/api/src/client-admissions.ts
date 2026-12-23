// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import {
  CONNECT_PATHS,
  type ConfirmPreview,
  connectConfirmedPost,
  connectPost,
  previewAction,
} from "./connect";
import { rec, recArr, str, strArr, type RawRecord } from "./normalize";
import type { DeviceAdmission } from "./types-connect";

export function normDeviceAdmission(raw: RawRecord): DeviceAdmission {
  return {
    device_id: str(raw.deviceId ?? raw.device_id),
    hostname: str(raw.hostname),
    deployment_key_id: str(raw.deploymentKeyId ?? raw.deployment_key_id),
    deployment_key_label: str(raw.deploymentKeyLabel ?? raw.deployment_key_label),
    os: str(raw.os),
  };
}

/** Machines that joined with a key that requires approval, and the decisions on them. */
export const admissionApi = {
  listDeviceAdmissions: async (): Promise<DeviceAdmission[]> => {
    const res = await connectPost<RawRecord>(CONNECT_PATHS.listDeviceAdmissions, {});
    return recArr(res.admissions).map(normDeviceAdmission);
  },

  approveDeviceAdmission: async (deviceId: string): Promise<DeviceAdmission> => {
    const res = await connectConfirmedPost<RawRecord>(CONNECT_PATHS.approveDeviceAdmission, {
      deviceId,
    });
    return normDeviceAdmission(rec(res.admission));
  },

  releaseDevice: async (deviceId: string): Promise<void> => {
    await connectConfirmedPost<RawRecord>(CONNECT_PATHS.releaseDevice, { deviceId });
  },

  /** Asks the server what the person must type to retire these devices. */
  previewRetireDevices: (deviceIds: string[]): Promise<ConfirmPreview> =>
    previewAction(CONNECT_PATHS.retireDevice, { deviceIds }),

  /** Retires the devices: their credentials stop working until they enrol again. */
  retireDevices: async (
    deviceIds: string[],
    typedText: string,
    previewNonce?: string,
    idempotencyKey?: string,
  ): Promise<string[]> => {
    const res = await connectConfirmedPost<RawRecord>(
      CONNECT_PATHS.retireDevice,
      { deviceIds },
      "confirmed",
      { typedText, previewNonce, idempotencyKey },
    );
    return strArr(res.retiredDeviceIds ?? res.retired_device_ids);
  },
};
