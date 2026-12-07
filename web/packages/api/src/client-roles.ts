// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import {
  CONNECT_PATHS,
  connectConfirmedPost,
  connectPasskeyPost,
  connectPost,
  type StepUpProof,
} from "./connect";
import { rec, recArr, str, strArr, type RawRecord } from "./normalize";

export type PermissionKind = "read" | "propose" | "write";

export interface CataloguePermission {
  id: string;
  resource_type: string;
  kind: PermissionKind;
  widens: boolean;
  summary: string;
}

export interface RoleEntry {
  id: string;
  name: string;
  summary: string;
  built_in: boolean;
  permissions: string[];
  version: number;
  /** Configured accounts bound to the role now. */
  bound_principals: string[];
}

export interface RoleCatalogue {
  roles: RoleEntry[];
  permissions: CataloguePermission[];
}

export interface RoleMutationOptions {
  passkey?: boolean;
  step_up_proof?: StepUpProof;
}

export interface CreateRolePayload {
  id: string;
  name: string;
  summary: string;
  permissions: string[];
}

export interface UpdateRolePayload extends CreateRolePayload {
  version: number;
}

export function buildCreateRoleRequest(body: CreateRolePayload): CreateRolePayload {
  return {
    id: body.id,
    name: body.name,
    summary: body.summary,
    permissions: body.permissions,
  };
}

export function buildUpdateRoleRequest(body: UpdateRolePayload): UpdateRolePayload {
  return {
    id: body.id,
    name: body.name,
    summary: body.summary,
    permissions: body.permissions,
    version: body.version,
  };
}

async function postRoleMutation<T>(
  path: string,
  request: unknown,
  opts?: RoleMutationOptions,
): Promise<T> {
  if (opts?.passkey) {
    return connectPasskeyPost<T>(path, request);
  }
  if (opts?.step_up_proof) {
    return connectConfirmedPost<T>(path, request, "step-up", opts.step_up_proof);
  }
  return connectConfirmedPost<T>(path, request, "confirmed");
}

function normKind(raw: unknown): PermissionKind {
  const kind = str(raw);
  return kind === "propose" || kind === "write" ? kind : "read";
}

function normRole(raw: RawRecord): RoleEntry {
  return {
    id: str(raw.id),
    name: str(raw.name),
    summary: str(raw.summary),
    built_in: raw.builtIn === true || raw.built_in === true,
    permissions: strArr(raw.permissions),
    version: Number(raw.version ?? 0),
    bound_principals: strArr(raw.boundPrincipals ?? raw.bound_principals),
  };
}

function normPermission(raw: RawRecord): CataloguePermission {
  return {
    id: str(raw.id),
    resource_type: str(raw.resourceType ?? raw.resource_type),
    kind: normKind(raw.kind),
    widens: raw.widens === true,
    summary: str(raw.summary),
  };
}

export const roleApi = {
  listRoles: async (): Promise<RoleCatalogue> => {
    const res = await connectPost<RawRecord>(CONNECT_PATHS.listRoles, {});
    return {
      roles: recArr(res.roles).map(normRole),
      permissions: recArr(res.permissions).map(normPermission),
    };
  },

  createRole: async (body: CreateRolePayload & RoleMutationOptions): Promise<RoleEntry> => {
    const request = buildCreateRoleRequest(body);
    const res = await postRoleMutation<RawRecord>(CONNECT_PATHS.createRole, request, body);
    return normRole(rec(res.role));
  },

  updateRole: async (body: UpdateRolePayload & RoleMutationOptions): Promise<RoleEntry> => {
    const request = buildUpdateRoleRequest(body);
    const res = await postRoleMutation<RawRecord>(CONNECT_PATHS.updateRole, request, body);
    return normRole(rec(res.role));
  },

  deleteRole: async (id: string, opts?: RoleMutationOptions): Promise<void> => {
    await postRoleMutation<RawRecord>(CONNECT_PATHS.deleteRole, { id }, opts);
  },
};
