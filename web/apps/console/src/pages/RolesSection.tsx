// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  fetchBffSession,
  getApiToken,
  listPasskeys,
  type BffSessionProbe,
  type CataloguePermission,
  type RoleCatalogue,
  type RoleEntry,
  type RoleMutationOptions,
} from "@grdr/api";
import { pluralize } from "@grdr/i18n";
import {
  Badge,
  Banner,
  Button,
  EmptyState,
  GrdrIcon,
  Heading,
  HStack,
  StatusInline,
  Text,
  VStack,
} from "@grdr/ui";
import { consoleQueryKeys } from "../queries";
import {
  KIND_ORDER,
  KIND_TITLE,
  RoleEditor,
  roleId,
  stepUpRequired,
  type RoleDraft,
} from "./RoleEditor";

type RolePanelAction =
  | { kind: "idle" }
  | { kind: "edit"; draft: RoleDraft }
  | { kind: "confirmDelete"; roleId: string };

function createDraftFrom(role: RoleEntry): RoleDraft {
  return {
    mode: "create",
    name: `${role.name} custom`,
    summary: role.summary,
    permissions: [...role.permissions],
    stepUpChallenge: "",
    stepUpProof: "",
  };
}

function editDraftFrom(role: RoleEntry): RoleDraft {
  return {
    mode: "edit",
    id: role.id,
    version: role.version,
    name: role.name,
    summary: role.summary,
    permissions: [...role.permissions],
    originalPermissions: new Set(role.permissions),
    stepUpChallenge: "",
    stepUpProof: "",
  };
}

function computeHeldPermissions(
  catalogue: RoleCatalogue | undefined,
  sessionProbe: BffSessionProbe | undefined,
): ReadonlySet<string> | null {
  if (!catalogue || !sessionProbe || sessionProbe.status !== "authenticated") {
    return null;
  }
  const account = sessionProbe.session.account;
  const roleSet = new Set(account.roles);
  const held = new Set<string>();
  for (const role of catalogue.roles) {
    if (roleSet.has(role.id) || role.bound_principals.includes(account.id)) {
      for (const permission of role.permissions) {
        held.add(permission);
      }
    }
  }
  return held;
}

function mutationAuth(
  needsStepUp: boolean,
  isBrowserSession: boolean,
  stepUpChallenge: string,
  stepUpProof: string,
): RoleMutationOptions {
  if (!needsStepUp) {
    return {};
  }
  if (isBrowserSession) {
    return { passkey: true };
  }
  const challenge = stepUpChallenge.trim();
  const proof = stepUpProof.trim();
  return challenge && proof ? { step_up_proof: { challenge, proof } } : {};
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : "The request failed.";
}

export function RolesSection() {
  const queryClient = useQueryClient();
  const usesBearerToken = Boolean(getApiToken());
  const rolesQuery = useQuery<RoleCatalogue>({
    queryKey: consoleQueryKeys.roles(),
    queryFn: api.listRoles,
  });
  const bffQuery = useQuery<BffSessionProbe>({
    queryKey: [...consoleQueryKeys.roles(), "bffSession"],
    queryFn: () =>
      usesBearerToken ? Promise.resolve({ status: "unavailable" } as const) : fetchBffSession(),
  });
  const passkeysQuery = useQuery({
    queryKey: [...consoleQueryKeys.roles(), "passkeys"],
    queryFn: () => (usesBearerToken ? Promise.resolve([]) : listPasskeys().catch(() => [])),
    enabled: bffQuery.data?.status === "authenticated",
  });
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [action, setAction] = useState<RolePanelAction>({ kind: "idle" });

  const draft = action.kind === "edit" ? action.draft : null;
  const pendingDelete = action.kind === "confirmDelete" ? action.roleId : null;

  const isBrowserSession = !usesBearerToken && bffQuery.data?.status === "authenticated";
  const hasPasskey = (passkeysQuery.data?.length ?? 0) > 0;
  const catalogue = rolesQuery.data;

  const permissionsById = useMemo(() => {
    const map = new Map<string, CataloguePermission>();
    for (const permission of catalogue?.permissions ?? []) {
      map.set(permission.id, permission);
    }
    return map;
  }, [catalogue?.permissions]);

  const heldPermissions = useMemo(
    () => computeHeldPermissions(catalogue, isBrowserSession ? bffQuery.data : undefined),
    [catalogue, isBrowserSession, bffQuery.data],
  );

  const needsStepUp = useMemo(
    () => (draft ? stepUpRequired(draft, permissionsById, heldPermissions) : false),
    [draft, permissionsById, heldPermissions],
  );

  const refresh = () => queryClient.invalidateQueries({ queryKey: consoleQueryKeys.roles() });
  const save = useMutation({
    mutationFn: (next: RoleDraft) => {
      const auth = mutationAuth(
        stepUpRequired(next, permissionsById, heldPermissions),
        isBrowserSession,
        next.stepUpChallenge,
        next.stepUpProof,
      );
      if (next.mode === "edit") {
        return api.updateRole({
          id: next.id,
          name: next.name,
          summary: next.summary,
          permissions: next.permissions,
          version: next.version,
          ...auth,
        });
      }
      return api.createRole({
        id: roleId(next.name),
        name: next.name,
        summary: next.summary,
        permissions: next.permissions,
        ...auth,
      });
    },
    onSuccess: (role) => {
      setAction({ kind: "idle" });
      setSelectedId(role.id);
      return refresh();
    },
  });
  const remove = useMutation({
    mutationFn: (id: string) => api.deleteRole(id),
    onSuccess: () => {
      setAction({ kind: "idle" });
      setSelectedId(null);
      return refresh();
    },
  });

  const selected =
    catalogue?.roles.find((role) => role.id === selectedId) ?? catalogue?.roles[0] ?? null;

  if (rolesQuery.isPending) {
    return <StatusInline tone="neutral" label="Loading roles" />;
  }
  if (rolesQuery.isError || !catalogue) {
    return (
      <Banner
        status="error"
        title={`Roles could not be loaded. ${errorText(rolesQuery.error)}`}
        collapsible={false}
      />
    );
  }

  return (
    <section className="visual-panel" aria-labelledby="roles-heading">
      <VStack gap={3}>
        <HStack gap={2} align="center" justify="between">
          <VStack gap={1}>
            <Heading level={2} id="roles-heading">
              Roles and permissions
            </Heading>
            <Text size="sm" color="secondary">
              Each role grants permissions from one catalogue. An author never approves their own
              policy change, and agent sessions only propose, whatever a role grants.
            </Text>
          </VStack>
          {selected && !draft ? (
            <Button
              variant="secondary"
              label={`New role from ${selected.name}`}
              onClick={() => {
                save.reset();
                setAction({ kind: "edit", draft: createDraftFrom(selected) });
              }}
            />
          ) : null}
        </HStack>

        {draft ? (
          <RoleEditor
            draft={draft}
            permissions={catalogue.permissions}
            needsStepUp={needsStepUp}
            isBrowserSession={isBrowserSession}
            hasPasskey={hasPasskey}
            busy={save.isPending}
            error={save.isError ? errorText(save.error) : null}
            onChange={(next) => setAction({ kind: "edit", draft: next })}
            onCancel={() => {
              save.reset();
              setAction({ kind: "idle" });
            }}
            onSave={() => save.mutate(draft)}
          />
        ) : null}

        <div className="roles-layout">
          <div className="ledger-list" role="list" aria-label="Roles">
            {catalogue.roles.map((role) => (
              <button
                key={role.id}
                type="button"
                role="listitem"
                aria-label={role.name}
                className="ledger-row roles-row"
                aria-current={role.id === selected?.id ? "true" : undefined}
                onClick={() => {
                  setSelectedId(role.id);
                  if (action.kind === "confirmDelete") {
                    setAction({ kind: "idle" });
                  }
                }}
              >
                <VStack gap={1}>
                  <HStack gap={2} align="center">
                    <Text size="sm" weight="semibold">
                      {role.name}
                    </Text>
                    <Badge variant={role.built_in ? "neutral" : "info"}>
                      {role.built_in ? "Built-in" : "Custom"}
                    </Badge>
                  </HStack>
                  <Text size="sm" color="secondary">
                    {pluralize(role.permissions.length, "permission")} ·{" "}
                    {pluralize(role.bound_principals.length, "account")}
                  </Text>
                </VStack>
              </button>
            ))}
          </div>

          {selected ? (
            <RoleDetail
              role={selected}
              permissions={catalogue.permissions}
              confirmingDelete={pendingDelete === selected.id}
              deleting={remove.isPending}
              deleteError={remove.isError ? errorText(remove.error) : null}
              onEdit={() => {
                save.reset();
                setAction({ kind: "edit", draft: editDraftFrom(selected) });
              }}
              onDelete={() =>
                pendingDelete === selected.id
                  ? remove.mutate(selected.id)
                  : setAction({ kind: "confirmDelete", roleId: selected.id })
              }
            />
          ) : (
            <EmptyState
              icon={<GrdrIcon name="shield-check" size={24} />}
              title="No roles"
              description="This server returned no roles. Check that it runs a release with the permission catalogue."
            />
          )}
        </div>
      </VStack>
    </section>
  );
}

function PermissionGroups({
  permissions,
  granted,
}: {
  permissions: CataloguePermission[];
  granted: ReadonlySet<string>;
}) {
  return (
    <VStack gap={2}>
      {KIND_ORDER.map((kind) => {
        const rows = permissions.filter((p) => p.kind === kind && granted.has(p.id));
        if (rows.length === 0) return null;
        return (
          <VStack key={kind} gap={1}>
            <Text size="sm" weight="semibold">
              {KIND_TITLE[kind]}
            </Text>
            {rows.map((permission) => (
              <HStack key={permission.id} gap={2} align="center">
                <code className="mono">{permission.id}</code>
                <Text size="sm" color="secondary">
                  {permission.summary}
                </Text>
              </HStack>
            ))}
          </VStack>
        );
      })}
    </VStack>
  );
}

function RoleDetail({
  role,
  permissions,
  confirmingDelete,
  deleting,
  deleteError,
  onEdit,
  onDelete,
}: {
  role: RoleEntry;
  permissions: CataloguePermission[];
  confirmingDelete: boolean;
  deleting: boolean;
  deleteError: string | null;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const granted = useMemo(() => new Set(role.permissions), [role.permissions]);
  return (
    <VStack gap={2}>
      <VStack gap={1}>
        <Heading level={3}>{role.name}</Heading>
        <code className="mono">{role.id}</code>
        {role.summary ? (
          <Text size="sm" color="secondary">
            {role.summary}
          </Text>
        ) : null}
      </VStack>
      <PermissionGroups permissions={permissions} granted={granted} />
      <VStack gap={1}>
        <Text size="sm" weight="semibold">
          Held by
        </Text>
        {role.bound_principals.length === 0 ? (
          <Text size="sm" color="secondary">
            No account is bound to this role.
          </Text>
        ) : (
          <HStack gap={2} align="center" wrap="wrap">
            {role.bound_principals.map((principal) => (
              <code key={principal} className="mono">
                {principal}
              </code>
            ))}
          </HStack>
        )}
      </VStack>
      {role.built_in ? null : (
        <VStack gap={1}>
          {deleteError ? <Banner status="error" title={deleteError} collapsible={false} /> : null}
          <HStack gap={2} align="center">
            <Button variant="secondary" label="Edit role" isDisabled={deleting} onClick={onEdit} />
            <Button
              variant="destructive"
              label={confirmingDelete ? `Delete ${role.name} now` : "Delete role"}
              isDisabled={deleting}
              onClick={onDelete}
            />
            {confirmingDelete ? (
              <Text size="sm" color="secondary">
                {role.bound_principals.length === 0
                  ? "No account holds this role."
                  : `${pluralize(role.bound_principals.length, "account")} ${
                      role.bound_principals.length === 1 ? "loses" : "lose"
                    } its permissions at once.`}
              </Text>
            ) : null}
          </HStack>
        </VStack>
      )}
    </VStack>
  );
}
