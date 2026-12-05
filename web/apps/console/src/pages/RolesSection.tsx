// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  type CataloguePermission,
  type PermissionKind,
  type RoleCatalogue,
  type RoleEntry,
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
  SelectableTile,
  StatusInline,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";
import { consoleQueryKeys } from "../queries";

const KIND_ORDER: readonly PermissionKind[] = ["read", "propose", "write"];
const KIND_TITLE: Record<PermissionKind, string> = {
  read: "Read",
  propose: "Propose",
  write: "Change",
};

interface RoleDraft {
  name: string;
  summary: string;
  permissions: string[];
}

/** Role ids are lowercase words joined by hyphens, derived from the name a person types. */
function roleId(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

function draftFrom(role: RoleEntry): RoleDraft {
  return {
    name: `${role.name} custom`,
    summary: role.summary,
    permissions: [...role.permissions],
  };
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : "The request failed.";
}

export function RolesSection() {
  const queryClient = useQueryClient();
  const rolesQuery = useQuery<RoleCatalogue>({
    queryKey: consoleQueryKeys.roles(),
    queryFn: api.listRoles,
  });
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [draft, setDraft] = useState<RoleDraft | null>(null);
  const [pendingDelete, setPendingDelete] = useState<string | null>(null);

  const refresh = () => queryClient.invalidateQueries({ queryKey: consoleQueryKeys.roles() });
  const create = useMutation({
    mutationFn: (next: RoleDraft) =>
      api.createRole({ id: roleId(next.name), ...next }),
    onSuccess: (role) => {
      setDraft(null);
      setSelectedId(role.id);
      return refresh();
    },
  });
  const remove = useMutation({
    mutationFn: api.deleteRole,
    onSuccess: () => {
      setPendingDelete(null);
      setSelectedId(null);
      return refresh();
    },
  });

  const catalogue = rolesQuery.data;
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
              onClick={() => setDraft(draftFrom(selected))}
            />
          ) : null}
        </HStack>

        {draft ? (
          <RoleEditor
            draft={draft}
            permissions={catalogue.permissions}
            busy={create.isPending}
            error={create.isError ? errorText(create.error) : null}
            onChange={setDraft}
            onCancel={() => setDraft(null)}
            onSave={() => create.mutate(draft)}
          />
        ) : null}

        <div className="roles-layout">
          <div className="ledger-list" role="list" aria-label="Roles">
            {catalogue.roles.map((role) => (
              <button
                key={role.id}
                type="button"
                role="listitem"
                className="ledger-row roles-row"
                aria-current={role.id === selected?.id ? "true" : undefined}
                onClick={() => {
                  setSelectedId(role.id);
                  setPendingDelete(null);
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
              onDelete={() =>
                pendingDelete === selected.id
                  ? remove.mutate(selected.id)
                  : setPendingDelete(selected.id)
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
  onDelete,
}: {
  role: RoleEntry;
  permissions: CataloguePermission[];
  confirmingDelete: boolean;
  deleting: boolean;
  deleteError: string | null;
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

function RoleEditor({
  draft,
  permissions,
  busy,
  error,
  onChange,
  onCancel,
  onSave,
}: {
  draft: RoleDraft;
  permissions: CataloguePermission[];
  busy: boolean;
  error: string | null;
  onChange: (next: RoleDraft) => void;
  onCancel: () => void;
  onSave: () => void;
}) {
  const granted = new Set(draft.permissions);
  const id = roleId(draft.name);
  const toggle = (permissionId: string, on: boolean) =>
    onChange({
      ...draft,
      permissions: on
        ? [...draft.permissions, permissionId]
        : draft.permissions.filter((p) => p !== permissionId),
    });
  return (
    <VStack gap={2} className="roles-editor">
      <Heading level={3}>New custom role</Heading>
      {error ? <Banner status="error" title={error} collapsible={false} /> : null}
      <TextInput
        label="Name"
        value={draft.name}
        onChange={(name) => onChange({ ...draft, name })}
        description={id ? `Role id: ${id}` : "Use letters or digits."}
      />
      <TextInput
        label="Summary"
        value={draft.summary}
        onChange={(summary) => onChange({ ...draft, summary })}
      />
      {KIND_ORDER.map((kind) => (
        <VStack key={kind} gap={1}>
          <Text size="sm" weight="semibold">
            {KIND_TITLE[kind]}
          </Text>
          <div className="roles-permission-grid">
            {permissions
              .filter((p) => p.kind === kind)
              .map((permission) => (
                <SelectableTile
                  key={permission.id}
                  label={permission.widens ? `${permission.id} (widens access)` : permission.id}
                  checked={granted.has(permission.id)}
                  onChange={(on) => toggle(permission.id, on)}
                />
              ))}
          </div>
        </VStack>
      ))}
      <HStack gap={2}>
        <Button
          variant="primary"
          label={`Create role with ${pluralize(draft.permissions.length, "permission")}`}
          isDisabled={busy || !id || draft.permissions.length === 0}
          onClick={onSave}
        />
        <Button variant="secondary" label="Cancel" onClick={onCancel} />
      </HStack>
    </VStack>
  );
}
