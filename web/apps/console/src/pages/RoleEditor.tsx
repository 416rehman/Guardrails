// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { getStepUpToken, type CataloguePermission } from "@grdr/api";
import { pluralize } from "@grdr/i18n";
import {
  Banner,
  Button,
  Heading,
  HStack,
  SelectableTile,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";

export type PermissionKind = "read" | "propose" | "write";

export const KIND_ORDER: readonly PermissionKind[] = ["read", "propose", "write"];
export const KIND_TITLE: Record<PermissionKind, string> = {
  read: "Read",
  propose: "Propose",
  write: "Change",
};

export type RoleDraft =
  | {
      mode: "create";
      name: string;
      summary: string;
      permissions: string[];
      stepUpToken: string;
    }
  | {
      mode: "edit";
      id: string;
      version: number;
      name: string;
      summary: string;
      permissions: string[];
      originalPermissions: ReadonlySet<string>;
      stepUpToken: string;
    };

/** Role ids are lowercase words joined by hyphens, derived from the name a person types. */
export function roleId(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

export function stepUpRequired(
  draft: RoleDraft,
  permissionsById: ReadonlyMap<string, CataloguePermission>,
  heldPermissions: ReadonlySet<string> | null,
): boolean {
  const original = draft.mode === "edit" ? draft.originalPermissions : null;
  const added = original
    ? draft.permissions.filter((id) => !original.has(id))
    : draft.permissions;
  return added.some((id) => {
    const permission = permissionsById.get(id);
    return permission?.widens === true || (heldPermissions !== null && !heldPermissions.has(id));
  });
}

export function RoleEditor({
  draft,
  permissions,
  needsStepUp,
  isBrowserSession,
  hasPasskey,
  busy,
  error,
  onChange,
  onCancel,
  onSave,
}: {
  draft: RoleDraft;
  permissions: CataloguePermission[];
  needsStepUp: boolean;
  isBrowserSession: boolean;
  hasPasskey: boolean;
  busy: boolean;
  error: string | null;
  onChange: (next: RoleDraft) => void;
  onCancel: () => void;
  onSave: () => void;
}) {
  const granted = new Set(draft.permissions);
  const id = draft.mode === "edit" ? draft.id : roleId(draft.name);
  const bearerNeedsToken = needsStepUp && !isBrowserSession && !getStepUpToken();
  const toggle = (permissionId: string, on: boolean) =>
    onChange({
      ...draft,
      permissions: on
        ? draft.permissions.includes(permissionId)
          ? draft.permissions
          : [...draft.permissions, permissionId]
        : draft.permissions.filter((p) => p !== permissionId),
    });

  const actionLabel =
    draft.mode === "edit"
      ? needsStepUp && isBrowserSession
        ? `Confirm with passkey and save (${pluralize(draft.permissions.length, "permission")})`
        : `Save changes (${pluralize(draft.permissions.length, "permission")})`
      : needsStepUp && isBrowserSession
        ? `Confirm with passkey and create (${pluralize(draft.permissions.length, "permission")})`
        : `Create role with ${pluralize(draft.permissions.length, "permission")}`;

  return (
    <VStack gap={2} className="roles-editor">
      <Heading level={3}>{draft.mode === "edit" ? `Edit ${draft.name}` : "New custom role"}</Heading>
      {draft.mode === "edit" ? (
        <Text size="sm" color="secondary">
          Role id: <code className="mono">{id}</code>
        </Text>
      ) : null}
      {error ? <Banner status="error" title={error} collapsible={false} /> : null}
      <TextInput
        label="Name"
        value={draft.name}
        onChange={(name) => onChange({ ...draft, name })}
        description={
          draft.mode === "edit"
            ? undefined
            : id
              ? `Role id: ${id}`
              : "Use letters or digits."
        }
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
      {needsStepUp ? (
        isBrowserSession ? (
          <Banner
            status={hasPasskey ? "info" : "warning"}
            title={
              hasPasskey
                ? "Added permissions widen access or go beyond your own. Your passkey will confirm this change."
                : "Added permissions widen access or go beyond your own. A registered passkey is required to confirm this change."
            }
            collapsible={false}
          />
        ) : (
          <TextInput
            label="Fresh step-up verification credential"
            type="password"
            autoComplete="off"
            value={draft.stepUpToken}
            onChange={(stepUpToken) => onChange({ ...draft, stepUpToken })}
            placeholder="Enter step-up verification token"
            description="Added permissions widen access or go beyond your own and require step-up verification."
          />
        )
      ) : null}
      <HStack gap={2}>
        <Button
          variant="primary"
          label={actionLabel}
          isDisabled={
            busy ||
            !id ||
            draft.name.trim() === "" ||
            draft.permissions.length === 0 ||
            (bearerNeedsToken && draft.stepUpToken.trim() === "")
          }
          onClick={onSave}
        />
        <Button variant="secondary" label="Cancel" onClick={onCancel} />
      </HStack>
    </VStack>
  );
}
