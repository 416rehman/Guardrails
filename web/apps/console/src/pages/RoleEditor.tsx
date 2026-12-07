// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useEffect, useState } from "react";
import {
  CONNECT_PATHS,
  buildCreateRoleRequest,
  buildUpdateRoleRequest,
  requestStepUpChallenge,
  sha256Hex,
  type CataloguePermission,
} from "@grdr/api";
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
      stepUpChallenge: string;
      stepUpProof: string;
    }
  | {
      mode: "edit";
      id: string;
      version: number;
      name: string;
      summary: string;
      permissions: string[];
      originalPermissions: ReadonlySet<string>;
      stepUpChallenge: string;
      stepUpProof: string;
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

function BearerStepUpPanel({
  draft,
  roleSlug,
  busy,
  onChange,
}: {
  draft: RoleDraft;
  roleSlug: string;
  busy: boolean;
  onChange: (next: RoleDraft) => void;
}) {
  const [bodySha256, setBodySha256] = useState("");
  const [requesting, setRequesting] = useState(false);
  const [challengeError, setChallengeError] = useState<string | null>(null);

  const requestPath =
    draft.mode === "edit" ? CONNECT_PATHS.updateRole : CONNECT_PATHS.createRole;
  const requestJson = JSON.stringify(
    draft.mode === "edit"
      ? buildUpdateRoleRequest({
          id: draft.id,
          name: draft.name,
          summary: draft.summary,
          permissions: draft.permissions,
          version: draft.version,
        })
      : buildCreateRoleRequest({
          id: roleSlug,
          name: draft.name,
          summary: draft.summary,
          permissions: draft.permissions,
        }),
  );

  useEffect(() => {
    let active = true;
    void sha256Hex(requestJson)
      .then((hash) => {
        if (active) setBodySha256(hash);
      })
      .catch(() => {
        if (active) setBodySha256("");
      });
    return () => {
      active = false;
    };
  }, [requestJson]);

  async function handleRequestChallenge() {
    setRequesting(true);
    setChallengeError(null);
    try {
      const issued = await requestStepUpChallenge();
      onChange({
        ...draft,
        stepUpChallenge: issued.challenge,
        stepUpProof: "",
      });
    } catch (err) {
      setChallengeError(
        err instanceof Error ? err.message : "Could not request step-up challenge.",
      );
    } finally {
      setRequesting(false);
    }
  }

  return (
    <VStack gap={2}>
      <Banner
        status="info"
        title="Signed challenge proof required for bearer-token step-up"
        description="Added permissions widen access or go beyond your own. Request a challenge from POST /v1/step-up:challenge and sign it with your approval key, or sign in via browser passkey."
        collapsible={false}
      />
      {challengeError ? (
        <Banner status="error" title={challengeError} collapsible={false} />
      ) : null}
      <HStack gap={2} align="center" wrap="wrap">
        <Button
          variant="secondary"
          size="sm"
          label={requesting ? "Requesting challenge..." : "Request step-up challenge"}
          isDisabled={busy || requesting}
          onClick={() => void handleRequestChallenge()}
        />
        {bodySha256 ? (
          <Text size="sm" color="secondary">
            POST <code className="mono">{requestPath}</code> · Body SHA-256:{" "}
            <code className="mono">{bodySha256}</code>
          </Text>
        ) : null}
      </HStack>
      <TextInput
        label="Step-up challenge (X-Grdr-Step-Up-Challenge)"
        autoComplete="off"
        value={draft.stepUpChallenge}
        onChange={(stepUpChallenge) => onChange({ ...draft, stepUpChallenge })}
        placeholder="Request a challenge or paste nonce from POST /v1/step-up:challenge"
      />
      <TextInput
        label="Step-up signature proof (X-Grdr-Step-Up-Proof)"
        autoComplete="off"
        value={draft.stepUpProof}
        onChange={(stepUpProof) => onChange({ ...draft, stepUpProof })}
        placeholder="Paste Ed25519 signature over <principal>|<challenge>|POST|<path>||<body_sha256>"
        description="Signed with domain grdr.step-up.v1 using your registered approval key."
      />
    </VStack>
  );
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
  const bearerNeedsProof =
    needsStepUp &&
    !isBrowserSession &&
    (draft.stepUpChallenge.trim() === "" || draft.stepUpProof.trim() === "");
  const toggle = (permissionId: string, on: boolean) =>
    onChange({
      ...draft,
      stepUpProof: "",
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
        onChange={(name) => onChange({ ...draft, name, stepUpProof: "" })}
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
        onChange={(summary) => onChange({ ...draft, summary, stepUpProof: "" })}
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
          <BearerStepUpPanel draft={draft} roleSlug={id} busy={busy} onChange={onChange} />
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
            bearerNeedsProof
          }
          onClick={onSave}
        />
        <Button variant="secondary" label="Cancel" onClick={onCancel} />
      </HStack>
    </VStack>
  );
}
