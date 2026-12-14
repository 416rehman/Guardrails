// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useState } from "react";
import type { ConfigOption, DeploymentKey } from "@grdr/api";
import { presentDeploymentKeyStatus, presentInstallProfile } from "@grdr/i18n";
import { Quoted } from "@grdr/kit";
import {
  Banner,
  Badge,
  Button,
  Card,
  Dialog,
  EmptyState,
  GrdrIcon,
  GrdrSelect,
  Heading,
  HStack,
  IconButton,
  ProgressBar,
  StatusInline,
  Switch,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";

/** The wave key form as typed. Numbers stay text until the key is issued. */
export interface WaveKeyForm {
  label: string;
  wave: string;
  profile: string;
  maxUses: string;
  ttlDays: string;
  requiresApproval: boolean;
  /** Comma-separated readers shown to the person joining. */
  readers: string;
}

export const DEFAULT_WAVE_KEY_FORM: WaveKeyForm = {
  label: "Finance Pilot",
  wave: "",
  profile: "",
  maxUses: "",
  ttlDays: "",
  requiresApproval: false,
  readers: "",
};

export type RevokeKeyResult = { ok: true } | { ok: false; error?: string };

interface ConnectWaveKeysSectionProps {
  keys: DeploymentKey[];
  profileOptions: readonly ConfigOption[];
  form: WaveKeyForm;
  onChangeForm: (patch: Partial<WaveKeyForm>) => void;
  issuingKey: boolean;
  onIssueKey: () => void;
  onRevokeKey: (id: string, typedText: string) => Promise<RevokeKeyResult>;
}

export function ConnectWaveKeysSection({
  keys,
  profileOptions,
  form,
  onChangeForm,
  issuingKey,
  onIssueKey,
  onRevokeKey,
}: ConnectWaveKeysSectionProps) {
  const [revokeTarget, setRevokeTarget] = useState<DeploymentKey | null>(null);
  const [revokePhrase, setRevokePhrase] = useState("");
  const [revoking, setRevoking] = useState(false);
  const [localError, setLocalError] = useState<string | undefined>();

  function closeRevokeDialog() {
    if (revoking) return;
    setRevokeTarget(null);
    setRevokePhrase("");
    setLocalError(undefined);
  }

  async function confirmRevoke() {
    if (!revokeTarget || revoking) return;
    setRevoking(true);
    setLocalError(undefined);
    try {
      const result = await onRevokeKey(revokeTarget.id, revokePhrase.trim());
      if (result.ok) {
        setRevokeTarget(null);
        setRevokePhrase("");
        setLocalError(undefined);
      } else {
        setLocalError(
          result.error ?? "Typed confirmation did not match this key ID. Check the ID and retry.",
        );
      }
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : "Failed revoking deployment key.");
    } finally {
      setRevoking(false);
    }
  }

  return (
    <Card padding={3}>
      <VStack gap={3}>
        <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
          <VStack gap={0}>
            <Heading level={2}>{`Wave deployment keys (${keys.length})`}</Heading>
            <Text size="sm" color="secondary">
              Scoped enrollment tokens with per-wave seat quotas and explicit revocation.
            </Text>
          </VStack>
        </HStack>

        <div className="connect-key-form">
          <TextInput label="Wave label" value={form.label} onChange={(label) => onChangeForm({ label })} />
          <TextInput label="Wave cohort" value={form.wave} onChange={(wave) => onChangeForm({ wave })} />
          <GrdrSelect
            label="Install profile"
            size="md"
            variant="input"
            value={form.profile}
            options={
              profileOptions.length > 0
                ? [...profileOptions]
                : form.profile
                  ? [{ value: form.profile, label: form.profile }]
                  : []
            }
            onChange={(profile) => onChangeForm({ profile })}
          />
          <TextInput label="Max uses" value={form.maxUses} onChange={(maxUses) => onChangeForm({ maxUses })} />
          <TextInput label="Valid days" value={form.ttlDays} onChange={(ttlDays) => onChangeForm({ ttlDays })} />
          <TextInput
            label="Who reads activity"
            placeholder="security@example.com"
            value={form.readers}
            onChange={(readers) => onChangeForm({ readers })}
          />
          <Switch
            label="Approve each machine"
            value={form.requiresApproval}
            onChange={(requiresApproval) => onChangeForm({ requiresApproval })}
          />
          <div className="connect-key-submit">
            <Button
              variant="primary"
              icon={<GrdrIcon name="key-round" size={14} />}
              label={issuingKey ? "Issuing..." : "Issue wave key"}
              isDisabled={issuingKey}
              onClick={onIssueKey}
            />
          </div>
        </div>

        {keys.length === 0 ? (
          <EmptyState
            title="No wave deployment keys issued"
            description="Issue a scoped enrollment key above to bind new endpoints to an install profile and quota."
            icon={<GrdrIcon name="key-round" size={20} />}
          />
        ) : (
          <div className="table-wrap">
            <table className="table responsive-table">
              <thead>
                <tr>
                  <th>Wave & token prefix</th>
                  <th>Profile</th>
                  <th>Quota usage</th>
                  <th>Status</th>
                  <th>Issued by</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {keys.map((key) => {
                  const st = presentDeploymentKeyStatus(key.status);
                  const pct =
                    key.max_uses > 0
                      ? Math.min(100, Math.round((key.used_count / key.max_uses) * 100))
                      : 0;
                  const isClosed = key.status === "revoked" || key.status === "expired";
                  return (
                    <tr key={key.id}>
                      <td data-label="Wave & token prefix">
                        <VStack gap={1}>
                          <Text size="sm" weight="semibold">
                            {key.label}
                          </Text>
                          <Quoted text={key.token_preview} />
                        </VStack>
                      </td>
                      <td data-label="Profile">
                        <VStack gap={1}>
                          <Badge variant="neutral" label={presentInstallProfile(key.install_profile)} />
                          {key.requires_approval && (
                            <StatusInline
                              tone="ask"
                              icon={<GrdrIcon name="clock" size={13} />}
                              label="Approval required"
                            />
                          )}
                        </VStack>
                      </td>
                      <td data-label="Quota usage" style={{ minWidth: 160 }}>
                        <VStack gap={1}>
                          <Text size="sm" className="tabular">
                            {`${key.used_count} / ${key.max_uses} seats`}
                          </Text>
                          <ProgressBar
                            label={`${key.label} quota`}
                            isLabelHidden
                            value={Math.max(4, pct)}
                            max={100}
                            variant={pct >= 85 ? "warning" : "accent"}
                            isDisabled={isClosed}
                          />
                        </VStack>
                      </td>
                      <td data-label="Status">
                        <StatusInline tone={st.tone} dot label={st.label} />
                      </td>
                      <td data-label="Issued by">
                        <Text size="sm" color="secondary">
                          {key.created_by}
                        </Text>
                      </td>
                      <td data-label="Action">
                        {key.status === "active" ? (
                          <Button
                            size="sm"
                            variant="secondary"
                            label="Revoke"
                            onClick={() => {
                              setRevokePhrase("");
                              setLocalError(undefined);
                              setRevokeTarget(key);
                            }}
                          />
                        ) : (
                          <Text size="sm" color="secondary">
                            Closed
                          </Text>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </VStack>

      <Dialog
        isOpen={revokeTarget !== null}
        onOpenChange={(open) => {
          if (!open) closeRevokeDialog();
        }}
        purpose="required"
        width={480}
        padding={4}
        aria-label="Confirm wave deployment key revocation"
      >
        {revokeTarget && (
          <VStack gap={3}>
            <HStack justify="between" align="start">
              <HStack gap={2} align="center">
                <GrdrIcon name="alert-triangle" size={18} color="var(--tone-block)" />
                <Heading level={2}>Revoke deployment key</Heading>
              </HStack>
              <IconButton
                label="Close"
                icon={<GrdrIcon name="x" size={14} />}
                variant="ghost"
                size="sm"
                onClick={closeRevokeDialog}
              />
            </HStack>
            <Text size="sm" color="secondary">
              {`Revoking "${revokeTarget.label}" (${revokeTarget.token_preview}) immediately blocks new endpoint enrollments using this wave key. Existing enrolled endpoints stay connected. Type the key ID to confirm:`}
            </Text>
            <Quoted text={revokeTarget.id} />
            {localError && (
              <Banner status="error" title={localError} collapsible={false} role="alert" />
            )}
            <TextInput
              label="Type key ID to confirm"
              placeholder="Enter key ID"
              value={revokePhrase}
              onChange={(next) => {
                setRevokePhrase(next);
                setLocalError(undefined);
              }}
              width="100%"
            />
            <HStack justify="end" gap={2}>
              <Button
                variant="secondary"
                size="sm"
                label="Cancel"
                isDisabled={revoking}
                onClick={closeRevokeDialog}
              />
              <Button
                variant="destructive"
                size="sm"
                label={revoking ? "Revoking..." : "Revoke deployment key"}
                isDisabled={revoking || revokePhrase.trim() === ""}
                onClick={() => void confirmRevoke()}
              />
            </HStack>
          </VStack>
        )}
      </Dialog>
    </Card>
  );
}
