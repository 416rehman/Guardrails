// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useEffect, useMemo, useState } from "react";
import {
  api,
  CONNECT_PATHS,
  previewAction,
  type ConfigRevisionEntry,
  type OperatorRuntimeConfig,
} from "@grdr/api";
import { capitalizeLabel, formatTimestamp } from "@grdr/i18n";
import {
  Badge,
  Banner,
  Button,
  Card,
  CheckboxInput,
  EmptyState,
  GrdrIcon,
  GrdrSelect,
  Heading,
  HStack,
  StatusInline,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";
import {
  OperatorRuntimeConfirmDialog,
  type ConfirmDialogState,
} from "./OperatorRuntimeConfirmDialog";
import {
  formatCaptureLevel,
  formatPrivacyProfile,
  formatReleaseChannel,
  formatRetentionPreset,
  isRuntimeConfigWidening,
  selectOptionsWithFallback,
} from "./operatorFormat";
import type { OperatorSnapshot } from "./queries";

type ConfigPhase =
  | { kind: "idle" }
  | { kind: "busy"; op: string }
  | { kind: "ok"; message: string }
  | { kind: "error"; message: string };

interface DraftDiffRow {
  label: string;
  previous: string;
  next: string;
}

export function OperatorRuntimeConfigPanel({
  snapshot,
  onMutated,
}: {
  snapshot: OperatorSnapshot;
  onMutated: () => Promise<void>;
}) {
  const opState = snapshot.operatorState;
  const usesPasskey = snapshot.signIn === "browser";
  const cfg = opState.runtime_config;

  const [captureLevel, setCaptureLevel] = useState(cfg.capture_level);
  const [privacyProfile, setPrivacyProfile] = useState(cfg.privacy_profile);
  const [retentionPreset, setRetentionPreset] = useState(cfg.retention_preset);
  const [releaseChannel, setReleaseChannel] = useState(cfg.release_channel);
  const [otlpEnabled, setOtlpEnabled] = useState(cfg.otlp_enabled);
  const [customSummary, setCustomSummary] = useState<string | null>(null);
  const [dialog, setDialog] = useState<ConfirmDialogState>({ kind: "closed" });
  const [phase, setPhase] = useState<ConfigPhase>({ kind: "idle" });

  useEffect(() => {
    setCaptureLevel(cfg.capture_level);
    setPrivacyProfile(cfg.privacy_profile);
    setRetentionPreset(cfg.retention_preset);
    setReleaseChannel(cfg.release_channel);
    setOtlpEnabled(cfg.otlp_enabled);
    setCustomSummary(null);
  }, [cfg]);

  const schemaOpts = opState.config_options;
  const captureOptions = selectOptionsWithFallback(schemaOpts?.operator_capture_levels, captureLevel);
  const privacyOptions = selectOptionsWithFallback(schemaOpts?.privacy_profiles, privacyProfile);
  const presetOptions = selectOptionsWithFallback(schemaOpts?.retention_presets, retentionPreset);
  const channelOptions = selectOptionsWithFallback(schemaOpts?.release_channels, releaseChannel);

  const draftDiffs = useMemo<DraftDiffRow[]>(() => {
    const rows: DraftDiffRow[] = [];
    if (captureLevel !== cfg.capture_level) {
      rows.push({
        label: "Capture ceiling",
        previous: formatCaptureLevel(cfg.capture_level, schemaOpts?.operator_capture_levels),
        next: formatCaptureLevel(captureLevel, schemaOpts?.operator_capture_levels),
      });
    }
    if (privacyProfile !== cfg.privacy_profile) {
      rows.push({
        label: "Privacy regime",
        previous: formatPrivacyProfile(cfg.privacy_profile, schemaOpts?.privacy_profiles),
        next: formatPrivacyProfile(privacyProfile, schemaOpts?.privacy_profiles),
      });
    }
    if (retentionPreset !== cfg.retention_preset) {
      rows.push({
        label: "Retention preset",
        previous: formatRetentionPreset(cfg.retention_preset, schemaOpts?.retention_presets),
        next: formatRetentionPreset(retentionPreset, schemaOpts?.retention_presets),
      });
    }
    if (releaseChannel !== cfg.release_channel) {
      rows.push({
        label: "Release channel",
        previous: formatReleaseChannel(cfg.release_channel, schemaOpts?.release_channels),
        next: formatReleaseChannel(releaseChannel, schemaOpts?.release_channels),
      });
    }
    if (otlpEnabled !== cfg.otlp_enabled) {
      rows.push({
        label: "OTLP exporter",
        previous: cfg.otlp_enabled ? "Enabled" : "Disabled",
        next: otlpEnabled ? "Enabled" : "Disabled",
      });
    }
    return rows;
  }, [captureLevel, cfg, otlpEnabled, privacyProfile, releaseChannel, retentionPreset, schemaOpts]);

  const smartDefaultSummary = useMemo(() => {
    if (draftDiffs.length === 0) {
      return "Verify current runtime configuration";
    }
    return draftDiffs.map((row) => `${row.label}: ${row.next}`).join(", ");
  }, [draftDiffs]);

  const effectiveSummary = customSummary ?? smartDefaultSummary;

  const draftCandidate: Pick<
    OperatorRuntimeConfig,
    "capture_level" | "privacy_profile" | "otlp_enabled"
  > = {
    capture_level: captureLevel,
    privacy_profile: privacyProfile,
    otlp_enabled: otlpEnabled,
  };
  const draftWeakensProtection = isRuntimeConfigWidening(
    cfg,
    draftCandidate,
    schemaOpts?.operator_capture_levels,
  );

  async function stageRevision() {
    setPhase({ kind: "busy", op: "stage" });
    try {
      const staged = await api.stageConfigRevision({
        capture_level: captureLevel,
        privacy_profile: privacyProfile,
        retention_preset: retentionPreset,
        otlp_enabled: otlpEnabled,
        release_channel: releaseChannel,
        summary: effectiveSummary.trim(),
      });
      setCustomSummary(null);
      setPhase({
        kind: "ok",
        message: `Staged configuration revision v${staged.version} (${staged.revision_id})`,
      });
      await onMutated();
    } catch (err) {
      setPhase({
        kind: "error",
        message: err instanceof Error ? err.message : "Failed staging runtime revision",
      });
    }
  }

  function openApplyDialog(rev: ConfigRevisionEntry) {
    setDialog({
      kind: "confirming",
      action: "apply",
      revisionId: rev.revision_id,
      summary: `Activate v${rev.version} (${rev.revision_id}): ${rev.summary}`,
      rollbackReason: "",
      requiresStepUp: isRuntimeConfigWidening(
        cfg,
        rev.config,
        schemaOpts?.operator_capture_levels,
      ),
      submitting: false,
    });
    void previewAction(CONNECT_PATHS.applyConfigRevision, { revisionId: rev.revision_id })
      .then((prev) => {
        setDialog((curr) =>
          curr.kind === "confirming" &&
          curr.action === "apply" &&
          curr.revisionId === rev.revision_id &&
          !curr.submitting &&
          !curr.error
            ? { ...curr, previewSummary: prev.summary, previewNonce: prev.nonce }
            : curr,
        );
      })
      .catch(() => {});
  }

  function openRollbackDialog(targetRevisionId?: string) {
    const candidateRev = targetRevisionId
      ? opState.revisions.find((r) => r.revision_id === targetRevisionId)
      : opState.revisions.find((r) => r.revision_id !== cfg.revision_id);
    const defaultReason = "Reverting to verified runtime revision";
    setDialog({
      kind: "confirming",
      action: "rollback",
      revisionId: targetRevisionId,
      summary: candidateRev
        ? `Restore configuration v${candidateRev.version} (${candidateRev.revision_id})`
        : `Restore configuration from active v${cfg.version}`,
      rollbackReason: defaultReason,
      requiresStepUp: isRuntimeConfigWidening(
        cfg,
        candidateRev?.config,
        schemaOpts?.operator_capture_levels,
      ),
      submitting: false,
    });
    void previewAction(CONNECT_PATHS.rollbackConfigRevision, {
      targetRevisionId: targetRevisionId,
      reason: defaultReason,
    })
      .then((prev) => {
        setDialog((curr) =>
          curr.kind === "confirming" &&
          curr.action === "rollback" &&
          curr.revisionId === targetRevisionId &&
          curr.rollbackReason === defaultReason &&
          !curr.submitting &&
          !curr.error
            ? { ...curr, previewSummary: prev.summary, previewNonce: prev.nonce }
            : curr,
        );
      })
      .catch(() => {});
  }

  async function executeConfirmedDialog() {
    if (dialog.kind !== "confirming" || dialog.submitting) return;
    const { action, revisionId, rollbackReason, previewNonce } = dialog;
    const cleanReason = rollbackReason.trim();
    setDialog({ ...dialog, submitting: true, error: undefined });
    try {
      if (action === "apply" && revisionId) {
        const res = await api.applyConfigRevision({
          revision_id: revisionId,
          passkey: usesPasskey,
          previewNonce,
        });
        setDialog({ kind: "closed" });
        setPhase({
          kind: "ok",
          message: `Applied runtime revision v${res.applied_revision.version} (${res.applied_revision.revision_id})`,
        });
      } else {
        const res = await api.rollbackConfigRevision({
          target_revision_id: revisionId,
          reason: cleanReason,
          passkey: usesPasskey,
          previewNonce,
        });
        setDialog({ kind: "closed" });
        setPhase({
          kind: "ok",
          message: `Restored active configuration to v${res.rolled_back_revision.version}`,
        });
      }
      await onMutated();
    } catch (err) {
      setDialog((prev) =>
        prev.kind === "confirming"
          ? {
              ...prev,
              submitting: false,
              previewNonce: undefined,
              error: err instanceof Error ? err.message : "Configuration transition failed",
            }
          : prev,
      );
    }
  }

  return (
    <section className="ledger-section">
      {phase.kind === "ok" && <Banner status="info" title={phase.message} collapsible={false} />}
      {phase.kind === "error" && <Banner status="error" title={phase.message} collapsible={false} />}

      <div className="ledger-header" style={{ flexWrap: "wrap", gap: 10 }}>
        <VStack gap={0}>
          <Heading level={2}>Runtime configuration revisions</Heading>
          <Text size="sm" color="secondary">
            Stage candidate runtime changes, inspect diffs before activation, or restore an earlier revision.
          </Text>
        </VStack>
        <HStack gap={2} align="center">
          <Badge variant="success" label={`Active v${cfg.version}`} />
          <Button
            size="sm"
            variant="secondary"
            label="Rollback to previous"
            isDisabled={phase.kind === "busy" || opState.revisions.length < 2}
            onClick={() => openRollbackDialog()}
          />
        </HStack>
      </div>

      <Card padding={3}>
        <VStack gap={3}>
          <div className="op-form-grid">
            <GrdrSelect
              label="Capture ceiling"
              value={captureLevel}
              options={captureOptions}
              onChange={setCaptureLevel}
            />
            <GrdrSelect
              label="Privacy regime"
              value={privacyProfile}
              options={privacyOptions}
              onChange={setPrivacyProfile}
            />
            <GrdrSelect
              label="Retention preset"
              value={retentionPreset}
              options={presetOptions}
              onChange={setRetentionPreset}
            />
            <GrdrSelect
              label="Release channel"
              value={releaseChannel}
              options={channelOptions}
              onChange={setReleaseChannel}
            />
          </div>

          <div className="op-otlp-row">
            <CheckboxInput label="Enable OTLP exporter" value={otlpEnabled} onChange={setOtlpEnabled} />
          </div>

          {draftDiffs.length > 0 && (
            <div className="op-diff-box">
              <VStack gap={1}>
                <Text size="sm" weight="semibold">Pending diff against active revision</Text>
                <div className="mono">
                  {draftDiffs.map((row) => (
                    <div key={row.label}>{`${row.label}: ${row.previous} -> ${row.next}`}</div>
                  ))}
                </div>
              </VStack>
            </div>
          )}

          <div className="op-actions-row">
            <div style={{ flex: "1 1 260px", minWidth: 0 }}>
              <TextInput
                label="Change summary"
                value={effectiveSummary}
                onChange={setCustomSummary}
                width="100%"
              />
            </div>
            <Button
              variant="primary"
              size="sm"
              label="Stage revision"
              isDisabled={phase.kind === "busy" || effectiveSummary.trim() === ""}
              onClick={() => void stageRevision()}
            />
          </div>

          {draftWeakensProtection && (
            <Banner
              status="warning"
              title="Candidate revision widens capture or relaxes safeguards"
              description={
                usesPasskey
                  ? "Activating this staged revision will require passkey confirmation."
                  : "Activating this staged revision will require explicit confirmation and Ed25519 CLI or passkey step-up."
              }
              collapsible={false}
            />
          )}
        </VStack>
      </Card>

      {opState.revisions.length === 0 ? (
        <EmptyState
          title="No runtime configuration revisions staged"
          description="Stage a candidate configuration revision above to inspect diffs before activation."
          icon={<GrdrIcon name="layers" size={20} />}
        />
      ) : (
        <div className="table-wrap">
          <table className="table responsive-table">
            <thead>
              <tr><th>Revision</th><th>State</th><th>Summary and diff</th><th>Actions</th></tr>
            </thead>
            <tbody>
              {opState.revisions.map((rev) => {
                const canApply = rev.state === "draft" || rev.state === "validated";
                const canRestore = rev.revision_id !== cfg.revision_id && rev.state !== "draft";
                return (
                <tr key={rev.revision_id}>
                  <td data-label="Revision">
                    <VStack gap={0}>
                      <span className="mono">{`v${rev.version} (${rev.revision_id})`}</span>
                      <Text size="sm" color="secondary">{`${rev.author} · ${formatTimestamp(rev.created_at)}`}</Text>
                    </VStack>
                  </td>
                  <td data-label="State">
                    <StatusInline
                      tone={rev.state === "applied" ? "allow" : rev.state === "draft" || rev.state === "validated" ? "ask" : "neutral"}
                      dot
                      label={capitalizeLabel(rev.state.replace(/_/g, " "))}
                    />
                  </td>
                  <td data-label="Summary and diff">
                    <VStack gap={1}>
                      <Text size="sm">{rev.summary}</Text>
                      {rev.diff_lines.length > 0 && (
                        <Text size="sm" color="secondary" className="mono">
                          {rev.diff_lines.map((d) => `${d.field}: ${d.previous} -> ${d.next}`).join(" | ")}
                        </Text>
                      )}
                    </VStack>
                  </td>
                  <td data-label="Actions">
                    {canApply || canRestore ? (
                      <HStack gap={1}>
                        {canApply && (
                          <Button size="sm" variant="primary" label="Apply" isDisabled={phase.kind === "busy"} onClick={() => openApplyDialog(rev)} />
                        )}
                        {canRestore && (
                          <Button size="sm" variant="secondary" label="Restore" isDisabled={phase.kind === "busy"} onClick={() => openRollbackDialog(rev.revision_id)} />
                        )}
                      </HStack>
                    ) : (
                      <Text size="sm" color="secondary">Active</Text>
                    )}
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <OperatorRuntimeConfirmDialog
        dialog={dialog}
        usesPasskey={usesPasskey}
        onChange={setDialog}
        onConfirm={() => void executeConfirmedDialog()}
      />
    </section>
  );
}
