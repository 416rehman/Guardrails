// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useState } from "react";
import {
  api,
  type ComplianceWorkspaceResponse,
  type ReidentificationRequestEntry,
} from "@grdr/api";
import { capitalizeLabel } from "@grdr/i18n";
import { Quoted } from "@grdr/kit";
import {
  Badge,
  Banner,
  Button,
  Card,
  EmptyState,
  GrdrIcon,
  Heading,
  HStack,
  ProgressBar,
  StatusInline,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";
import { StepUpConfirmDialog, type StepUpConfirmPhase } from "./StepUpConfirmDialog";

export type PrivacyFeedbackPhase =
  | { kind: "idle" }
  | { kind: "busy" }
  | { kind: "ok"; message: string }
  | { kind: "error"; message: string };

interface ReidFormState {
  pseudonymId?: string;
  legalBasis?: string;
  reason: string;
  copiedRequestId?: string;
}

type ReidDialogState =
  | { kind: "closed" }
  | {
      kind: "confirming";
      request: ReidentificationRequestEntry;
      step: Exclude<StepUpConfirmPhase, { kind: "closed" }>;
    };

export function PrivacyDisclosureSection({
  ws,
  busy,
  usesPasskey,
  onPhase,
  onCompleted,
}: {
  ws?: ComplianceWorkspaceResponse;
  busy: boolean;
  usesPasskey: boolean;
  onPhase: (next: PrivacyFeedbackPhase) => void;
  onCompleted: () => Promise<void>;
}) {
  const [reidForm, setReidForm] = useState<ReidFormState>({ reason: "" });
  const [reidDialog, setReidDialog] = useState<ReidDialogState>({ kind: "closed" });

  const retention = ws?.retention;
  const metrics = ws?.disclosure_metrics;
  const reidPseudo =
    reidForm.pseudonymId ??
    ws?.reid_requests[0]?.pseudonym_id ??
    ws?.subject_requests[0]?.subject_ref ??
    ws?.legal_holds[0]?.scope_summary ??
    "";
  const reidLegalBasis = reidForm.legalBasis ?? retention?.legal_basis[0] ?? "";

  async function writeClipboardRequestRef(requestId: string) {
    if (typeof navigator === "undefined" || typeof navigator.clipboard?.writeText !== "function") {
      onPhase({ kind: "error", message: `Clipboard access unavailable. Copy request ID manually: ${requestId}` });
      return;
    }
    try {
      await navigator.clipboard.writeText(requestId);
      setReidForm((prev) => ({ ...prev, copiedRequestId: requestId }));
      setTimeout(() => {
        setReidForm((prev) => (prev.copiedRequestId === requestId ? { ...prev, copiedRequestId: undefined } : prev));
      }, 1800);
    } catch {
      onPhase({ kind: "error", message: `Clipboard write rejected. Copy request ID manually: ${requestId}` });
    }
  }

  function copyRequestRef(requestId: string) {
    void writeClipboardRequestRef(requestId);
  }

  async function requestReid() {
    onPhase({ kind: "busy" });
    try {
      const created = await api.requestReidentification({
        pseudonym_id: reidPseudo.trim(),
        legal_basis: reidLegalBasis.trim(),
        reason: reidForm.reason.trim(),
      });
      setReidForm((prev) => ({ ...prev, reason: "" }));
      onPhase({
        kind: "ok",
        message: `Created re-identification quorum request ${created.request_id} (${created.approvers.length}/2 approvals). Have two distinct principals co-sign.`,
      });
      await onCompleted();
    } catch (e) {
      onPhase({
        kind: "error",
        message: e instanceof Error ? e.message : "Failed creating re-identification request",
      });
    }
  }

  async function confirmReidSignOff() {
    if (reidDialog.kind !== "confirming" || reidDialog.step.kind === "submitting") return;
    const req = reidDialog.request;
    setReidDialog({ kind: "confirming", request: req, step: { kind: "submitting" } });
    try {
      const res = await api.approveReidentification({ request_id: req.request_id });
      setReidDialog({ kind: "closed" });
      onPhase({
        kind: "ok",
        message: res.resolved_identity
          ? `Quorum reached (2/2). Scoped principal: ${res.resolved_identity}`
          : `Approval recorded (${res.approvers.length}/2). One more distinct approver needed.`,
      });
      await onCompleted();
    } catch (e) {
      const message = e instanceof Error ? e.message : "Approval failed";
      const isSelfOrDup =
        message.toLowerCase().includes("requester cannot approve") ||
        message.toLowerCase().includes("distinct approver");
      setReidDialog({
        kind: "confirming",
        request: req,
        step: {
          kind: "error",
          message,
          description: isSelfOrDup
            ? "Two distinct authenticated principals are required. Switch reviewer credentials in Command search (Ctrl+K) or ask another authorized principal to sign off."
            : undefined,
        },
      });
    }
  }

  const disclosureCounts = [
    { label: "Re-identifications", value: metrics?.total_reidentifications ?? 0 },
    { label: "Legal holds", value: metrics?.total_holds ?? 0 },
    { label: "Subject erasures", value: metrics?.total_erasures ?? 0 },
    { label: "Evidence exports", value: metrics?.total_exports ?? 0 },
  ];

  return (
    <>
      <div className="grid-2">
        <Card padding={3}>
          <VStack gap={3}>
            <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
              <Heading level={2}>Two-approver re-identification quorum</Heading>
              <Badge variant="warning" label="2 distinct approvers" />
            </HStack>
            <Banner
              status="info"
              title="Two distinct principals required to unmask a pseudonym"
              description="The requester cannot approve their own request. Copy the request reference below so two separate reviewers can co-sign from independent sessions."
              collapsible={false}
            />
            <div className="grid-2">
              <TextInput
                label="Pseudonym reference"
                placeholder="Enter vault pseudonym ID"
                value={reidPseudo}
                onChange={(val) => setReidForm((prev) => ({ ...prev, pseudonymId: val }))}
              />
              <TextInput
                label="Legal basis"
                placeholder="e.g. Incident investigation Art. 6(1)(f)"
                value={reidLegalBasis}
                onChange={(val) => setReidForm((prev) => ({ ...prev, legalBasis: val }))}
              />
            </div>
            <TextInput
              label="Justification"
              placeholder="Document specific security or legal justification"
              value={reidForm.reason}
              onChange={(val) => setReidForm((prev) => ({ ...prev, reason: val }))}
            />
            <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
              <Text size="sm" color="secondary">
                Requester and approver identities bind to authenticated principal sessions.
              </Text>
              <Button
                variant="secondary"
                size="sm"
                label="Submit quorum request"
                isDisabled={busy || reidPseudo.trim() === "" || reidLegalBasis.trim() === "" || reidForm.reason.trim() === ""}
                onClick={() => void requestReid()}
              />
            </HStack>
            {(ws?.reid_requests.length ?? 0) === 0 ? (
              <EmptyState
                title="No re-identification requests"
                description="All monitored sessions remain pseudonymous until two authorized approvers sign a scoped request."
                icon={<GrdrIcon name="lock" size={20} />}
              />
            ) : (
              <div className="checklist">
                {(ws?.reid_requests ?? []).map((rq) => {
                  const quorumPct = Math.min(
                    100,
                    Math.max(20, Math.round((rq.approvers.length / Math.max(1, rq.required_approvals)) * 100)),
                  );
                  return (
                    <div key={rq.request_id} className="check-row" style={{ flexWrap: "wrap", gap: 8 }}>
                      <VStack gap={1} style={{ flex: "1 1 220px", minWidth: 0 }}>
                        <HStack gap={2} align="center" style={{ flexWrap: "wrap" }}>
                          <Quoted text={rq.pseudonym_id} />
                          <StatusInline
                            tone={rq.status === "approved" ? "allow" : "ask"}
                            dot
                            label={`${rq.approvers.length}/${rq.required_approvals} approved`}
                          />
                        </HStack>
                        <ProgressBar
                          label={`Quorum progress for ${rq.request_id}`}
                          isLabelHidden
                          value={quorumPct}
                          max={100}
                          variant={rq.status === "approved" ? "success" : "accent"}
                        />
                        <Text size="sm" color="secondary">{`Requester: ${rq.requester} · ${rq.legal_basis}`}</Text>
                        {rq.approvers.length > 0 && (
                          <Text size="sm" color="secondary">{`Signed by: ${rq.approvers.join(", ")}`}</Text>
                        )}
                        {rq.resolved_identity && (
                          <StatusInline tone="allow" label={`Unmasked: ${rq.resolved_identity}`} />
                        )}
                      </VStack>
                      <HStack gap={2} align="center" style={{ flexWrap: "wrap" }}>
                        <Button
                          variant="ghost"
                          size="sm"
                          label={reidForm.copiedRequestId === rq.request_id ? "Copied ID" : "Copy ID"}
                          onClick={() => copyRequestRef(rq.request_id)}
                        />
                        {rq.status === "pending_quorum" && (
                          <Button
                            variant="primary"
                            size="sm"
                            label="Sign off (quorum)"
                            isDisabled={busy}
                            onClick={() =>
                              setReidDialog({ kind: "confirming", request: rq, step: { kind: "ready" } })
                            }
                          />
                        )}
                      </HStack>
                    </div>
                  );
                })}
              </div>
            )}
          </VStack>
        </Card>

        <Card padding={3}>
          <VStack gap={3}>
            <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
              <Heading level={2}>Quarterly disclosure ledger</Heading>
              <Badge variant="info" label={metrics?.quarter ?? "Current quarter"} />
            </HStack>
            <div className="metric-strip" style={{ marginBlockStart: 0, paddingBlockStart: 0, borderBlockStart: "none" }}>
              {disclosureCounts.map((item) => (
                <div key={item.label} className="metric-cell">
                  <div className="metric-value tabular">{item.value}</div>
                  <div className="metric-label">{item.label}</div>
                </div>
              ))}
            </div>
            {(ws?.disclosures.length ?? 0) === 0 ? (
              <EmptyState
                title="No quarterly disclosures recorded yet"
                description="Re-identifications, legal holds, erasures, and evidence exports automatically log here."
                icon={<GrdrIcon name="file-text" size={20} />}
              />
            ) : (
              <div className="table-wrap">
                <table className="table responsive-table">
                  <thead>
                    <tr><th>Kind</th><th>Actor</th><th>Target</th><th>Basis</th></tr>
                  </thead>
                  <tbody>
                    {(ws?.disclosures ?? []).map((entry) => (
                      <tr key={entry.id}>
                        <td data-label="Kind">
                          <StatusInline
                            tone={entry.kind === "legal_hold" ? "ask" : "neutral"}
                            dot
                            label={capitalizeLabel(entry.kind.replace(/_/g, " "))}
                          />
                        </td>
                        <td data-label="Actor">{entry.actor}</td>
                        <td data-label="Target" className="mono">{entry.target_ref}</td>
                        <td data-label="Basis">{entry.legal_basis}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </VStack>
        </Card>
      </div>

      <StepUpConfirmDialog
        phase={reidDialog.kind === "confirming" ? reidDialog.step : { kind: "closed" }}
        ariaLabel="Confirm re-identification sign-off"
        title="Confirm re-identification sign-off"
        description={
          reidDialog.kind === "confirming"
            ? `Co-sign re-identification request for "${reidDialog.request.pseudonym_id}" under legal basis "${reidDialog.request.legal_basis}" (${reidDialog.request.approvers.length}/${reidDialog.request.required_approvals} approvals recorded).`
            : ""
        }
        targetRef={reidDialog.kind === "confirming" ? reidDialog.request.request_id : undefined}
        usesPasskey={usesPasskey}
        passkeyPrompt="Verify this quorum sign-off with your browser passkey."
        cliFallbackDescription="Use a browser session with a registered passkey or approve this re-identification request via grdrctl --step-up with an Ed25519 approval key."
        confirmPasskeyLabel="Verify with passkey and sign off"
        confirmFallbackLabel="Confirm and sign off"
        onClose={() => setReidDialog({ kind: "closed" })}
        onConfirm={() => void confirmReidSignOff()}
      />
    </>
  );
}
