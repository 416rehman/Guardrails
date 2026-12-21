// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useEffect, useState } from "react";
import {
  CONNECT_PATHS,
  buildDecideApprovalRequest,
  fetchBffSession,
  getApiToken,
  type ApprovalRequest,
  type GrantScope,
  type StepUpMutationOptions,
} from "@grdr/api";
import { Banner } from "@grdr/ui";
import { BearerStepUpPanel } from "./BearerStepUpPanel";
import { StepUpConfirmDialog, type StepUpConfirmPhase } from "./StepUpConfirmDialog";

export const RESPOND_APPROVAL_NOTE = "Approved via Respond console";

export function consoleHomeApprovalNote(scope: GrantScope): string {
  return `Approved (${scope}) from Console Home`;
}

export interface PendingApprovalAction {
  approval: ApprovalRequest;
  scope: GrantScope;
  note: string;
}

type SessionMode = "probing" | "passkey" | "bearer";

function scopeActionLabel(scope: GrantScope): string {
  if (scope === "once") return "Allow once";
  if (scope === "session") return "Allow for this session";
  return "Allow for one hour";
}

function scopePhrase(scope: GrantScope): string {
  if (scope === "once") return "one-time access";
  if (scope === "session") return "session access";
  return "one-hour access";
}

export function ApprovalStepUpDialog({
  action,
  onClose,
  onSubmit,
}: {
  action: PendingApprovalAction | null;
  onClose: () => void;
  onSubmit: (action: PendingApprovalAction, opts: StepUpMutationOptions) => Promise<void>;
}) {
  const [sessionMode, setSessionMode] = useState<SessionMode>("probing");
  const [challenge, setChallenge] = useState("");
  const [proof, setProof] = useState("");
  const [step, setStep] = useState<Exclude<StepUpConfirmPhase, { kind: "closed" }>>({
    kind: "ready",
  });

  const actionKey = action ? `${action.approval.id}:${action.scope}:${action.note}` : "";

  useEffect(() => {
    if (!actionKey) {
      return;
    }
    setChallenge("");
    setProof("");
    setStep({ kind: "ready" });

    if (getApiToken()) {
      setSessionMode("bearer");
      return;
    }

    let active = true;
    const controller = new AbortController();
    setSessionMode("probing");
    void fetchBffSession(controller.signal)
      .then((probe) => {
        if (!active) return;
        const passkeyAvailable =
          probe.status === "authenticated" && typeof PublicKeyCredential !== "undefined";
        setSessionMode(passkeyAvailable ? "passkey" : "bearer");
      })
      .catch(() => {
        if (active) setSessionMode("bearer");
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [actionKey]);

  if (!action) {
    return (
      <StepUpConfirmDialog
        phase={{ kind: "closed" }}
        ariaLabel="Confirm approval"
        title="Confirm approval"
        description=""
        usesPasskey={false}
        cliFallbackDescription=""
        confirmPasskeyLabel="Verify with passkey"
        confirmFallbackLabel="Confirm"
        onClose={onClose}
        onConfirm={() => undefined}
      />
    );
  }

  const label = scopeActionLabel(action.scope);
  const requestBody = buildDecideApprovalRequest(
    action.approval.id,
    true,
    action.scope,
    action.note,
  );
  const busy = step.kind === "submitting";
  const usesPasskey = sessionMode === "passkey";
  const bearerReady = challenge.trim() !== "" && proof.trim() !== "";

  async function handleConfirm() {
    if (!action || busy || sessionMode === "probing") return;
    if (sessionMode === "bearer" && !bearerReady) return;
    setStep({ kind: "submitting" });
    try {
      const opts: StepUpMutationOptions =
        sessionMode === "passkey"
          ? { passkey: true }
          : { step_up_proof: { challenge: challenge.trim(), proof: proof.trim() } };
      await onSubmit(action, opts);
      setChallenge("");
      setProof("");
      setStep({ kind: "ready" });
      onClose();
    } catch (err) {
      // Failed attempts spend the server challenge, so clear the proof for a fresh retry.
      if (sessionMode === "bearer") {
        setProof("");
      }
      setStep({
        kind: "error",
        message: err instanceof Error ? err.message : "Could not record approval decision.",
      });
    }
  }

  const bearerPanel =
    sessionMode === "bearer" ? (
      <BearerStepUpPanel
        requestPath={CONNECT_PATHS.decideApproval}
        requestBody={requestBody}
        challenge={challenge}
        proof={proof}
        busy={busy}
        bannerDescription="Granting an approval requires step-up proof. Request a challenge from POST /v1/step-up:challenge and sign it with your approval key, or sign in via browser passkey."
        onChangeChallenge={setChallenge}
        onChangeProof={setProof}
        onChallengeIssued={(nextChallenge) => {
          setChallenge(nextChallenge);
          setProof("");
        }}
      />
    ) : (
      <Banner
        status="info"
        title="Checking session verification method..."
        collapsible={false}
      />
    );

  return (
    <StepUpConfirmDialog
      phase={step}
      ariaLabel="Confirm approval"
      title={`Approve ${scopePhrase(action.scope)}`}
      description={`Grant ${action.approval.agent_name} ${scopePhrase(action.scope)} on ${action.approval.device_name}. Required assurance: ${action.approval.required_grade}.`}
      targetRef={action.approval.target}
      usesPasskey={usesPasskey}
      passkeyPrompt="Verify this approval with your browser passkey."
      cliFallbackDescription="Request a step-up challenge and sign it with your approval key, or sign in via browser passkey."
      confirmPasskeyLabel={`Verify with passkey and ${label.toLowerCase()}`}
      confirmFallbackLabel={`Confirm ${label}`}
      bearerPanel={bearerPanel}
      confirmDisabled={sessionMode !== "bearer" || !bearerReady}
      onClose={onClose}
      onConfirm={() => void handleConfirm()}
    />
  );
}
