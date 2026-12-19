// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type SupportGrant, type SupportGrantKind, type SupportGrantState } from "@grdr/api";
import { formatTimestamp, t, type MessageKey } from "@grdr/i18n";
import { Quoted, ViewStateFrame } from "@grdr/kit";
import {
  Banner,
  Button,
  Card,
  GrdrSelect,
  Heading,
  HStack,
  StatusInline,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";
import { OperatorSupportReadDrawer } from "./OperatorSupportReadDrawer";
import { OPERATOR_SCOPE, type OperatorSessionSnapshot } from "./queries";

const SUPPORT_KEY = [OPERATOR_SCOPE, "support"] as const;

const KIND_OPTIONS: { value: SupportGrantKind; label: MessageKey }[] = [
  { value: "support", label: "operator.support.kind_support" },
  { value: "break_glass", label: "operator.support.kind_emergency" },
];

const STATE_LABEL: Record<SupportGrantState, MessageKey> = {
  pending: "operator.support.state_pending",
  active: "common.support.state_active",
  expired: "common.support.state_expired",
  lapsed: "operator.support.state_lapsed",
  denied: "common.support.state_denied",
  withdrawn: "common.support.state_withdrawn",
  revoked: "common.support.state_revoked",
  unknown: "common.support.state_unknown",
};

const STATE_TONE: Record<SupportGrantState, "allow" | "ask" | "block" | "neutral"> = {
  pending: "ask",
  active: "allow",
  expired: "neutral",
  lapsed: "neutral",
  denied: "block",
  withdrawn: "neutral",
  revoked: "block",
  unknown: "neutral",
};

/** Roles that let an operator end any break-glass access: the security on-call rota. */
const ON_CALL_ROLES = ["security-oncall"];
/** Roles that allow requesting, ending, or reading under operator support grants. */
const SUPPORT_ROLES = ["support-staff"];
const BOOTSTRAP_PRINCIPAL_ID = "opr_bootstrap_owner";

interface RequestDraft {
  /** Undefined until the operator edits the field, so an explicit empty edit is kept apart from the served default. */
  org_id: string | undefined;
  kind: SupportGrantKind;
  ticket_ref: string;
  reason: string;
  /** Hours asked for; 0 until the operator picks one, which means the server's default. */
  duration_hours: number;
}

type GrantAction = { grant: SupportGrant; action: "end" | "open" | "revoke" | "read" };

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : t("common.support.save_failed");
}

/** Durations offered: doubling hours up to the server's limit, plus its default and maximum. */
function durationOptions(defaultHours: number, maxHours: number): { value: string; label: string }[] {
  const hours = new Set<number>([defaultHours, maxHours]);
  for (let h = 1; h < maxHours; h *= 2) hours.add(h);
  return [...hours]
    .filter((h) => h > 0 && h <= maxHours)
    .sort((a, b) => a - b)
    .map((h) => ({
      value: String(h),
      label: t(h === defaultHours ? "operator.support.duration_default" : "operator.support.duration", { hours: h }),
    }));
}

function grantWhen(grant: SupportGrant): string {
  if (grant.state === "active") return t("common.support.when_until", { when: formatTimestamp(grant.expires_at) });
  if (grant.ended_at) return t("common.support.when_ended", { when: formatTimestamp(grant.ended_at) });
  return t("common.support.when_asked", { when: formatTimestamp(grant.requested_at) });
}

function requestTitle(grant: SupportGrant): string {
  const key = grant.kind === "break_glass" ? "common.support.request_emergency" : "common.support.request_support";
  return t(key, { requester: grant.requested_by, ticket: grant.ticket_ref });
}

function readsText(grant: SupportGrant): string | null {
  if (grant.read_count === 0) return null;
  return t("common.support.reads", { count: grant.read_count, when: formatTimestamp(grant.last_read_at) });
}

function GrantRowActions({
  grant,
  me,
  onCall,
  canSupport,
  passkey,
  bootstrap,
  busy,
  onAct,
}: {
  grant: SupportGrant;
  me: string | null;
  onCall: boolean;
  canSupport: boolean;
  passkey: boolean;
  bootstrap: boolean;
  busy: boolean;
  onAct: (action: GrantAction) => void;
}) {
  const callerLower = me?.toLowerCase() ?? null;
  const mine = callerLower !== null && grant.requested_by.toLowerCase() === callerLower;
  const isApprover = callerLower !== null && grant.approved_by.toLowerCase() === callerLower;
  const emergency = grant.kind === "break_glass";
  const canRead = canSupport && mine && grant.state === "active";
  const canOpen =
    passkey && onCall && !bootstrap && emergency && grant.state === "pending" && callerLower !== null && !mine;
  const canEnd = canSupport && mine && (grant.state === "pending" || grant.state === "active");
  const canRevoke = emergency && grant.state === "active" && !mine && (onCall || (isApprover && canSupport));
  const who = { requester: grant.requested_by, ticket: grant.ticket_ref };
  const withdrawing = grant.state === "pending";
  return (
    <HStack gap={2} style={{ flexWrap: "wrap" }}>
      {canRead && (
        <Button
          size="sm"
          variant="primary"
          label={t("operator.support.view_organisation")}
          aria-label={t("operator.support.view_organisation_aria", { org: grant.org_id, ticket: grant.ticket_ref })}
          isDisabled={busy}
          onClick={() => onAct({ grant, action: "read" })}
        />
      )}
      {canOpen && (
        <Button
          size="sm"
          variant="primary"
          label={t("operator.support.open_emergency")}
          aria-label={t("operator.support.open_emergency_aria", who)}
          isDisabled={busy}
          onClick={() => onAct({ grant, action: "open" })}
        />
      )}
      {canEnd && (
        <Button
          size="sm"
          label={t(withdrawing ? "operator.support.withdraw" : "operator.support.end_access")}
          aria-label={t(withdrawing ? "operator.support.withdraw_aria" : "operator.support.end_access_aria", who)}
          isDisabled={busy}
          onClick={() => onAct({ grant, action: "end" })}
        />
      )}
      {canRevoke && (
        <Button
          size="sm"
          label={t("operator.support.end_emergency")}
          aria-label={t("operator.support.end_emergency_aria", who)}
          isDisabled={busy}
          onClick={() => onAct({ grant, action: "revoke" })}
        />
      )}
    </HStack>
  );
}

export function OperatorSupportView({ snapshot }: { snapshot: Pick<OperatorSessionSnapshot, "signIn" | "session"> }) {
  const queryClient = useQueryClient();
  const passkey = snapshot.signIn === "browser";
  const roles = snapshot.session?.account.roles ?? [];
  const onCall = roles.some((role) => ON_CALL_ROLES.includes(role));
  const canSupport = snapshot.signIn === "bearer" || roles.some((role) => SUPPORT_ROLES.includes(role));
  const [draft, setDraft] = useState<RequestDraft>({ org_id: undefined, kind: "support", ticket_ref: "", reason: "", duration_hours: 0 });
  const [error, setError] = useState<string>();
  const [reading, setReading] = useState<SupportGrant | null>(null);

  const query = useQuery({ queryKey: SUPPORT_KEY, queryFn: () => api.listSupportGrants() });
  const me = query.data?.caller_id || snapshot.session?.account.id || null;
  const bootstrap =
    (me ?? "").toLowerCase() === BOOTSTRAP_PRINCIPAL_ID ||
    (snapshot.session?.account.id ?? "").toLowerCase() === BOOTSTRAP_PRINCIPAL_ID;
  const organisation = draft.org_id ?? query.data?.served_org_id ?? "";
  const defaultHours = query.data?.default_hours ?? 0;
  const durations = durationOptions(defaultHours, query.data?.max_hours ?? 0);
  const emergency = draft.kind === "break_glass";
  const refresh = () => queryClient.invalidateQueries({ queryKey: SUPPORT_KEY });

  const request = useMutation({
    mutationFn: () =>
      api.requestSupportAccess({ ...draft, org_id: organisation, duration_hours: emergency ? 0 : draft.duration_hours }),
    onMutate: () => setError(undefined),
    onSuccess: () => setDraft((current) => ({ ...current, ticket_ref: "", reason: "" })),
    onError: (err) => setError(errorText(err)),
    onSettled: refresh,
  });

  const act = useMutation({
    mutationFn: ({ grant, action }: GrantAction) => {
      if (action === "open") return api.approveBreakGlass(grant.grant_id);
      if (action === "revoke") {
        return onCall ? api.revokeBreakGlass(grant.grant_id) : api.endSupportAccess(grant.grant_id);
      }
      return api.endSupportAccess(grant.grant_id);
    },
    onMutate: () => setError(undefined),
    onError: (err) => setError(errorText(err)),
    onSettled: refresh,
  });

  const grants = query.data?.grants ?? [];
  const activity = query.data?.activity ?? [];
  const grantsState = query.isPending ? "loading" : query.isError ? "error" : grants.length === 0 ? "empty" : "ready";
  const activityState = query.isPending ? "loading" : query.isError ? "error" : activity.length === 0 ? "empty" : "ready";
  const retry = <Button size="sm" label={t("kit.view-state.retry")} onClick={() => void query.refetch()} />;
  const busy = request.isPending || act.isPending;
  const canSubmit = organisation.trim() !== "" && draft.ticket_ref.trim() !== "" && draft.reason.trim() !== "";

  return (
    <VStack gap={4}>
      {canSupport && (
        <Card padding={3}>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              if (canSubmit) request.mutate();
            }}
          >
            <VStack gap={3}>
              <VStack gap={0}>
                <Heading level={2}>{t("operator.support.request_heading")}</Heading>
                <Text size="sm" color="secondary">
                  {t("operator.support.request_intro")}
                </Text>
              </VStack>
              {error && <Banner status="error" title={error} collapsible={false} role="alert" />}
              <HStack gap={3} align="end" style={{ flexWrap: "wrap" }}>
                <TextInput
                  label={t("operator.support.org_label")}
                  placeholder={t("operator.support.org_placeholder")}
                  value={organisation}
                  onChange={(org_id) => setDraft({ ...draft, org_id })}
                />
                <GrdrSelect
                  label={t("operator.support.kind_label")}
                  value={draft.kind}
                  options={KIND_OPTIONS.map(({ value, label }) => ({ value, label: t(label) }))}
                  onChange={(kind) => setDraft({ ...draft, kind: kind as SupportGrantKind })}
                />
                {!emergency && durations.length > 0 && (
                  <GrdrSelect
                    label={t("operator.support.duration_label")}
                    value={String(draft.duration_hours || defaultHours)}
                    options={durations}
                    onChange={(hours) => setDraft({ ...draft, duration_hours: Number(hours) })}
                  />
                )}
                <TextInput
                  label={t("operator.support.ticket_label")}
                  placeholder={t("operator.support.ticket_placeholder")}
                  value={draft.ticket_ref}
                  onChange={(ticket_ref) => setDraft({ ...draft, ticket_ref })}
                />
              </HStack>
              {emergency && (
                <Text size="sm" color="secondary">
                  {t("operator.support.emergency_note", { hours: query.data?.break_glass_hours ?? 0 })}
                </Text>
              )}
              <TextInput
                label={t("operator.support.reason_label")}
                placeholder={t("operator.support.reason_placeholder")}
                value={draft.reason}
                onChange={(reason) => setDraft({ ...draft, reason })}
                width="100%"
              />
              <HStack>
                <Button type="submit" variant="primary" label={t("operator.support.send")} isDisabled={!canSubmit || busy} />
              </HStack>
            </VStack>
          </form>
        </Card>
      )}
      {!canSupport && error && <Banner status="error" title={error} collapsible={false} role="alert" />}

      <section className="ledger-section">
        <div className="ledger-header">
          <Heading level={2}>{t("operator.support.grants_heading")}</Heading>
        </div>
        {grantsState === "loading" && <ViewStateFrame state="loading" title={t("operator.support.grants_loading")} />}
        {grantsState === "error" && (
          <ViewStateFrame state="error" title={t("operator.support.grants_error")} actions={retry} />
        )}
        {grantsState === "empty" && (
          <ViewStateFrame
            state="empty"
            title={t("operator.support.grants_empty_title")}
            description={t("operator.support.grants_empty_description")}
          />
        )}
        {grantsState === "ready" && (
          <div className="table-wrap">
            <table className="table responsive-table">
              <thead>
                <tr>
                  <th>{t("operator.support.col_organisation")}</th>
                  <th>{t("common.support.col_request")}</th>
                  <th>{t("common.support.col_status")}</th>
                  <th>{t("common.support.col_when")}</th>
                  <th aria-label={t("common.support.col_actions")} />
                </tr>
              </thead>
              <tbody>
                {grants.map((grant) => (
                  <tr key={grant.grant_id}>
                    <td data-label={t("operator.support.col_organisation")} className="mono">{grant.org_id}</td>
                    <td data-label={t("common.support.col_request")}>
                      <VStack gap={0}>
                        <Text weight="semibold">{requestTitle(grant)}</Text>
                        <Quoted text={grant.reason} />
                        {readsText(grant) && (
                          <Text size="sm" color="secondary">
                            {readsText(grant)}
                          </Text>
                        )}
                      </VStack>
                    </td>
                    <td data-label={t("common.support.col_status")}>
                      <StatusInline tone={STATE_TONE[grant.state]} dot label={t(STATE_LABEL[grant.state])} />
                    </td>
                    <td data-label={t("common.support.col_when")}>{grantWhen(grant)}</td>
                    <td data-label={t("common.support.col_actions")}>
                      <GrantRowActions
                        grant={grant}
                        me={me}
                        onCall={onCall}
                        canSupport={canSupport}
                        passkey={passkey}
                        bootstrap={bootstrap}
                        busy={busy}
                        onAct={(action) => (action.action === "read" ? setReading(action.grant) : act.mutate(action))}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="ledger-section">
        <div className="ledger-header">
          <Heading level={2}>{t("operator.support.activity_heading")}</Heading>
        </div>
        {activityState === "loading" && (
          <ViewStateFrame state="loading" title={t("operator.support.activity_loading")} />
        )}
        {activityState === "error" && (
          <ViewStateFrame state="error" title={t("operator.support.activity_error")} actions={retry} />
        )}
        {activityState === "empty" && (
          <ViewStateFrame
            state="empty"
            title={t("operator.support.activity_empty_title")}
            description={t("operator.support.activity_empty_description")}
          />
        )}
        {activityState === "ready" && (
          <div className="table-wrap">
            <table className="table responsive-table">
              <thead>
                <tr>
                  <th>{t("common.support.col_time")}</th>
                  <th>{t("common.support.col_actor")}</th>
                  <th>{t("common.support.col_summary")}</th>
                </tr>
              </thead>
              <tbody>
                {activity.map((entry) => (
                  <tr key={entry.id}>
                    <td data-label={t("common.support.col_time")}>{formatTimestamp(entry.timestamp)}</td>
                    <td data-label={t("common.support.col_actor")}>{entry.actor}</td>
                    <td data-label={t("common.support.col_summary")}>
                      <Quoted text={entry.summary} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <OperatorSupportReadDrawer
        grant={reading}
        onClose={() => {
          setReading(null);
          void refresh();
        }}
      />
    </VStack>
  );
}
