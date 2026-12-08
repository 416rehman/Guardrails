// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type SupportGrant, type SupportGrantKind, type SupportGrantState } from "@grdr/api";
import { formatTimestamp } from "@grdr/i18n";
import { Quoted } from "@grdr/kit";
import {
  Banner,
  Button,
  Card,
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
import { OperatorSupportReadDrawer } from "./OperatorSupportReadDrawer";
import { OPERATOR_SCOPE, type OperatorSessionSnapshot } from "./queries";

const SUPPORT_KEY = [OPERATOR_SCOPE, "support"] as const;

const KIND_OPTIONS: { value: SupportGrantKind; label: string }[] = [
  { value: "support", label: "Support access (the organisation approves)" },
  { value: "break_glass", label: "Emergency access (a second operator approves)" },
];

const STATE_LABEL: Record<SupportGrantState, string> = {
  pending: "Waiting for approval",
  active: "Active",
  expired: "Ended",
  lapsed: "No answer",
  denied: "Declined",
  withdrawn: "Withdrawn",
  revoked: "Revoked",
  unknown: "Unknown state",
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

/** Scopes that let an operator end any break-glass access: the security on-call rota. */
const ON_CALL_SCOPES = ["operator:break_glass", "operator:*"];
/** Scopes that allow requesting, ending, or reading under operator support grants. */
const SUPPORT_SCOPES = ["operator:support", "operator:*"];
const BOOTSTRAP_PRINCIPAL_ID = "opr_bootstrap_owner";

interface RequestDraft {
  org_id: string;
  kind: SupportGrantKind;
  ticket_ref: string;
  reason: string;
  /** Hours asked for; 0 until the operator picks one, which means the server's default. */
  duration_hours: number;
}

type GrantAction = { grant: SupportGrant; action: "end" | "open" | "revoke" | "read" };

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : "The change was not saved.";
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
      label: `${h} ${h === 1 ? "hour" : "hours"}${h === defaultHours ? " (default)" : ""}`,
    }));
}

function grantWhen(grant: SupportGrant): string {
  if (grant.state === "active") return `Until ${formatTimestamp(grant.expires_at)}`;
  if (grant.ended_at) return `Ended ${formatTimestamp(grant.ended_at)}`;
  return `Asked ${formatTimestamp(grant.requested_at)}`;
}

function readsText(grant: SupportGrant): string | null {
  if (grant.read_count === 0) return null;
  const times = grant.read_count === 1 ? "once" : `${grant.read_count} times`;
  return `Read ${times}, last ${formatTimestamp(grant.last_read_at)}`;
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
  return (
    <HStack gap={2} style={{ flexWrap: "wrap" }}>
      {canRead && (
        <Button size="sm" variant="primary" label="View organisation" isDisabled={busy} onClick={() => onAct({ grant, action: "read" })} />
      )}
      {canOpen && (
        <Button size="sm" variant="primary" label="Approve emergency access" isDisabled={busy} onClick={() => onAct({ grant, action: "open" })} />
      )}
      {canEnd && (
        <Button size="sm" label={grant.state === "pending" ? "Withdraw" : "End access"} isDisabled={busy} onClick={() => onAct({ grant, action: "end" })} />
      )}
      {canRevoke && (
        <Button size="sm" label="End emergency access" isDisabled={busy} onClick={() => onAct({ grant, action: "revoke" })} />
      )}
    </HStack>
  );
}

export function OperatorSupportView({ snapshot }: { snapshot: Pick<OperatorSessionSnapshot, "signIn" | "session"> }) {
  const queryClient = useQueryClient();
  const passkey = snapshot.signIn === "browser";
  const scopes = snapshot.session?.account.scopes ?? [];
  const onCall = scopes.some((scope) => ON_CALL_SCOPES.includes(scope));
  const canSupport = snapshot.signIn === "bearer" || scopes.some((scope) => SUPPORT_SCOPES.includes(scope));
  const [draft, setDraft] = useState<RequestDraft>({ org_id: "", kind: "support", ticket_ref: "", reason: "", duration_hours: 0 });
  const [error, setError] = useState<string>();
  const [reading, setReading] = useState<SupportGrant | null>(null);

  const query = useQuery({ queryKey: SUPPORT_KEY, queryFn: () => api.listSupportGrants() });
  const me = query.data?.caller_id || snapshot.session?.account.id || null;
  const bootstrap =
    (me ?? "").toLowerCase() === BOOTSTRAP_PRINCIPAL_ID ||
    (snapshot.session?.account.id ?? "").toLowerCase() === BOOTSTRAP_PRINCIPAL_ID;
  const organisation = draft.org_id || query.data?.served_org_id || "";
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
                <Heading level={2}>Ask for support access</Heading>
                <Text size="sm" color="secondary">
                  Support access shows an organisation's counts and audit log for a limited time, never its session content. The organisation sees your name, ticket and reason, and its audit log records what you read.
                </Text>
              </VStack>
              {error && <Banner status="error" title={error} collapsible={false} role="alert" />}
              <HStack gap={3} align="end" style={{ flexWrap: "wrap" }}>
                <TextInput
                  label="Organisation"
                  placeholder="org-default"
                  value={organisation}
                  onChange={(org_id) => setDraft({ ...draft, org_id })}
                />
                <GrdrSelect
                  label="Kind"
                  value={draft.kind}
                  options={KIND_OPTIONS}
                  onChange={(kind) => setDraft({ ...draft, kind: kind as SupportGrantKind })}
                />
                {!emergency && durations.length > 0 && (
                  <GrdrSelect
                    label="Duration"
                    value={String(draft.duration_hours || defaultHours)}
                    options={durations}
                    onChange={(hours) => setDraft({ ...draft, duration_hours: Number(hours) })}
                  />
                )}
                <TextInput
                  label="Ticket"
                  placeholder="SUP-1042"
                  value={draft.ticket_ref}
                  onChange={(ticket_ref) => setDraft({ ...draft, ticket_ref })}
                />
              </HStack>
              {emergency && (
                <Text size="sm" color="secondary">
                  {`Emergency access lasts ${query.data?.break_glass_hours ?? 0} hours. A second operator opens it with their passkey, and the organisation is notified at once.`}
                </Text>
              )}
              <TextInput
                label="Reason the organisation will read"
                placeholder="Device check-ins have failed since the last upgrade."
                value={draft.reason}
                onChange={(reason) => setDraft({ ...draft, reason })}
                width="100%"
              />
              <HStack>
                <Button type="submit" variant="primary" label="Send request" isDisabled={!canSubmit || busy} />
              </HStack>
            </VStack>
          </form>
        </Card>
      )}
      {!canSupport && error && <Banner status="error" title={error} collapsible={false} role="alert" />}

      <section className="ledger-section">
        <div className="ledger-header">
          <Heading level={2}>Support grants</Heading>
        </div>
        {query.isPending && (
          <StatusInline tone="neutral" icon={<GrdrIcon name="refresh" size={14} />} label="Loading support grants..." />
        )}
        {query.isError && (
          <Banner
            status="error"
            title="Support grants could not be loaded."
            collapsible={false}
            endContent={<Button size="sm" label="Retry" onClick={() => void query.refetch()} />}
          />
        )}
        {query.isSuccess && (grants.length === 0 ? (
          <EmptyState
            title="No support grants"
            description="Requests you and other operators send appear here with their approval state."
            icon={<GrdrIcon name="shield" size={20} />}
          />
        ) : (
          <div className="table-wrap">
            <table className="table responsive-table">
              <thead>
                <tr>
                  <th>Organisation</th>
                  <th>Request</th>
                  <th>Status</th>
                  <th>When</th>
                  <th aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {grants.map((grant) => (
                  <tr key={grant.grant_id}>
                    <td data-label="Organisation" className="mono">{grant.org_id}</td>
                    <td data-label="Request">
                      <VStack gap={0}>
                        <Text weight="semibold">{`${grant.kind === "break_glass" ? "Emergency" : "Support"} access for ${grant.requested_by}, ticket ${grant.ticket_ref}`}</Text>
                        <Quoted text={grant.reason} />
                        {readsText(grant) && (
                          <Text size="sm" color="secondary">
                            {readsText(grant)}
                          </Text>
                        )}
                      </VStack>
                    </td>
                    <td data-label="Status">
                      <StatusInline tone={STATE_TONE[grant.state]} dot label={STATE_LABEL[grant.state]} />
                    </td>
                    <td data-label="When">{grantWhen(grant)}</td>
                    <td data-label="Actions">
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
        ))}
      </section>

      <section className="ledger-section">
        <div className="ledger-header">
          <Heading level={2}>Support activity</Heading>
        </div>
        {query.isError && (
          <Banner status="error" title="Support activity could not be loaded." collapsible={false} />
        )}
        {query.isSuccess && ((query.data?.activity.length ?? 0) === 0 ? (
          <EmptyState
            title="No support activity"
            description="Requests, approvals and the first read of each kind under a grant are recorded here and in the organisation's audit log."
            icon={<GrdrIcon name="file-text" size={20} />}
          />
        ) : (
          <div className="table-wrap">
            <table className="table responsive-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Actor</th>
                  <th>Summary</th>
                </tr>
              </thead>
              <tbody>
                {(query.data?.activity ?? []).map((entry) => (
                  <tr key={entry.id}>
                    <td data-label="Time">{formatTimestamp(entry.timestamp)}</td>
                    <td data-label="Actor">{entry.actor}</td>
                    <td data-label="Summary">
                      <Quoted text={entry.summary} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ))}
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
