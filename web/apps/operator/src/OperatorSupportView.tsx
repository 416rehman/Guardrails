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
import { OPERATOR_SCOPE, type OperatorSnapshot } from "./queries";

const SUPPORT_KEY = [OPERATOR_SCOPE, "support"] as const;

const KIND_OPTIONS: { value: SupportGrantKind; label: string }[] = [
  { value: "support", label: "Support access (the organisation approves)" },
  { value: "break_glass", label: "Emergency access (a second operator approves)" },
];

const STATE_LABEL: Record<SupportGrantState, string> = {
  pending: "Waiting for approval",
  active: "Active",
  expired: "Ended",
  denied: "Declined",
  withdrawn: "Withdrawn",
  revoked: "Revoked",
};

const STATE_TONE: Record<SupportGrantState, "allow" | "ask" | "block" | "neutral"> = {
  pending: "ask",
  active: "allow",
  expired: "neutral",
  denied: "block",
  withdrawn: "neutral",
  revoked: "block",
};

interface RequestDraft {
  org_id: string;
  kind: SupportGrantKind;
  ticket_ref: string;
  reason: string;
}

type GrantAction = { grant: SupportGrant; action: "end" | "open" };

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : "The change was not saved.";
}

function GrantRowActions({
  grant,
  me,
  busy,
  onAct,
}: {
  grant: SupportGrant;
  me: string | null;
  busy: boolean;
  onAct: (action: GrantAction) => void;
}) {
  const mine = me !== null && grant.requested_by === me;
  const canOpen = grant.state === "pending" && grant.kind === "break_glass" && !mine;
  const canEnd = mine && (grant.state === "pending" || grant.state === "active");
  return (
    <HStack gap={2}>
      {canOpen && (
        <Button size="sm" variant="primary" label="Approve emergency access" isDisabled={busy} onClick={() => onAct({ grant, action: "open" })} />
      )}
      {canEnd && (
        <Button size="sm" label={grant.state === "pending" ? "Withdraw" : "End access"} isDisabled={busy} onClick={() => onAct({ grant, action: "end" })} />
      )}
    </HStack>
  );
}

export function OperatorSupportView({ snapshot }: { snapshot: OperatorSnapshot }) {
  const queryClient = useQueryClient();
  const me = snapshot.session?.account.id ?? null;
  const passkey = snapshot.signIn === "browser";
  const [draft, setDraft] = useState<RequestDraft>({ org_id: "", kind: "support", ticket_ref: "", reason: "" });
  const [error, setError] = useState<string>();

  const query = useQuery({ queryKey: SUPPORT_KEY, queryFn: () => api.listSupportGrants() });
  const lastOrganisation = query.data?.grants[0]?.org_id ?? "";
  const organisation = draft.org_id || lastOrganisation;
  const refresh = () => queryClient.invalidateQueries({ queryKey: SUPPORT_KEY });

  const request = useMutation({
    mutationFn: () => api.requestSupportAccess({ ...draft, org_id: organisation, duration_hours: 0 }),
    onMutate: () => setError(undefined),
    onSuccess: () => setDraft((current) => ({ ...current, ticket_ref: "", reason: "" })),
    onError: (err) => setError(errorText(err)),
    onSettled: refresh,
  });

  const act = useMutation({
    mutationFn: ({ grant, action }: GrantAction) =>
      action === "open" ? api.approveBreakGlass(grant.grant_id, passkey) : api.endSupportAccess(grant.grant_id),
    onMutate: () => setError(undefined),
    onError: (err) => setError(errorText(err)),
    onSettled: refresh,
  });

  const grants = query.data?.grants ?? [];
  const busy = request.isPending || act.isPending;
  const canSubmit = organisation.trim() !== "" && draft.ticket_ref.trim() !== "" && draft.reason.trim() !== "";

  return (
    <VStack gap={4}>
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
                Support access shows an organisation's settings, counts and audit log for a limited time, never its session content. The organisation sees your name, ticket and reason, and every look is recorded in its audit log.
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
              <TextInput
                label="Ticket"
                placeholder="SUP-1042"
                value={draft.ticket_ref}
                onChange={(ticket_ref) => setDraft({ ...draft, ticket_ref })}
              />
            </HStack>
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

      <section className="ledger-section">
        <div className="ledger-header">
          <Heading level={2}>Support grants</Heading>
        </div>
        {query.isError && (
          <Banner
            status="error"
            title="Support grants could not be loaded."
            collapsible={false}
            endContent={<Button size="sm" label="Retry" onClick={() => void query.refetch()} />}
          />
        )}
        {query.isSuccess && grants.length === 0 ? (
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
                      </VStack>
                    </td>
                    <td data-label="Status">
                      <StatusInline tone={STATE_TONE[grant.state]} dot label={STATE_LABEL[grant.state]} />
                    </td>
                    <td data-label="When">
                      {grant.state === "active" ? `Until ${formatTimestamp(grant.expires_at)}` : formatTimestamp(grant.requested_at)}
                    </td>
                    <td data-label="Actions">
                      <GrantRowActions grant={grant} me={me} busy={busy} onAct={(action) => act.mutate(action)} />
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
          <Heading level={2}>Support activity</Heading>
        </div>
        {(query.data?.activity.length ?? 0) === 0 ? (
          <EmptyState
            title="No support activity"
            description="Requests, approvals and every look under a grant are recorded here and in the organisation's audit log."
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
        )}
      </section>
    </VStack>
  );
}
