// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, getApiToken, type SupportAccess, type SupportGrant, type SupportGrantState } from "@grdr/api";
import { formatTimestamp } from "@grdr/i18n";
import { Quoted } from "@grdr/kit";
import {
  Banner,
  Button,
  Card,
  EmptyState,
  GrdrIcon,
  Heading,
  HStack,
  StatusInline,
  Switch,
  Text,
  VStack,
} from "@grdr/ui";
import { consoleQueryKeys } from "../queries";

type Action = "approve" | "deny" | "revoke";

const STATE_LABEL: Record<SupportGrantState, string> = {
  pending: "Waiting for you",
  active: "Active",
  expired: "Ended",
  denied: "Declined",
  withdrawn: "Withdrawn",
  revoked: "Revoked",
};

const STATE_TONE: Record<SupportGrantState, "allow" | "ask" | "block" | "neutral"> = {
  pending: "ask",
  active: "block",
  expired: "neutral",
  denied: "neutral",
  withdrawn: "neutral",
  revoked: "neutral",
};

function kindLabel(grant: SupportGrant): string {
  return grant.kind === "break_glass" ? "Emergency access" : "Support access";
}

function usesPasskey(): boolean {
  return !getApiToken();
}

export function useSupportAccess() {
  return useQuery<SupportAccess>({
    queryKey: consoleQueryKeys.supportAccess(),
    queryFn: () => api.listSupportAccess(),
    retry: false,
  });
}

/** Shown on every Console page while an operator can see this organisation's account information. */
export function SupportAccessBanner({ onReview }: { onReview: () => void }) {
  const { data } = useSupportAccess();
  const active = data?.grants.filter((grant) => grant.state === "active") ?? [];
  const pending = data?.grants.filter((grant) => grant.state === "pending" && grant.kind === "support") ?? [];
  const first = active[0];
  if (first) {
    return (
      <Banner
        status="warning"
        role="status"
        collapsible={false}
        title={`${kindLabel(first)} is on: ${first.requested_by} can see this organisation's account information until ${formatTimestamp(first.expires_at)}.`}
        description="Operator staff see settings, counts and the audit log, never session content."
        endContent={<Button size="sm" label="Review" onClick={onReview} />}
      />
    );
  }
  if (pending.length > 0) {
    return (
      <Banner
        status="info"
        role="status"
        collapsible={false}
        title={`Operator support asked for access to this organisation (${pending.length}).`}
        endContent={<Button size="sm" label="Review" onClick={onReview} />}
      />
    );
  }
  return null;
}

function GrantActions({
  grant,
  busy,
  onAct,
}: {
  grant: SupportGrant;
  busy: boolean;
  onAct: (grant: SupportGrant, action: Action) => void;
}) {
  if (grant.state === "pending") {
    return (
      <HStack gap={2}>
        {grant.kind === "support" && (
          <Button
            size="sm"
            variant="primary"
            label={`Approve for ${grant.duration_hours} hours`}
            isDisabled={busy}
            onClick={() => onAct(grant, "approve")}
          />
        )}
        <Button size="sm" label="Decline" isDisabled={busy} onClick={() => onAct(grant, "deny")} />
      </HStack>
    );
  }
  if (grant.state === "active") {
    return <Button size="sm" variant="destructive" label="End access now" isDisabled={busy} onClick={() => onAct(grant, "revoke")} />;
  }
  return null;
}

function grantTiming(grant: SupportGrant): string {
  if (grant.state === "active") return `Until ${formatTimestamp(grant.expires_at)}`;
  if (grant.state === "pending") return `Asked ${formatTimestamp(grant.requested_at)}`;
  if (grant.ended_at) return `${STATE_LABEL[grant.state]} ${formatTimestamp(grant.ended_at)} by ${grant.ended_by}`;
  if (grant.expires_at) return `Ended ${formatTimestamp(grant.expires_at)}`;
  return formatTimestamp(grant.requested_at);
}

export function SupportAccessSection() {
  const queryClient = useQueryClient();
  const query = useSupportAccess();
  const [error, setError] = useState<string>();
  const refresh = () => queryClient.invalidateQueries({ queryKey: consoleQueryKeys.supportAccess() });

  const act = useMutation({
    mutationFn: ({ grant, action }: { grant: SupportGrant; action: Action }) => {
      if (action === "approve") return api.approveSupportAccess(grant.grant_id, usesPasskey());
      if (action === "deny") return api.denySupportAccess(grant.grant_id);
      return api.revokeSupportAccess(grant.grant_id);
    },
    onMutate: () => setError(undefined),
    onError: (err) => setError(err instanceof Error ? err.message : "The change was not saved."),
    onSettled: refresh,
  });

  const breakGlass = useMutation({
    mutationFn: (allowed: boolean) => api.updateSupportAccessSettings(allowed, usesPasskey()),
    onMutate: () => setError(undefined),
    onError: (err) => setError(err instanceof Error ? err.message : "The change was not saved."),
    onSettled: refresh,
  });

  const grants = query.data?.grants ?? [];
  const busy = act.isPending || breakGlass.isPending;

  return (
    <Card padding={3}>
      <VStack gap={3}>
        <VStack gap={0}>
          <Heading level={2}>Support access</Heading>
          <Text size="sm" color="secondary">
            The people who run this server ask here before they look at this organisation's account information. Access ends on its own and every look is in your audit log.
          </Text>
        </VStack>

        {error && <Banner status="error" title={error} collapsible={false} role="alert" />}
        {query.isError && (
          <Banner
            status="error"
            title="Support access could not be loaded."
            collapsible={false}
            endContent={<Button size="sm" label="Retry" onClick={() => void query.refetch()} />}
          />
        )}

        {query.isSuccess && grants.length === 0 && (
          <EmptyState
            title="No support requests"
            description="When operator support asks for access, the request appears here for you to approve or decline."
            icon={<GrdrIcon name="shield" size={20} />}
          />
        )}

        {grants.length > 0 && (
          <div className="table-wrap">
            <table className="table responsive-table">
              <thead>
                <tr>
                  <th>Request</th>
                  <th>Status</th>
                  <th>When</th>
                  <th aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {grants.map((grant) => (
                  <tr key={grant.grant_id}>
                    <td data-label="Request">
                      <VStack gap={0}>
                        <Text weight="semibold">{`${kindLabel(grant)} for ${grant.requested_by}, ticket ${grant.ticket_ref}`}</Text>
                        <Quoted text={grant.reason} />
                        {grant.approved_by && (
                          <Text size="sm" color="secondary">{`Approved by ${grant.approved_by}`}</Text>
                        )}
                      </VStack>
                    </td>
                    <td data-label="Status">
                      <StatusInline tone={STATE_TONE[grant.state]} dot label={STATE_LABEL[grant.state]} />
                    </td>
                    <td data-label="When">{grantTiming(grant)}</td>
                    <td data-label="Actions">
                      <GrantActions grant={grant} busy={busy} onAct={(g, action) => act.mutate({ grant: g, action })} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {query.isSuccess && (
          <Switch
            label="Allow emergency access"
            description="When no one here can answer, two operator staff together can open short, time-limited access to account information. You are told at once and can end it."
            value={query.data.break_glass_allowed}
            isDisabled={busy}
            onChange={(allowed) => breakGlass.mutate(allowed)}
          />
        )}
      </VStack>
    </Card>
  );
}
