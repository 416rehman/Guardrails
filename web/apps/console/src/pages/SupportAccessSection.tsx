// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type ActiveSupportAccess, type SupportAccess, type SupportGrant, type SupportGrantState } from "@grdr/api";
import { formatTimestamp, t, type MessageKey } from "@grdr/i18n";
import { Quoted, ViewStateFrame } from "@grdr/kit";
import {
  Banner,
  Button,
  Card,
  Heading,
  HStack,
  StatusInline,
  Switch,
  Text,
  VStack,
} from "@grdr/ui";
import { consoleQueryKeys } from "../queries";

type Action = "approve" | "deny" | "revoke";

const STATE_LABEL: Record<SupportGrantState, MessageKey> = {
  pending: "console.support.state_pending",
  active: "common.support.state_active",
  expired: "common.support.state_expired",
  lapsed: "console.support.state_lapsed",
  denied: "common.support.state_denied",
  withdrawn: "common.support.state_withdrawn",
  revoked: "common.support.state_revoked",
  unknown: "common.support.state_unknown",
};

const STATE_TONE: Record<SupportGrantState, "allow" | "ask" | "block" | "neutral"> = {
  pending: "ask",
  active: "block",
  expired: "neutral",
  lapsed: "neutral",
  denied: "neutral",
  withdrawn: "neutral",
  revoked: "neutral",
  unknown: "neutral",
};

function requestTitle(grant: SupportGrant): string {
  const key = grant.kind === "break_glass" ? "common.support.request_emergency" : "common.support.request_support";
  return t(key, { requester: grant.requested_by, ticket: grant.ticket_ref });
}

export function useSupportAccess() {
  return useQuery<SupportAccess>({
    queryKey: consoleQueryKeys.supportAccess(),
    queryFn: () => api.listSupportAccess(),
    retry: false,
  });
}

/** Active grants plus optional pending count when caller holds support:read. */
export function useActiveSupportAccess() {
  return useQuery<ActiveSupportAccess>({
    queryKey: consoleQueryKeys.activeSupportAccess(),
    queryFn: () => api.listActiveSupportAccess(),
    retry: false,
  });
}

/**
 * Shown on every Console page while an operator can see this organisation's account information.
 * Everyone sees active access. Pending count is included only when the caller holds support:read.
 */
export function SupportAccessBanner({ onReview }: { onReview: () => void }) {
  const { data } = useActiveSupportAccess();
  const active = data?.grants ?? [];
  const pendingCount = data?.pending_support_count ?? 0;
  const first = active[0];
  if (first) {
    return (
      <Banner
        status="warning"
        role="status"
        collapsible={false}
        title={t(first.kind === "break_glass" ? "console.support.banner_emergency" : "console.support.banner_support", {
          requester: first.requested_by,
          until: formatTimestamp(first.expires_at),
        })}
        description={t("console.support.banner_scope")}
        endContent={<Button size="sm" label={t("console.support.review")} onClick={onReview} />}
      />
    );
  }
  if (pendingCount > 0) {
    return (
      <Banner
        status="info"
        role="status"
        collapsible={false}
        title={t("console.support.banner_pending", { count: pendingCount })}
        endContent={<Button size="sm" label={t("console.support.review")} onClick={onReview} />}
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
  const who = { requester: grant.requested_by, ticket: grant.ticket_ref };
  if (grant.state === "pending") {
    return (
      <HStack gap={2}>
        {grant.kind === "support" && (
          <Button
            size="sm"
            variant="primary"
            label={t("console.support.approve", { hours: grant.duration_hours })}
            aria-label={t("console.support.approve_aria", { ...who, hours: grant.duration_hours })}
            isDisabled={busy}
            onClick={() => onAct(grant, "approve")}
          />
        )}
        <Button
          size="sm"
          label={t("console.support.decline")}
          aria-label={t("console.support.decline_aria", who)}
          isDisabled={busy}
          onClick={() => onAct(grant, "deny")}
        />
      </HStack>
    );
  }
  if (grant.state === "active") {
    return (
      <Button
        size="sm"
        variant="destructive"
        label={t("console.support.end_now")}
        aria-label={t("console.support.end_now_aria", who)}
        isDisabled={busy}
        onClick={() => onAct(grant, "revoke")}
      />
    );
  }
  return null;
}

function grantTiming(grant: SupportGrant): string {
  if (grant.state === "active") return t("common.support.when_until", { when: formatTimestamp(grant.expires_at) });
  if (grant.state === "pending") return t("common.support.when_asked", { when: formatTimestamp(grant.requested_at) });
  if (grant.ended_at) {
    return t("console.support.when_ended_by", { when: formatTimestamp(grant.ended_at), actor: grant.ended_by });
  }
  if (grant.expires_at) return t("common.support.when_ended", { when: formatTimestamp(grant.expires_at) });
  return formatTimestamp(grant.requested_at);
}

export function SupportAccessSection() {
  const queryClient = useQueryClient();
  const query = useSupportAccess();
  const [error, setError] = useState<string>();
  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: consoleQueryKeys.supportAccess() });
    void queryClient.invalidateQueries({ queryKey: consoleQueryKeys.activeSupportAccess() });
  };

  const act = useMutation({
    mutationFn: ({ grant, action }: { grant: SupportGrant; action: Action }) => {
      if (action === "approve") return api.approveSupportAccess(grant.grant_id);
      if (action === "deny") return api.denySupportAccess(grant.grant_id);
      return api.revokeSupportAccess(grant.grant_id);
    },
    onMutate: () => setError(undefined),
    onError: (err) => setError(err instanceof Error ? err.message : t("common.support.save_failed")),
    onSettled: refresh,
  });

  const breakGlass = useMutation({
    mutationFn: (allowed: boolean) => api.updateSupportAccessSettings(allowed),
    onMutate: () => setError(undefined),
    onError: (err) => setError(err instanceof Error ? err.message : t("common.support.save_failed")),
    onSettled: refresh,
  });

  const grants = query.data?.grants ?? [];
  const viewState = query.isPending ? "loading" : query.isError ? "error" : grants.length === 0 ? "empty" : "ready";
  const busy = act.isPending || breakGlass.isPending;

  return (
    <Card padding={3}>
      <VStack gap={3}>
        <VStack gap={0}>
          <Heading level={2}>{t("console.support.heading")}</Heading>
          <Text size="sm" color="secondary">
            {t("console.support.intro")}
          </Text>
        </VStack>

        {error && <Banner status="error" title={error} collapsible={false} role="alert" />}
        {viewState === "loading" && <ViewStateFrame state="loading" title={t("console.support.loading")} />}
        {viewState === "error" && (
          <ViewStateFrame
            state="error"
            title={t("console.support.load_error")}
            actions={<Button size="sm" label={t("kit.view-state.retry")} onClick={() => void query.refetch()} />}
          />
        )}
        {viewState === "empty" && (
          <ViewStateFrame
            state="empty"
            title={t("console.support.empty_title")}
            description={t("console.support.empty_description")}
          />
        )}

        {viewState === "ready" && (
          <div className="table-wrap">
            <table className="table responsive-table">
              <thead>
                <tr>
                  <th>{t("common.support.col_request")}</th>
                  <th>{t("common.support.col_status")}</th>
                  <th>{t("common.support.col_when")}</th>
                  <th aria-label={t("common.support.col_actions")} />
                </tr>
              </thead>
              <tbody>
                {grants.map((grant) => (
                  <tr key={grant.grant_id}>
                    <td data-label={t("common.support.col_request")}>
                      <VStack gap={0}>
                        <Text weight="semibold">{requestTitle(grant)}</Text>
                        <Quoted text={grant.reason} />
                        {grant.approved_by && (
                          <Text size="sm" color="secondary">{t("console.support.approved_by", { approver: grant.approved_by })}</Text>
                        )}
                        {grant.read_count > 0 && (
                          <Text size="sm" color="secondary">
                            {t("common.support.reads", { count: grant.read_count, when: formatTimestamp(grant.last_read_at) })}
                          </Text>
                        )}
                      </VStack>
                    </td>
                    <td data-label={t("common.support.col_status")}>
                      <StatusInline tone={STATE_TONE[grant.state]} dot label={t(STATE_LABEL[grant.state])} />
                    </td>
                    <td data-label={t("common.support.col_when")}>{grantTiming(grant)}</td>
                    <td data-label={t("common.support.col_actions")}>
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
            label={t("console.support.break_glass_label")}
            description={t("console.support.break_glass_description")}
            value={query.data.break_glass_allowed}
            isDisabled={busy}
            onChange={(allowed) => breakGlass.mutate(allowed)}
          />
        )}
      </VStack>
    </Card>
  );
}
