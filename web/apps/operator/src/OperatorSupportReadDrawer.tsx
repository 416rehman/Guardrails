// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { api, type OverviewResponse, type SupportGrant } from "@grdr/api";
import { formatTimestamp, t, type MessageKey } from "@grdr/i18n";
import { Quoted, ViewStateFrame } from "@grdr/kit";
import { Button, Heading, Text, UiSdkDrawer, VStack } from "@grdr/ui";
import { OPERATOR_SCOPE } from "./queries";

const COUNTS: { label: MessageKey; value: (o: OverviewResponse) => number | undefined }[] = [
  { label: "operator.support.count_devices", value: (o) => o.total_devices },
  { label: "operator.support.count_devices_online", value: (o) => o.online_devices },
  { label: "operator.support.count_agents", value: (o) => o.total_agents },
  { label: "operator.support.count_mcp_servers", value: (o) => o.total_mcp_servers },
  { label: "operator.support.count_active_sessions", value: (o) => o.active_sessions },
  { label: "operator.support.count_waiting_approvals", value: (o) => o.pending_approvals },
  { label: "operator.support.count_open_findings", value: (o) => o.open_findings },
  { label: "operator.support.count_open_incidents", value: (o) => o.open_incidents },
];

function OverviewCounts({ grant }: { grant: SupportGrant }) {
  const overview = useQuery({
    queryKey: [OPERATOR_SCOPE, "support", "overview", grant.grant_id],
    queryFn: () => api.getOrganisationOverview(grant.grant_id),
  });
  if (overview.isPending) {
    return <ViewStateFrame state="loading" title={t("operator.support.overview_loading")} />;
  }
  if (overview.isError) {
    return (
      <ViewStateFrame
        state="error"
        title={t("operator.support.overview_error")}
        actions={<Button size="sm" label={t("kit.view_state.retry")} onClick={() => void overview.refetch()} />}
      />
    );
  }
  return (
    <VStack gap={0}>
      {COUNTS.map(({ label, value }) => (
        <div key={label} className="kv-row">
          <Text color="secondary">{t(label)}</Text>
          <Text weight="semibold">{String(value(overview.data) ?? 0)}</Text>
        </div>
      ))}
    </VStack>
  );
}

function AuditLog({ grant }: { grant: SupportGrant }) {
  const audit = useInfiniteQuery({
    queryKey: [OPERATOR_SCOPE, "support", "audit", grant.grant_id],
    queryFn: ({ pageParam }) => api.listOrganisationAuditEvents(grant.grant_id, pageParam),
    initialPageParam: "",
    getNextPageParam: (last) => (last.page_info.has_more ? last.page_info.next_page_token : undefined),
  });
  const entries = audit.data?.pages.flatMap((page) => page.items) ?? [];
  if (audit.isPending) {
    return <ViewStateFrame state="loading" title={t("operator.support.audit_loading")} />;
  }
  if (audit.isError) {
    return (
      <ViewStateFrame
        state="error"
        title={t("operator.support.audit_error")}
        actions={<Button size="sm" label={t("kit.view_state.retry")} onClick={() => void audit.refetch()} />}
      />
    );
  }
  if (entries.length === 0) {
    return (
      <ViewStateFrame
        state="empty"
        title={t("operator.support.audit_empty_title")}
        description={t("operator.support.audit_empty_description")}
      />
    );
  }
  return (
    <VStack gap={2}>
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
            {entries.map((entry) => (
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
      {audit.hasNextPage && (
        <Button
          size="sm"
          label={t("operator.support.audit_older")}
          isDisabled={audit.isFetchingNextPage}
          onClick={() => void audit.fetchNextPage()}
        />
      )}
    </VStack>
  );
}

/** What an active grant lets its holder read: the organisation's counts and its audit log. */
export function OperatorSupportReadDrawer({ grant, onClose }: { grant: SupportGrant | null; onClose: () => void }) {
  return (
    <UiSdkDrawer
      open={grant !== null}
      onClose={onClose}
      title={grant ? t("operator.support.read_title", { org: grant.org_id }) : t("operator.support.read_title_fallback")}
      description={
        grant
          ? t("operator.support.read_description", { ticket: grant.ticket_ref, until: formatTimestamp(grant.expires_at) })
          : undefined
      }
    >
      {grant && (
        <VStack gap={4}>
          <VStack gap={1}>
            <Heading level={3}>{t("operator.support.read_overview")}</Heading>
            <OverviewCounts grant={grant} />
          </VStack>
          <VStack gap={1}>
            <Heading level={3}>{t("operator.support.read_audit")}</Heading>
            <AuditLog grant={grant} />
          </VStack>
        </VStack>
      )}
    </UiSdkDrawer>
  );
}
