// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { api, type OverviewResponse, type SupportGrant } from "@grdr/api";
import { formatTimestamp } from "@grdr/i18n";
import { Quoted } from "@grdr/kit";
import { Banner, Button, EmptyState, GrdrIcon, Heading, Text, UiSdkDrawer, VStack } from "@grdr/ui";
import { OPERATOR_SCOPE } from "./queries";

const COUNTS: { label: string; value: (o: OverviewResponse) => number | undefined }[] = [
  { label: "Devices", value: (o) => o.total_devices },
  { label: "Devices online", value: (o) => o.online_devices },
  { label: "Agents", value: (o) => o.total_agents },
  { label: "MCP servers", value: (o) => o.total_mcp_servers },
  { label: "Active sessions", value: (o) => o.active_sessions },
  { label: "Waiting approvals", value: (o) => o.pending_approvals },
  { label: "Open findings", value: (o) => o.open_findings },
  { label: "Open incidents", value: (o) => o.open_incidents },
];

function OverviewCounts({ grant }: { grant: SupportGrant }) {
  const overview = useQuery({
    queryKey: [OPERATOR_SCOPE, "support", "overview", grant.grant_id],
    queryFn: () => api.getOrganisationOverview(grant.grant_id),
  });
  if (overview.isError) {
    return <Banner status="error" title="The organisation overview could not be read." collapsible={false} />;
  }
  return (
    <VStack gap={0}>
      {COUNTS.map(({ label, value }) => (
        <div key={label} className="kv-row">
          <Text color="secondary">{label}</Text>
          <Text weight="semibold">{overview.data ? String(value(overview.data) ?? 0) : "…"}</Text>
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
  if (audit.isError) {
    return <Banner status="error" title="The organisation audit log could not be read." collapsible={false} />;
  }
  if (audit.isSuccess && entries.length === 0) {
    return (
      <EmptyState
        title="No audit entries"
        description="This organisation has no audit entries yet."
        icon={<GrdrIcon name="file-text" size={20} />}
      />
    );
  }
  return (
    <VStack gap={2}>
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
            {entries.map((entry) => (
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
      {audit.hasNextPage && (
        <Button
          size="sm"
          label="Load older entries"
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
      title={grant ? `Organisation ${grant.org_id}` : "Organisation"}
      description={
        grant
          ? `Read under ticket ${grant.ticket_ref} until ${formatTimestamp(grant.expires_at)}. The organisation sees each kind of read in its audit log.`
          : undefined
      }
    >
      {grant && (
        <VStack gap={4}>
          <VStack gap={1}>
            <Heading level={3}>Overview</Heading>
            <OverviewCounts grant={grant} />
          </VStack>
          <VStack gap={1}>
            <Heading level={3}>Audit log</Heading>
            <AuditLog grant={grant} />
          </VStack>
        </VStack>
      )}
    </UiSdkDrawer>
  );
}
