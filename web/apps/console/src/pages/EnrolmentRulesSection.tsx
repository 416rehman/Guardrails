// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { connectPost } from "@grdr/api";
import { EntityLink, Quoted } from "@grdr/kit";
import {
  Badge,
  Banner,
  Button,
  Card,
  Dialog,
  Divider,
  EmptyState,
  GrdrIcon,
  Heading,
  HStack,
  Text,
  VStack,
} from "@grdr/ui";
import { CreateEnrolmentRuleDialog } from "./EnrolmentRuleDialog";
import {
  connectService,
  describeRule,
  type EnrolmentRule,
  type EnrolmentRulesView,
} from "./EnrolmentRulesTypes";

function joinedAt(raw: string): string {
  const parsed = new Date(raw);
  return Number.isNaN(parsed.getTime()) ? raw : parsed.toLocaleString();
}

export function EnrolmentRulesSection({ onSelectDevice }: { onSelectDevice: (deviceId: string | null) => void }) {
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState<EnrolmentRule>();
  const rules = useQuery({
    queryKey: ["console", "enrolmentRules"],
    queryFn: () => connectPost<EnrolmentRulesView>(connectService + "/ListEnrolmentRules"),
  });
  const remove = useMutation({
    mutationFn: (rule: EnrolmentRule) => connectPost(connectService + "/DeleteEnrolmentRule", { id: rule.id }),
    onSuccess: async () => {
      setDeleting(undefined);
      await rules.refetch();
    },
  });
  const list = rules.data?.rules ?? [];

  return (
    <Card padding={3}>
      <VStack gap={3}>
        <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
          <VStack gap={0}>
            <Heading level={2}>Enrolment rules</Heading>
            <Text size="sm" color="secondary">
              Choose which pipelines, clusters and machines join without an administrator token. Each join is recorded.
            </Text>
          </VStack>
          <Button
            variant="secondary"
            size="sm"
            label="New rule"
            isDisabled={!rules.data}
            onClick={() => setCreating(true)}
          />
        </HStack>
        <Divider />
        {rules.isPending && <Text size="sm" color="secondary">Loading enrolment rules.</Text>}
        {rules.isError && (
          <Banner
            status="error"
            title="Unable to load enrolment rules"
            collapsible={false}
            endContent={<Button variant="secondary" size="sm" label="Retry" onClick={() => void rules.refetch()} />}
          />
        )}
        {rules.data && list.length === 0 && (
          <EmptyState
            title="No machine can join on its own yet"
            description="Add a rule to let a CI pipeline, cluster workload or attested machine enrol with only its own identity."
            icon={<GrdrIcon name="key-round" size={20} />}
          />
        )}
        {list.map((rule) => (
          <VStack key={rule.id} gap={1}>
            <HStack justify="between" align="start" style={{ flexWrap: "wrap", gap: 8 }}>
              <VStack gap={0} style={{ flex: "1 1 240px", minInlineSize: 0 }}>
                <HStack gap={2} align="center">
                  <Text weight="semibold">{rule.name}</Text>
                  <Badge
                    variant="neutral"
                    label={rule.kind === "workload_oidc" ? "Workload" : "Hardware"}
                  />
                  <Badge variant="neutral" label={`${rule.total_joins} joined`} />
                </HStack>
                {rule.description && <Text size="sm" color="secondary">{rule.description}</Text>}
                <Quoted text={describeRule(rule)} />
              </VStack>
              <Button variant="secondary" size="sm" label="Delete" onClick={() => { remove.reset(); setDeleting(rule); }} />
            </HStack>
            {rule.last_joins.length === 0 ? (
              <Text size="sm" color="secondary">No joins yet.</Text>
            ) : (
              <VStack gap={0}>
                {rule.last_joins.map((join) => (
                  <HStack key={join.device_id} gap={2} align="center" style={{ flexWrap: "wrap" }}>
                    <EntityLink kind="device" id={join.device_id} label={join.hostname} onSelect={() => onSelectDevice(join.device_id)} />
                    <Quoted text={join.subject ? `${join.identity_summary} as ${join.subject}` : join.identity_summary} />
                    <Text size="sm" color="secondary">{`at ${joinedAt(join.joined_at)}`}</Text>
                  </HStack>
                ))}
              </VStack>
            )}
          </VStack>
        ))}
      </VStack>

      {creating && rules.data && (
        <CreateEnrolmentRuleDialog
          view={rules.data}
          onClose={() => setCreating(false)}
          onCreated={() => {
            setCreating(false);
            void rules.refetch();
          }}
        />
      )}
      <Dialog
        isOpen={deleting !== undefined}
        onOpenChange={(open) => {
          if (!open && !remove.isPending) setDeleting(undefined);
        }}
        purpose="required"
        width={480}
        padding={4}
        aria-label="Delete enrolment rule"
      >
        {deleting && (
          <VStack gap={3}>
            <Heading level={2}>Delete this rule?</Heading>
            <Text size="sm" color="secondary">
              {`New workloads and machines that only this rule admits will be refused. The ${deleting.total_joins} already enrolled keep their device credential until you revoke them.`}
            </Text>
            {remove.isError && <Banner status="error" title={remove.error.message} collapsible={false} />}
            <HStack justify="end" gap={2}>
              <Button variant="secondary" size="sm" label="Cancel" isDisabled={remove.isPending} onClick={() => setDeleting(undefined)} />
              <Button variant="destructive" size="sm" label="Delete rule" isDisabled={remove.isPending} onClick={() => remove.mutate(deleting)} />
            </HStack>
          </VStack>
        )}
      </Dialog>
    </Card>
  );
}
