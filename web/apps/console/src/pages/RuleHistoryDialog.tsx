// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useEffect, useState } from "react";
import { api, type AuditEntry, type PolicyRule, type PolicyRuleSnapshot } from "@grdr/api";
import { formatTimestamp, t } from "@grdr/i18n";
import { Button, Dialog, GrdrIcon, Heading, HStack, IconButton, Text, VStack } from "@grdr/ui";

const wrap = { overflowWrap: "anywhere" } as const;

type HistoryState =
  | { status: "loading"; entries: AuditEntry[] }
  | { status: "ready"; entries: AuditEntry[]; nextPageToken: string }
  | { status: "error"; entries: AuditEntry[] };

function snapshot(rule: PolicyRuleSnapshot) {
  return {
    title: rule.title,
    description: rule.description,
    mode: rule.mode,
    min_grade: rule.min_grade,
    enabled: rule.enabled,
    locked: rule.locked,
    matcher: rule.matcher,
    reason_template: rule.reason_template,
    cedar: rule.cedar,
  };
}

function RuleSnapshot({ label, rule }: { label: string; rule?: PolicyRuleSnapshot }) {
  return (
    <VStack gap={1} style={{ flex: "1 1 15rem", minWidth: 0 }}>
      <Heading level={3}>{label}</Heading>
      {rule ? (
        <pre className="mono" style={{ ...wrap, margin: 0, whiteSpace: "pre-wrap" }}>
          {JSON.stringify(snapshot(rule), null, 2)}
        </pre>
      ) : (
        <Text size="sm" color="secondary">
          {t("console.policy.history_no_rule")}
        </Text>
      )}
    </VStack>
  );
}

function HistoryEntry({ entry }: { entry: AuditEntry }) {
  const [expanded, setExpanded] = useState(false);
  const change = entry.policy_change;
  const entryDetailArgs = {
    summary: entry.summary,
    timestamp: formatTimestamp(entry.timestamp) || entry.timestamp,
    change: change?.change_id || entry.id,
  };
  return (
    <VStack gap={2} style={{ ...wrap, minWidth: 0 }}>
      <Text>{entry.summary}</Text>
      <HStack gap={2} align="center" style={{ flexWrap: "wrap" }}>
        <Text size="sm" color="secondary">{entry.actor}</Text>
        <Text size="sm" color="secondary">{formatTimestamp(entry.timestamp)}</Text>
        {change && (
          <Button
            size="sm"
            variant="ghost"
            label={expanded ? t("console.policy.history_hide") : t("console.policy.history_details")}
            aria-label={
              expanded
                ? t("console.policy.history_hide_entry", entryDetailArgs)
                : t("console.policy.history_details_entry", entryDetailArgs)
            }
            onClick={() => setExpanded(!expanded)}
            aria-expanded={expanded}
          />
        )}
      </HStack>
      {change && expanded && (
        <VStack gap={2} style={{ minWidth: 0 }}>
          <Text size="sm">{t("console.policy.history_source", { value: change.source })}</Text>
          {change.source_ref && <Text size="sm">{change.source_ref}</Text>}
          {change.approver && (
            <Text size="sm">{t("console.policy.history_approver", { value: change.approver })}</Text>
          )}
          <Text size="sm">{t("console.policy.history_change", { value: change.change_id })}</Text>
          {change.revision_digest && (
            <Text size="sm">{t("console.policy.history_revision", { value: change.revision_digest })}</Text>
          )}
          <HStack gap={3} align="start" style={{ flexWrap: "wrap" }}>
            <RuleSnapshot label={t("console.policy.history_before")} rule={change.before} />
            <RuleSnapshot label={t("console.policy.history_after")} rule={change.after} />
          </HStack>
        </VStack>
      )}
    </VStack>
  );
}

export function RuleHistoryDialog({ rule, onClose }: { rule: PolicyRule; onClose: () => void }) {
  const [history, setHistory] = useState<HistoryState>({ status: "loading", entries: [] });
  const [request, setRequest] = useState({ pageToken: "" });

  useEffect(() => {
    let active = true;
    const target = rule.id.replace(/[\\"]/g, "\\$&");
    void api
      .listAuditEventsPage({
        filter: `target = "${target}" AND kind : "policy."`,
        page_token: request.pageToken,
      })
      .then(
        (page) => {
          if (!active) return;
          setHistory((current) => ({
            status: "ready",
            entries: request.pageToken ? [...current.entries, ...page.items] : page.items,
            nextPageToken: page.page_info.next_page_token,
          }));
        },
        () => {
          if (!active) return;
          setHistory((current) => ({ status: "error", entries: current.entries }));
        },
      );
    return () => {
      active = false;
    };
  }, [rule.id, request]);

  function load(pageToken: string) {
    setHistory((current) => ({ status: "loading", entries: current.entries }));
    setRequest({ pageToken });
  }

  return (
    <Dialog
      isOpen
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      purpose="form"
      width={640}
      maxHeight="75dvh"
      padding={4}
      aria-label={t("console.policy.history_open")}
    >
      <VStack gap={3} minHeight={0} style={{ flex: "1 1 auto", minWidth: 0 }}>
        <HStack justify="between" align="start" gap={2} style={{ flexShrink: 0 }}>
          <VStack gap={1} style={{ ...wrap, minWidth: 0 }}>
            <Heading level={2}>{t("console.policy.history_open")}</Heading>
            <Text color="secondary">{rule.title}</Text>
          </VStack>
          <IconButton
            label={t("console.policy.history_close")}
            icon={<GrdrIcon name="x" size={16} />}
            size="sm"
            variant="ghost"
            onClick={onClose}
          />
        </HStack>
        <VStack
          minHeight={0}
          isScrollable
          role="region"
          aria-label={t("console.policy.history_entries")}
          tabIndex={0}
          style={{ flex: "1 1 auto", overflowX: "hidden", minWidth: 0 }}
        >
          <VStack gap={3} style={{ flexShrink: 0, minWidth: 0 }}>
            {history.entries.map((entry) => (
              <HistoryEntry key={entry.id} entry={entry} />
            ))}
            {history.status === "loading" && (
              <Text role="status">{t("console.policy.history_loading")}</Text>
            )}
            {history.status === "error" && (
              <VStack gap={2}>
                <Text role="alert">{t("console.policy.history_error")}</Text>
                <Button
                  size="sm"
                  variant="secondary"
                  label={t("console.policy.history_retry")}
                  onClick={() => load(request.pageToken)}
                />
              </VStack>
            )}
            {history.status === "ready" && history.entries.length === 0 && (
              <Text color="secondary">{t("console.policy.history_empty")}</Text>
            )}
            {history.status === "ready" && history.nextPageToken && (
              <Button
                size="sm"
                variant="secondary"
                label={t("console.policy.history_more")}
                onClick={() => load(history.nextPageToken)}
              />
            )}
          </VStack>
        </VStack>
      </VStack>
    </Dialog>
  );
}
