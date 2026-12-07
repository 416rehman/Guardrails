// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { capitalizeLabel, formatTimestamp } from "@grdr/i18n";
import { EmptyState, GrdrIcon, Heading, StatusInline } from "@grdr/ui";
import type { OperatorSnapshot } from "./queries";

function statusTone(state: string): "allow" | "ask" | "block" | "neutral" {
  switch (state) {
    case "applied":
    case "passed":
      return "allow";
    case "draft":
    case "validated":
    case "applying":
    case "running":
      return "ask";
    case "failed":
    case "rolled_back":
      return "block";
    default:
      return "neutral";
  }
}

export function OperatorAuditView({ snapshot }: { snapshot: OperatorSnapshot }) {
  const entries = [
    ...snapshot.operatorState.revisions.map((revision) => ({
      id: revision.revision_id,
      time: revision.applied_at ?? revision.created_at,
      kind: "Configuration revision",
      rawState: revision.state,
      status: capitalizeLabel(revision.state.replace(/_/g, " ")),
      actor: revision.author,
      summary: revision.summary,
    })),
    ...snapshot.operatorState.drills.map((drill) => ({
      id: drill.drill_id,
      time: drill.executed_at,
      kind: `${capitalizeLabel(drill.kind)} drill`,
      rawState: drill.status,
      status: capitalizeLabel(drill.status.replace(/_/g, " ")),
      actor: drill.actor,
      summary: drill.note,
    })),
  ].sort((left, right) => right.time.localeCompare(left.time));

  return (
    <section className="ledger-section">
      <div className="ledger-header">
        <Heading level={2}>Deployment activity</Heading>
      </div>
      {entries.length === 0 ? (
        <EmptyState
          title="No deployment activity"
          description="Recorded deployment changes will appear here."
          icon={<GrdrIcon name="file-text" size={20} />}
        />
      ) : (
        <div className="table-wrap">
          <table className="table responsive-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Activity</th>
                <th>Status</th>
                <th>Actor</th>
                <th>Summary</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((entry) => (
                <tr key={entry.id}>
                  <td data-label="Time">{formatTimestamp(entry.time)}</td>
                  <td data-label="Activity">{entry.kind}</td>
                  <td data-label="Status">
                    <StatusInline tone={statusTone(entry.rawState)} dot label={entry.status} />
                  </td>
                  <td data-label="Actor">{entry.actor}</td>
                  <td data-label="Summary">{entry.summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
