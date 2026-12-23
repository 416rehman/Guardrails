// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { LiveStreamStatus } from "@grdr/api";
import { formatTime, t } from "@grdr/i18n";
import { GrdrIcon, StatusInline, VStack } from "@grdr/ui";

/** Where the live updates stand: Live, Reconnecting, and when the last change arrived. */
export function LiveStatus({ status }: { status: LiveStreamStatus }) {
  switch (status.kind) {
    case "connecting":
      return <StatusInline tone="neutral" label={t("console.stream.connecting")} />;
    case "live":
      return (
        <StatusInline
          tone="allow"
          icon={<GrdrIcon name="radio" size={12} />}
          label={t("console.stream.live")}
        />
      );
    case "reconnecting":
      return (
        <VStack gap={0}>
          <StatusInline
            tone="ask"
            icon={<GrdrIcon name="refresh" size={12} />}
            label={t("console.stream.reconnecting_short")}
          />
          {status.updatedAt !== null && (
            <span className="tabular">
              {t("console.stream.updated", { time: formatTime(status.updatedAt) })}
            </span>
          )}
        </VStack>
      );
  }
}
