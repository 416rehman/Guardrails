// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { presentProvenance } from "@grdr/i18n";
import { GrdrIcon, StatusInline, iconKeyToName, useGrdrLocale } from "@grdr/ui";

export function ProvenanceBadge({ source }: { source: string | undefined }) {
  const { locale } = useGrdrLocale();
  const { label, iconKey, tone } = presentProvenance(source, locale);
  return (
    <StatusInline
      label={label}
      icon={<GrdrIcon name={iconKeyToName(iconKey)} size={12} />}
      tone={tone === "success" ? "allow" : tone === "warning" ? "ask" : "neutral"}
    />
  );
}
