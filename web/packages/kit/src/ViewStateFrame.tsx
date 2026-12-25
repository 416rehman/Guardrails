// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ReactNode } from "react";
import { t, type MessageKey } from "@grdr/i18n";
import { Banner, EmptyState, GrdrIcon, StatusInline, useGrdrLocale } from "@grdr/ui";

export type ViewStateKind =
  | "loading"
  | "ready"
  | "empty"
  | "partial"
  | "stale"
  | "lagging"
  | "unreachable"
  | "unavailable"
  | "error"
  | "read-only";

const DEFAULT_TITLE: Record<Exclude<ViewStateKind, "ready">, MessageKey> = {
  loading: "kit.view-state.loading",
  empty: "kit.view-state.empty",
  partial: "kit.view-state.partial",
  stale: "kit.view-state.stale",
  lagging: "kit.view-state.lagging",
  unreachable: "kit.view-state.unreachable",
  unavailable: "kit.view-state.requires_server",
  error: "kit.view-state.error",
  "read-only": "kit.view-state.read_only",
};

export function ViewStateFrame({
  state,
  title,
  description,
  actions,
  children,
}: {
  state: ViewStateKind;
  title?: string;
  description?: string;
  actions?: ReactNode;
  children?: ReactNode;
}) {
  const { locale } = useGrdrLocale();
  if (state === "ready") return <>{children}</>;
  const heading = title ?? t(DEFAULT_TITLE[state], undefined, locale);

  switch (state) {
    case "loading":
      return <StatusInline tone="neutral" icon={<GrdrIcon name="refresh" size={14} />} label={heading} />;
    case "empty":
    case "unavailable":
      return <EmptyState title={heading} description={description} actions={actions} />;
    case "error":
    case "unreachable":
      return (
        <Banner
          status="error"
          title={heading}
          description={description}
          collapsible={false}
          endContent={actions}
          role="alert"
        />
      );
    case "partial":
    case "stale":
    case "lagging":
    case "read-only":
      return (
        <>
          <Banner status="warning" title={heading} description={description} endContent={actions} />
          {children}
        </>
      );
  }
}
