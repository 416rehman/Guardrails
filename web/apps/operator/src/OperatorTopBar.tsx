// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { getApiToken, type LiveStreamStatus } from "@grdr/api";
import { t, type OperatorRouteId } from "@grdr/i18n";
import { Badge, Button, GrdrIcon, HStack, type GrdrThemeMode } from "@grdr/ui";
import { LiveStatus } from "../../console/src/components/LiveStatus";
import type { OperatorSessionSnapshot } from "./queries";

export function OperatorTopBar({
  themeMode,
  onToggleTheme,
  onRefresh,
  snapshot,
  streamStatus,
  onNavigate,
  onSignOut,
  onClearToken,
}: {
  themeMode: GrdrThemeMode;
  onToggleTheme: () => void;
  onRefresh: () => void;
  snapshot: OperatorSessionSnapshot | null;
  streamStatus: LiveStreamStatus | null;
  onNavigate: (route: OperatorRouteId) => void;
  onSignOut: () => void;
  onClearToken: () => void;
}) {
  return (
    <header className="topbar operator-context">
      <HStack gap={2} align="center" style={{ flexWrap: "wrap", rowGap: 6 }}>
        <span style={{ flexShrink: 0, display: "inline-flex" }}>
          <Badge
            variant="warning"
            className="operator-realm-badge"
            label="Operator realm"
            icon={<GrdrIcon name="lock" size={12} />}
          />
        </span>
        <span style={{ fontSize: 13 }}>{t("operator.context.banner")}</span>
      </HStack>
      <HStack gap={2} align="center" style={{ flexWrap: "wrap" }}>
        {streamStatus && <LiveStatus status={streamStatus} />}
        {snapshot?.signIn === "browser" && snapshot.deployment && snapshot.passkeys.length === 0 && (
          <Button
            label="Register passkey"
            variant="secondary"
            size="sm"
            icon={<GrdrIcon name="key-round" size={14} />}
            onClick={() => onNavigate("op.keys")}
          />
        )}
        <Button
          label="Refresh"
          variant="secondary"
          size="sm"
          icon={<GrdrIcon name="refresh" size={14} />}
          onClick={onRefresh}
        />
        <Button
          label={themeMode === "dark" ? "Light" : "Dark"}
          variant="secondary"
          size="sm"
          icon={<GrdrIcon name={themeMode === "dark" ? "sun" : "moon"} size={14} />}
          aria-label="Toggle color theme"
          onClick={onToggleTheme}
        />
        {snapshot?.signIn === "browser" && (
          <Button
            label="Sign out"
            variant="secondary"
            size="sm"
            icon={<GrdrIcon name="log-out" size={14} />}
            onClick={onSignOut}
          />
        )}
        {snapshot?.signIn === "bearer" && getApiToken() !== "" && (
          <Button
            label="Clear token"
            variant="secondary"
            size="sm"
            icon={<GrdrIcon name="log-out" size={14} />}
            onClick={onClearToken}
          />
        )}
      </HStack>
    </header>
  );
}
