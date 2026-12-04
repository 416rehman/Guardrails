// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useEffect, useState } from "react";
import { api } from "@grdr/api";
import { Banner, Button, EmptyState, GrdrIcon, VStack } from "@grdr/ui";
import { OperatorUpgradePreflight } from "./OperatorUpgradePreflight";
import type { ExtendedOperatorRouteId } from "./operatorRoutes";
import type { OperatorSnapshot } from "./queries";

type PreflightPhase =
  | { kind: "idle" }
  | { kind: "busy" }
  | { kind: "ok"; message: string }
  | { kind: "error"; message: string };

export function OperatorUpgradesView({
  snapshot,
  onNavigate,
  onMutated,
}: {
  snapshot: OperatorSnapshot;
  onNavigate: (route: ExtendedOperatorRouteId) => void;
  onMutated: () => Promise<void>;
}) {
  const opState = snapshot.operatorState;
  const [targetVersion, setTargetVersion] = useState(
    () => opState.target_version || snapshot.health.version,
  );
  const [phase, setPhase] = useState<PreflightPhase>({ kind: "idle" });

  useEffect(() => {
    setTargetVersion(opState.target_version || snapshot.health.version);
  }, [opState.target_version, snapshot.health.version]);

  async function runPreflight() {
    setPhase({ kind: "busy" });
    try {
      const res = await api.runUpgradePreflight({ target_version: targetVersion });
      setPhase({
        kind: "ok",
        message: res.overall_compatible
          ? `Preflight for v${res.target_version} passed compatibility gates.`
          : `Preflight for v${res.target_version} reported warnings requiring operator review.`,
      });
      await onMutated();
    } catch (err) {
      setPhase({
        kind: "error",
        message: err instanceof Error ? err.message : "Preflight check failed",
      });
    }
  }

  if (snapshot.signIn === "browser") {
    return (
      <EmptyState
        title="Release preflight requires a dedicated operator credential"
        description="Compatibility preflight and release upgrades run with a dedicated operator bearer token or via the host CLI. Runtime configuration revisions are managed in Settings."
        icon={<GrdrIcon name="shield-check" size={22} />}
        actions={
          <Button
            size="sm"
            variant="primary"
            label="Open runtime settings"
            endContent={<GrdrIcon name="arrow-right" size={13} />}
            onClick={() => onNavigate("op-settings")}
          />
        }
      />
    );
  }

  return (
    <VStack gap={4}>
      {phase.kind === "ok" && <Banner status="info" title={phase.message} collapsible={false} />}
      {phase.kind === "error" && <Banner status="error" title={phase.message} collapsible={false} />}

      <OperatorUpgradePreflight
        targetVersion={targetVersion}
        onChangeTargetVersion={setTargetVersion}
        overallCompatible={opState.overall_compatible}
        opTargetVersion={opState.target_version}
        preflightMatrix={opState.preflight_matrix}
        busy={phase.kind === "busy"}
        onRunPreflight={() => void runPreflight()}
      />
    </VStack>
  );
}
