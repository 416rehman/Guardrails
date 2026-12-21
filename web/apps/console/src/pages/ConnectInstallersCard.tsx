// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useState } from "react";
import type { ConnectConfigResponse, InstallerSpec } from "@grdr/api";
import { formatOsName } from "@grdr/i18n";
import { Quoted } from "@grdr/kit";
import {
  Banner,
  Button,
  Card,
  EmptyState,
  GrdrIcon,
  Heading,
  HStack,
  OsIcon,
  Text,
  UiSdkSegmentedControl,
  VStack,
} from "@grdr/ui";

type InstallersView =
  | { kind: "origin-not-configured" }
  | { kind: "none-published"; origin: string }
  | { kind: "ready"; origin: string; installers: InstallerSpec[] };

interface ConnectInstallersCardProps {
  config: ConnectConfigResponse;
  copiedId: string | null;
  onCopy: (id: string, value: string) => void;
}

function installersView(config: ConnectConfigResponse): InstallersView {
  if (!config.server_origin) return { kind: "origin-not-configured" };
  if (config.installers.length === 0) {
    return { kind: "none-published", origin: config.server_origin };
  }
  return { kind: "ready", origin: config.server_origin, installers: config.installers };
}

export function ConnectInstallersCard({ config, copiedId, onCopy }: ConnectInstallersCardProps) {
  const view = installersView(config);
  return (
    <Card padding={3}>
      <VStack gap={3}>
        <HStack gap={2} align="center">
          <GrdrIcon name="terminal" size={16} />
          <Heading level={2}>Endpoint installers</Heading>
        </HStack>
        {view.kind === "origin-not-configured" && (
          <Banner
            status="warning"
            title="The server address is not configured"
            description="Machines cannot be told where to join. Set server.public_url in the server configuration (or start the server with --public-url) to the HTTPS address machines reach, then restart it."
            collapsible={false}
          />
        )}
        {view.kind === "none-published" && (
          <VStack gap={3}>
            <ServerOrigin origin={view.origin} />
            <EmptyState
              title="No endpoint installers to list"
              description="Set server.release_manifest to the release-manifest.json published with this release, then restart the server. The release must list a macOS package, a Windows MSI or a Linux deb or rpm package."
              icon={<GrdrIcon name="terminal" size={20} />}
            />
          </VStack>
        )}
        {view.kind === "ready" && (
          <InstallerPicker
            origin={view.origin}
            installers={view.installers}
            copiedId={copiedId}
            onCopy={onCopy}
          />
        )}
      </VStack>
    </Card>
  );
}

function ServerOrigin({ origin }: { origin: string }) {
  return (
    <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
      <Text size="sm" color="secondary">
        Enrollment server origin
      </Text>
      <Quoted text={origin} />
    </HStack>
  );
}

function InstallerPicker({
  origin,
  installers,
  copiedId,
  onCopy,
}: {
  origin: string;
  installers: InstallerSpec[];
  copiedId: string | null;
  onCopy: (id: string, value: string) => void;
}) {
  const platforms = [...new Set(installers.map((item) => item.platform))];
  const [platform, setPlatform] = useState(platforms[0] ?? "");
  const [choice, setChoice] = useState(0);
  const forPlatform = installers.filter((item) => item.platform === platform);
  const active = forPlatform[choice] ?? forPlatform[0] ?? installers[0];
  if (!active) return null;

  return (
    <VStack gap={3}>
      <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
        <ServerOrigin origin={origin} />
        <UiSdkSegmentedControl<string>
          ariaLabel="Installer operating system"
          value={platform}
          options={platforms.map((value) => ({
            value,
            label: formatOsName(value),
            icon: <OsIcon os={value} size={13} />,
          }))}
          onChange={(next) => {
            setPlatform(next);
            setChoice(0);
          }}
        />
      </HStack>
      {forPlatform.length > 1 && (
        <UiSdkSegmentedControl<string>
          ariaLabel="Installer package"
          value={String(choice)}
          options={forPlatform.map((item, index) => ({
            value: String(index),
            label: item.label,
          }))}
          onChange={(next) => setChoice(Number(next))}
        />
      )}
      <VStack gap={2}>
        <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
          <Text size="sm" weight="semibold">
            {`${active.label} v${active.version}`}
          </Text>
          <Button
            size="sm"
            variant="secondary"
            label={copiedId === "installer-cmd" ? "Copied" : "Copy install command"}
            onClick={() => onCopy("installer-cmd", active.command)}
          />
        </HStack>
        <pre
          className="connect-payload mono"
          style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}
        >
          {active.command}
        </pre>
        <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
          <Text size="sm" color="secondary">
            SHA-256 verification digest
          </Text>
          <HStack gap={2} align="center" style={{ flexWrap: "wrap" }}>
            <Quoted text={`${active.sha256.slice(0, 16)}...`} />
            <Button
              size="sm"
              variant="ghost"
              label={copiedId === "installer-sha" ? "Copied" : "Copy SHA-256"}
              onClick={() => onCopy("installer-sha", active.sha256)}
            />
          </HStack>
        </HStack>
        <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
          <Text size="sm" color="secondary">
            Check the install
          </Text>
          <Quoted text={active.doctor_command} />
        </HStack>
        <Text size="sm" color="secondary">
          {active.notes}
        </Text>
      </VStack>
    </VStack>
  );
}
