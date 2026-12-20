// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { connectPost } from "@grdr/api";
import { Quoted } from "@grdr/kit";
import {
  Badge,
  Banner,
  Button,
  Card,
  Dialog,
  Divider,
  EmptyState,
  FileInput,
  GrdrIcon,
  Heading,
  HStack,
  IconButton,
  StatusInline,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";

const identityService = "/grdr.api.identity.v1alpha1.IdentityService";
const privateKeyFields = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

interface WorkloadIssuer {
  kind?: string;
  issuer_url?: string;
  source?: "imported" | "discovery";
}

type Change =
  | { kind: "register"; issuer: string; file?: File }
  | { kind: "remove"; issuer: string };

async function applyChange(change: Change) {
  if (change.kind === "remove") {
    await connectPost(identityService + "/RemoveTrustAnchor", { issuer_url: change.issuer });
    return;
  }
  let jwks: unknown;
  if (change.file) {
    try {
      jwks = JSON.parse(await change.file.text());
    } catch {
      throw new Error("Choose a valid JSON Web Key Set file.");
    }
    if (typeof jwks !== "object" || jwks === null || !("keys" in jwks) || !Array.isArray(jwks.keys)) {
      throw new Error("The file must contain a JSON Web Key Set.");
    }
    if (jwks.keys.some((key: unknown) =>
      typeof key !== "object" || key === null || Array.isArray(key) ||
      privateKeyFields.some((field) => field in key),
    )) {
      throw new Error("Choose a JWKS file containing public keys only.");
    }
  }
  await connectPost(identityService + "/RegisterTrustAnchor", {
    kind: "workload_oidc",
    issuer_url: change.issuer,
    jwks,
  });
}

export function WorkloadTrustSection({ streamVersion }: { streamVersion: number }) {
  const [issuer, setIssuer] = useState("");
  const [file, setFile] = useState<File>();
  const [pending, setPending] = useState<Change>();
  const issuers = useQuery({
    queryKey: ["console", "workloadTrustAnchors", streamVersion],
    queryFn: async () => {
      const anchors = await connectPost<WorkloadIssuer[]>(identityService + "/ListTrustAnchors");
      return anchors
        .filter((entry): entry is { kind?: string; issuer_url: string; source: "imported" | "discovery" } =>
          (!entry.kind || entry.kind === "workload_oidc") && Boolean(entry.issuer_url),
        );
    },
  });
  const save = useMutation({
    mutationFn: applyChange,
    onSuccess: async (_, change) => {
      if (change.kind === "register") {
        setIssuer("");
        setFile(undefined);
      }
      setPending(undefined);
      await issuers.refetch();
    },
  });
  const begin = (change: Change) => {
    save.reset();
    setPending(change);
  };
  const issuerCount = issuers.data?.length ?? 0;

  return (
    <Card padding={3}>
      <VStack gap={3}>
        <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
          <VStack gap={0}>
            <Heading level={2}>Workload identity issuers</Heading>
            <Text size="sm" color="secondary">
              Choose which identity providers can enroll workloads in your organization.
            </Text>
          </VStack>
          <Badge
            variant="neutral"
            icon={<GrdrIcon name="key-round" size={12} />}
            label={`${issuerCount} trusted`}
          />
        </HStack>

        <Divider />

        <div className="grid-2">
          <VStack gap={2}>
            {issuers.isPending && <Text size="sm" color="secondary">Loading trusted issuers.</Text>}
            {issuers.isError && (
              <Banner
                status="error"
                title="Unable to load trusted issuers"
                collapsible={false}
                endContent={<Button variant="secondary" size="sm" label="Retry" onClick={() => void issuers.refetch()} />}
              />
            )}
            {issuers.data?.length === 0 && (
              <EmptyState
                title="No workload identity issuers are trusted"
                description="Register an OIDC discovery endpoint or import public keys to enroll workloads."
                icon={<GrdrIcon name="key-round" size={20} />}
              />
            )}
            {(issuers.data?.length ?? 0) > 0 && (
              <div className="checklist">
                {(issuers.data ?? []).map((entry) => (
                  <div key={entry.issuer_url} className="check-row" style={{ flexWrap: "wrap", gap: 8 }}>
                    <VStack gap={1} style={{ flex: "1 1 200px", minInlineSize: 0, overflowWrap: "anywhere" }}>
                      <Quoted text={entry.issuer_url} />
                      <StatusInline
                        tone="neutral"
                        icon={<GrdrIcon name={entry.source === "imported" ? "key-round" : "globe"} size={12} />}
                        label={entry.source === "imported" ? "Imported keys" : "OIDC discovery"}
                      />
                    </VStack>
                    <Button
                      variant="secondary"
                      size="sm"
                      label="Remove"
                      onClick={() => begin({ kind: "remove", issuer: entry.issuer_url })}
                    />
                  </div>
                ))}
              </div>
            )}
          </VStack>

          <form onSubmit={(event) => {
            event.preventDefault();
            if (issuer.trim()) begin({ kind: "register", issuer: issuer.trim(), file });
          }}>
            <VStack gap={2}>
              <TextInput
                label="Issuer URL"
                placeholder="https://issuer.example.com"
                type="url"
                value={issuer}
                onChange={setIssuer}
                width="100%"
              />
              <FileInput
                label="JWKS file"
                description="For offline deployments, import a public JWKS file from your issuer."
                isOptional
                accept=".json,.jwks,application/json"
                value={file ?? null}
                onChange={(selected) => setFile(Array.isArray(selected) ? selected[0] : selected ?? undefined)}
                width="100%"
              />
              <HStack justify="end">
                <Button variant="secondary" size="sm" type="submit" label="Register issuer" isDisabled={!issuer.trim()} />
              </HStack>
            </VStack>
          </form>
        </div>
      </VStack>

      <Dialog
        isOpen={pending !== undefined}
        onOpenChange={(open) => {
          if (!open && !save.isPending) setPending(undefined);
        }}
        purpose="required"
        width={480}
        padding={4}
        aria-label="Confirm trust change"
      >
        {pending && (
          <VStack gap={3}>
            <HStack justify="between" align="start">
              <HStack gap={2} align="center">
                <GrdrIcon
                  name={pending.kind === "remove" ? "alert-triangle" : "shield-alert"}
                  size={18}
                  color={pending.kind === "remove" ? "var(--tone-block)" : "var(--tone-ask)"}
                />
                <Heading level={2}>{pending.kind === "register" ? "Register issuer?" : "Remove issuer?"}</Heading>
              </HStack>
              <IconButton
                label="Close"
                icon={<GrdrIcon name="x" size={14} />}
                variant="ghost"
                size="sm"
                isDisabled={save.isPending}
                onClick={() => setPending(undefined)}
              />
            </HStack>
            <Quoted text={pending.issuer} />
            <Text size="sm" color="secondary">
              {pending.kind === "remove"
                ? "This organization will stop accepting new enrollments from this issuer."
                : pending.file
                  ? "This organization will verify workload tokens with the public keys in the selected file."
                  : "This organization will verify workload tokens with keys published by the issuer."}
            </Text>
            {save.isError && <Banner status="error" title={save.error.message} collapsible={false} />}
            <HStack justify="end" gap={2} style={{ flexWrap: "wrap" }}>
              <Button variant="secondary" size="sm" label="Cancel" isDisabled={save.isPending} onClick={() => setPending(undefined)} />
              <Button
                variant={pending.kind === "remove" ? "destructive" : "primary"}
                size="sm"
                label={pending.kind === "register" ? "Register" : "Remove"}
                isDisabled={save.isPending}
                onClick={() => save.mutate(pending)}
              />
            </HStack>
          </VStack>
        )}
      </Dialog>
    </Card>
  );
}
