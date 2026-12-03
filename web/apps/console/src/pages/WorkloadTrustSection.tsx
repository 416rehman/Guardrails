// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { connectPost } from "@grdr/api";
import { Banner, Button, Card, Dialog, FileInput, Heading, HStack, Text, TextInput, VStack } from "@grdr/ui";

const identityService = "/grdr.api.identity.v1alpha1.IdentityService";
const privateKeyFields = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

interface WorkloadIssuer {
  issuer_url: string;
  source: "imported" | "discovery";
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
    queryFn: () => connectPost<WorkloadIssuer[]>(identityService + "/ListTrustAnchors"),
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

  return (
    <Card padding={3}>
      <VStack gap={3}>
        <Heading level={2}>Workload identity issuers</Heading>
        <Text size="sm" color="secondary">
          Choose which identity providers can enrol workloads in your organisation.
        </Text>
        {issuers.isPending && <Text size="sm">Loading trusted issuers.</Text>}
        {issuers.isError && (
          <Banner status="error" title="Unable to load trusted issuers" collapsible={false}
            endContent={<Button variant="secondary" label="Retry" onClick={() => void issuers.refetch()} />} />
        )}
        {issuers.data?.length === 0 && <Text size="sm">No workload identity issuers are trusted.</Text>}
        {issuers.data?.map((entry) => (
          <HStack key={entry.issuer_url} justify="between" align="center" gap={2} style={{ flexWrap: "wrap" }}>
            <VStack gap={0} style={{ minInlineSize: 0, overflowWrap: "anywhere" }}>
              <Text size="sm">{entry.issuer_url}</Text>
              <Text size="sm" color="secondary">{entry.source === "imported" ? "Imported keys" : "OIDC discovery"}</Text>
            </VStack>
            <Button variant="secondary" label="Remove" onClick={() => begin({ kind: "remove", issuer: entry.issuer_url })} />
          </HStack>
        ))}
        <form onSubmit={(event) => {
          event.preventDefault();
          if (issuer.trim()) begin({ kind: "register", issuer: issuer.trim(), file });
        }}>
          <VStack gap={2}>
            <TextInput label="Issuer URL" type="url" value={issuer} onChange={setIssuer} width="100%" />
            <FileInput
              label="JWKS file"
              description="For offline deployments, import a public JWKS file from your issuer."
              isOptional
              accept=".json,.jwks,application/json"
              value={file ?? null}
              onChange={(selected) => setFile(Array.isArray(selected) ? selected[0] : selected ?? undefined)}
              width="100%"
            />
            <HStack>
              <Button variant="primary" type="submit" label="Register issuer" isDisabled={!issuer.trim()} />
            </HStack>
          </VStack>
        </form>
      </VStack>
      <Dialog isOpen={pending !== undefined} onOpenChange={(open) => {
        if (!open && !save.isPending) setPending(undefined);
      }} purpose="required" width={480} padding={4} aria-label="Confirm trust change">
        {pending && (
          <VStack gap={3}>
            <Heading level={2}>{pending.kind === "register" ? "Register issuer?" : "Remove issuer?"}</Heading>
            <Text size="sm" style={{ overflowWrap: "anywhere" }}>{pending.issuer}</Text>
            <Text size="sm" color="secondary">
              {pending.kind === "remove"
                ? "This organisation will stop accepting new enrolments from this issuer."
                : pending.file
                  ? "This organisation will verify workload tokens with the public keys in the selected file."
                  : "This organisation will verify workload tokens with keys published by the issuer."}
            </Text>
            {save.isError && <Banner status="error" title={save.error.message} collapsible={false} />}
            <HStack justify="end" gap={2} style={{ flexWrap: "wrap" }}>
              <Button variant="secondary" label="Cancel" isDisabled={save.isPending} onClick={() => setPending(undefined)} />
              <Button variant="primary" label={pending.kind === "register" ? "Register" : "Remove"}
                isDisabled={save.isPending} onClick={() => save.mutate(pending)} />
            </HStack>
          </VStack>
        )}
      </Dialog>
    </Card>
  );
}
