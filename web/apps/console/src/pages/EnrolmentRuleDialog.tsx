// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { connectPost } from "@grdr/api";
import {
  Banner,
  Button,
  Dialog,
  GrdrSelect,
  Heading,
  HStack,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";
import {
  connectService,
  type ClaimMatcher,
  type EnrolmentRulesView,
  type NewEnrolmentRule,
  type WorkloadSource,
  vendorLabels,
  workloadSourceOptions,
} from "./EnrolmentRulesTypes";

type Kind = "workload_oidc" | "attested_hardware";

const ANY_ROOT = "any";

export function CreateEnrolmentRuleDialog({
  view,
  onClose,
  onCreated,
}: {
  view: EnrolmentRulesView;
  onClose: () => void;
  onCreated: () => void;
}) {
  const hasIssuers = view.trusted_issuers.length > 0;
  const hasRoots = view.hardware_roots.some((entry) => entry.roots.length > 0);
  const [kind, setKind] = useState<Kind>(hasIssuers || !hasRoots ? "workload_oidc" : "attested_hardware");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [source, setSource] = useState<WorkloadSource>("git_hub_actions_oidc");
  const [issuer, setIssuer] = useState(view.trusted_issuers[0] ?? "");
  const [claim, setClaim] = useState("repository");
  const [value, setValue] = useState("");
  const [operator, setOperator] = useState<ClaimMatcher["operator"]>("exact");
  const pinned = view.hardware_roots.filter((entry) => entry.roots.length > 0);
  const [vendor, setVendor] = useState(pinned[0]?.hardware_vendor ?? "");
  const [root, setRoot] = useState(ANY_ROOT);
  const [models, setModels] = useState("");
  const vendorRoots = pinned.find((entry) => entry.hardware_vendor === vendor)?.roots ?? [];
  const vendorReportsModel = view.hardware_vendors.find((entry) => entry.id === vendor)?.reports_model ?? false;

  const create = useMutation({
    mutationFn: (rule: NewEnrolmentRule) => connectPost(connectService + "/CreateEnrolmentRule", rule),
    onSuccess: onCreated,
  });

  const draft = (): NewEnrolmentRule =>
    kind === "workload_oidc"
      ? {
          name: name.trim(),
          description: description.trim(),
          kind,
          source,
          issuer,
          claim_matchers: [{ claim: claim.trim(), value: value.trim(), operator }],
        }
      : {
          name: name.trim(),
          description: description.trim(),
          kind,
          hardware_vendor: vendor,
          accepted_root_ids: root === ANY_ROOT ? [] : [root],
          accepted_models: models.split(",").map((model) => model.trim()).filter(Boolean),
        };
  const prefixValid = operator !== "prefix" || (value.trim().endsWith("/") || value.trim().endsWith(":")) && value.trim().replace(/[/:]+$/, "") !== "";
  const ready =
    name.trim() !== "" &&
    (kind === "workload_oidc"
      ? issuer !== "" && claim.trim() !== "" && value.trim() !== "" && prefixValid
      : vendor !== "");
  const noTrust = kind === "workload_oidc" ? !hasIssuers : !hasRoots;

  return (
    <Dialog
      isOpen
      onOpenChange={(open) => {
        if (!open && !create.isPending) onClose();
      }}
      purpose="required"
      width={520}
      padding={4}
      aria-label="New enrolment rule"
    >
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (ready && !noTrust) create.mutate(draft());
        }}
      >
        <VStack gap={3}>
          <Heading level={2}>New enrolment rule</Heading>
          <TextInput label="Name" placeholder="Release pipelines" value={name} onChange={setName} width="100%" />
          <TextInput label="Description" isOptional value={description} onChange={setDescription} width="100%" />
          <GrdrSelect
            label="Who joins"
            value={kind}
            options={[
              { value: "workload_oidc", label: "CI jobs and cloud workloads" },
              { value: "attested_hardware", label: "Machines with a hardware security chip" },
            ]}
            onChange={(next) => setKind(next as Kind)}
            width="100%"
          />
          {noTrust && (
            <Banner
              status="warning"
              title={
                kind === "workload_oidc"
                  ? "Register a workload identity issuer in Settings first."
                  : "Pin an attestation root for a vendor first."
              }
              collapsible={false}
            />
          )}
          {kind === "workload_oidc" ? (
            <VStack gap={2}>
              <GrdrSelect
                label="Workload source"
                value={source}
                options={workloadSourceOptions}
                onChange={(next) => setSource(next as WorkloadSource)}
                width="100%"
              />
              <GrdrSelect
                label="Issuer"
                value={issuer}
                options={view.trusted_issuers.map((entry) => ({ value: entry, label: entry }))}
                onChange={setIssuer}
                width="100%"
              />
              <HStack gap={2} align="end" style={{ flexWrap: "wrap" }}>
                <TextInput label="Claim" value={claim} onChange={setClaim} />
                <GrdrSelect
                  label="Match"
                  value={operator}
                  options={[
                    { value: "exact", label: "is" },
                    { value: "prefix", label: "starts with" },
                  ]}
                  onChange={(next) => setOperator(next as ClaimMatcher["operator"])}
                  width={140}
                />
                <TextInput
                  label="Value"
                  placeholder={operator === "prefix" ? "my-org/" : "my-org/my-repo"}
                  value={value}
                  onChange={setValue}
                />
              </HStack>
              <Text size="sm" color="secondary">
                {operator === "prefix"
                  ? "Prefix matches must end with / or : at a segment boundary."
                  : "A workload joins only when its signed token carries this claim. Use repository, ref, namespace or service_account."}
              </Text>
            </VStack>
          ) : (
            <VStack gap={2}>
              <GrdrSelect
                label="Chip type"
                value={vendor}
                options={pinned.map((entry) => ({ value: entry.hardware_vendor, label: vendorLabels[entry.hardware_vendor] ?? entry.hardware_vendor }))}
                onChange={(next) => {
                  setVendor(next);
                  setRoot(ANY_ROOT);
                }}
                width="100%"
              />
              <GrdrSelect
                label="Attestation root"
                value={root}
                options={[
                  { value: ANY_ROOT, label: "Any root pinned for this chip type" },
                  ...vendorRoots.map((entry) => ({ value: entry.id, label: entry.subject })),
                ]}
                onChange={setRoot}
                width="100%"
              />
              {vendorReportsModel && (
                <TextInput
                  label="Models"
                  description="Comma separated. Leave empty to accept any model."
                  isOptional
                  value={models}
                  onChange={setModels}
                  width="100%"
                />
              )}
            </VStack>
          )}
          {create.isError && <Banner status="error" title={create.error.message} collapsible={false} />}
          <HStack justify="end" gap={2}>
            <Button variant="secondary" size="sm" label="Cancel" isDisabled={create.isPending} onClick={onClose} />
            <Button variant="primary" size="sm" type="submit" label="Create rule" isDisabled={!ready || noTrust || create.isPending} />
          </HStack>
        </VStack>
      </form>
    </Dialog>
  );
}
