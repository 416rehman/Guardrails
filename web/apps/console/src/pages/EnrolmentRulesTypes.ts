// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

export const connectService = "/grdr.api.connect.v1alpha1.ConnectService";

export interface ClaimMatcher {
  claim: string;
  value: string;
  operator: "exact" | "prefix";
}

export interface EnrolmentRuleJoin {
  device_id: string;
  hostname: string;
  identity_summary: string;
  subject?: string;
  joined_at: string;
}

export type WorkloadSource =
  | "git_hub_actions_oidc"
  | "git_lab_oidc"
  | "kubernetes_oidc"
  | "aws_irsa"
  | "gcp_wif"
  | "spire_federation";

export const workloadSourceOptions: Array<{ value: WorkloadSource; label: string }> = [
  { value: "git_hub_actions_oidc", label: "GitHub Actions" },
  { value: "git_lab_oidc", label: "GitLab CI" },
  { value: "kubernetes_oidc", label: "Kubernetes" },
  { value: "aws_irsa", label: "AWS IRSA" },
  { value: "gcp_wif", label: "Google Cloud Workload Identity" },
  { value: "spire_federation", label: "SPIFFE / SPIRE" },
];

interface EnrolmentRuleBase {
  id: string;
  name: string;
  description: string;
  created_at: string;
  total_joins: number;
  last_joins: EnrolmentRuleJoin[];
}

export type EnrolmentRule =
  | (EnrolmentRuleBase & {
      kind: "workload_oidc";
      source: WorkloadSource;
      issuer: string;
      claim_matchers: ClaimMatcher[];
    })
  | (EnrolmentRuleBase & {
      kind: "attested_hardware";
      hardware_vendor: string;
      accepted_root_ids: string[];
      accepted_models: string[];
    });

export interface HardwareVendor {
  id: string;
  reports_model: boolean;
}

export interface EnrolmentRulesView {
  rules: EnrolmentRule[];
  trusted_issuers: string[];
  hardware_roots: Array<{ hardware_vendor: string; roots: Array<{ id: string; subject: string }> }>;
  hardware_vendors: HardwareVendor[];
}

export type NewEnrolmentRule =
  | {
      name: string;
      description: string;
      kind: "workload_oidc";
      source: WorkloadSource;
      issuer: string;
      claim_matchers: ClaimMatcher[];
    }
  | {
      name: string;
      description: string;
      kind: "attested_hardware";
      hardware_vendor: string;
      accepted_root_ids: string[];
      accepted_models: string[];
    };

export const vendorLabels: Record<string, string> = {
  tpm2: "TPM 2.0",
  apple_mda: "Apple managed device attestation",
};

export function describeRule(rule: EnrolmentRule): string {
  if (rule.kind === "workload_oidc") {
    const matchers = rule.claim_matchers
      .map((m) => `${m.claim} ${m.operator === "prefix" ? "starts with" : "is"} ${m.value}`)
      .join(", ");
    return `Workloads from ${rule.issuer} where ${matchers}`;
  }
  const label = vendorLabels[rule.hardware_vendor] ?? rule.hardware_vendor;
  const roots = rule.accepted_root_ids.length === 0 ? "any pinned root" : `${rule.accepted_root_ids.length} pinned root(s)`;
  const models = rule.accepted_models.length === 0 ? "any model" : rule.accepted_models.join(", ");
  return `${label} machines with ${roots}, ${models}`;
}
