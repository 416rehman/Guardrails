// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

declare module "toml" {
  export function parse(input: string): Record<string, unknown>;
}
