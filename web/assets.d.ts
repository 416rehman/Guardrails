// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

declare module "*.png" {
  const src: string;
  export default src;
}

declare module "*.css" {}

declare module "*.wasm?url" {
  const src: string;
  export default src;
}
