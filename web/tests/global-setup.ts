// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { execFileSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const manifest = resolve(webRoot, "wasm/ui-model/Cargo.toml");

/** Builds the Lens module the worker runs, so tests exercise the Rust code and never a copy. */
export default function buildLensModule(): void {
  execFileSync(
    "cargo",
    ["build", "--locked", "--release", "--target", "wasm32-unknown-unknown", "--manifest-path", manifest],
    {
      stdio: "inherit",
      env: { ...process.env, CARGO_TARGET_DIR: resolve(webRoot, "wasm/ui-model/target") },
    },
  );
}
