// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

/// <reference lib="webworker" />
import wasmUrl from "../../../../wasm/ui-model/target/wasm32-unknown-unknown/release/grdr_ui_model_wasm.wasm?url";
import { serveLensRequest, type LensWorkerRequest } from "./client";
import { loadLensEngine } from "./engine";

const engine = fetch(wasmUrl)
  .then((response) => response.arrayBuffer())
  .then(loadLensEngine);

self.addEventListener("message", (event: MessageEvent<LensWorkerRequest>) => {
  void engine
    .then((ready) => self.postMessage(serveLensRequest(ready, event.data)))
    .catch((error: unknown) =>
      self.postMessage({
        id: event.data.id,
        crash: error instanceof Error ? error.message : String(error),
      }),
    );
});
