// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { LensEngine } from "./engine";

/** An operation of the engine, by name; each takes and returns what the engine's method does. */
export type LensOperation = keyof LensEngine;

export interface LensWorkerRequest {
  readonly id: number;
  readonly operation: LensOperation;
  readonly args: readonly unknown[];
}

export type LensWorkerReply =
  | { readonly id: number; readonly result: unknown }
  | { readonly id: number; readonly crash: string };

/** The engine's methods, each answered asynchronously by the worker that owns the module. */
export type LensClient = {
  readonly [K in LensOperation]: (
    ...args: Parameters<LensEngine[K]>
  ) => Promise<ReturnType<LensEngine[K]>>;
} & { dispose(): void };

/** The part of a `Worker` the client needs, so a test can stand in for the browser's. */
export interface LensWorkerPort {
  postMessage(request: LensWorkerRequest): void;
  addEventListener(type: "message", listener: (event: { readonly data: LensWorkerReply }) => void): void;
  terminate(): void;
}

const OPERATIONS: readonly LensOperation[] = [
  "checkFilter",
  "decode",
  "encode",
  "patch",
  "presets",
  "schema",
];

function dispatchLensOperation(engine: LensEngine, request: LensWorkerRequest): unknown {
  switch (request.operation) {
    case "checkFilter":
      return engine.checkFilter(...(request.args as Parameters<LensEngine["checkFilter"]>));
    case "decode":
      return engine.decode(...(request.args as Parameters<LensEngine["decode"]>));
    case "encode":
      return engine.encode(...(request.args as Parameters<LensEngine["encode"]>));
    case "patch":
      return engine.patch(...(request.args as Parameters<LensEngine["patch"]>));
    case "presets":
      return engine.presets();
    case "schema":
      return engine.schema();
    default: {
      const unsupported: never = request.operation;
      throw new Error(`Unsupported Lens operation: ${String(unsupported)}`);
    }
  }
}

/** Answers a request with the engine's result; used inside the worker. */
export function serveLensRequest(engine: LensEngine, request: LensWorkerRequest): LensWorkerReply {
  try {
    return { id: request.id, result: dispatchLensOperation(engine, request) };
  } catch (error) {
    return { id: request.id, crash: error instanceof Error ? error.message : String(error) };
  }
}

export function createLensClient(port: LensWorkerPort): LensClient {
  let nextId = 0;
  const pending = new Map<number, { resolve: (v: never) => void; reject: (e: Error) => void }>();
  port.addEventListener("message", ({ data }) => {
    const waiting = pending.get(data.id);
    if (!waiting) return;
    pending.delete(data.id);
    if ("crash" in data) waiting.reject(new Error(data.crash));
    else waiting.resolve(data.result as never);
  });
  const call = (operation: LensOperation, args: readonly unknown[]) =>
    new Promise((resolve, reject) => {
      nextId += 1;
      pending.set(nextId, { resolve, reject });
      port.postMessage({ id: nextId, operation, args });
    });
  const methods = Object.fromEntries(
    OPERATIONS.map((operation) => [operation, (...args: unknown[]) => call(operation, args)]),
  );
  return {
    ...methods,
    dispose() {
      port.terminate();
      pending.forEach(({ reject }) => reject(new Error("The Lens worker was stopped.")));
      pending.clear();
    },
  } as LensClient;
}
