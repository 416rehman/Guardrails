// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type {
  ActivityLocation,
  DecodeRequest,
  FilterCheckReply,
  LensFailure,
  LensPatch,
  LensResult,
  LocationReply,
} from "./types";

const ABI_VERSION = 1;
const WORD_BYTES = 4;
const OP_SEPARATOR = "\n";
const RUN_OK = 0;

interface LensExports {
  readonly grdr_abi_version: () => number;
  readonly grdr_input_reset: () => number;
  readonly grdr_input_push_word: (word: number, byteCount: number) => number;
  readonly grdr_run: () => number;
  readonly grdr_output_len: () => number;
  readonly grdr_output_word: (index: number) => number;
}

/** The Rust Lens operations of `grdr-ui-model`, running in this realm's WebAssembly instance. */
export interface LensEngine {
  checkFilter(filter: string): LensResult<FilterCheckReply>;
  decode(request: DecodeRequest): LensResult<LocationReply>;
  encode(location: ActivityLocation): LensResult<LocationReply>;
  patch(location: ActivityLocation, patch: LensPatch): LensResult<LocationReply>;
  presets(): LensResult<{ readonly presets: readonly string[] }>;
  schema(): LensResult<unknown>;
}

type Reply<T> =
  | { readonly ok: T }
  | { readonly error: { readonly code: string; readonly message: LensFailure["message"] } };

function isLensExports(exports: WebAssembly.Exports): exports is WebAssembly.Exports & LensExports {
  return [
    "grdr_abi_version",
    "grdr_input_reset",
    "grdr_input_push_word",
    "grdr_run",
    "grdr_output_len",
    "grdr_output_word",
  ].every((name) => typeof exports[name] === "function");
}

export async function loadLensEngine(wasm: BufferSource): Promise<LensEngine> {
  const { instance } = await WebAssembly.instantiate(wasm, {});
  if (!isLensExports(instance.exports)) {
    throw new Error("GRDR-LENS-0004 The Lens module does not export the expected functions.");
  }
  const lens = instance.exports;
  if (lens.grdr_abi_version() !== ABI_VERSION) {
    throw new Error("GRDR-LENS-0005 The Lens module speaks a different ABI version.");
  }
  return engineOver(lens);
}

function engineOver(lens: LensExports): LensEngine {
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  function call<T>(op: string, body: unknown): LensResult<T> {
    const request = encoder.encode(`${op}${OP_SEPARATOR}${JSON.stringify(body)}`);
    if (lens.grdr_input_reset() !== RUN_OK) {
      throw new Error("GRDR-LENS-0006 The Lens module refused to reset the request.");
    }
    for (let at = 0; at < request.length; at += WORD_BYTES) {
      const chunk = request.subarray(at, at + WORD_BYTES);
      let word = 0;
      chunk.forEach((byte, i) => {
        word |= byte << (8 * i);
      });
      if (lens.grdr_input_push_word(word >>> 0, chunk.length) !== RUN_OK) {
        throw new Error("GRDR-LENS-0006 The Lens module refused the request data.");
      }
    }
    if (lens.grdr_run() !== RUN_OK) {
      throw new Error("GRDR-LENS-0006 The Lens module refused the request.");
    }
    const reply = JSON.parse(decoder.decode(readOutput(lens))) as Reply<T>;
    return "ok" in reply
      ? { ok: true, value: reply.ok }
      : { ok: false, failure: { code: reply.error.code, message: reply.error.message } };
  }

  return {
    checkFilter: (filter) => call("check_filter", { filter }),
    decode: (request) => call("decode", request),
    encode: (location) => call("encode", { location }),
    patch: (location, patch) => call("patch", { location, patch }),
    presets: () => call("presets", {}),
    schema: () => call("schema", {}),
  };
}

function readOutput(lens: LensExports): Uint8Array {
  const length = lens.grdr_output_len();
  const out = new Uint8Array(length);
  for (let index = 0; index * WORD_BYTES < length; index += 1) {
    const word = lens.grdr_output_word(index);
    for (let i = 0; i < WORD_BYTES && index * WORD_BYTES + i < length; i += 1) {
      out[index * WORD_BYTES + i] = (word >>> (8 * i)) & 0xff;
    }
  }
  return out;
}
