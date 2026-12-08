<!-- SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0 -->

# Telemetry Kit C Interface (`grdr_kit.h`)

This document specifies the C ABI exported by `libgrdr_kit` (`crates/grdr-kit` built as `cdylib` and `staticlib`). It governs `contracts/abi/grdr_kit.h`, `contracts/abi/grdr_kit.abi.json` (schema `grdr.abi.v1alpha1`), and the generated Go (`sdk/go/grdr-kit`) and .NET (`Grdr.Kit`) wrappers.

Per `D-72` and `ADR-0034`, all native code is Rust-only and zero hand-written `.c` or `.h` files live in the repository. `contracts/abi/grdr_kit.h` and `contracts/abi/grdr_kit.abi.json` are generated and drift-checked by `crates/grdr-kit/tests/abi.rs` via `grdr-cabi-testkit`.

Status values are data in [`status-codes.toml`](status-codes.toml). Size bounds (`kit.max_config_bytes`, queue capacity, max subscribers) come from `contracts/limits.toml`.

## 1. Common Types and Encodings

```c
typedef uint32_t grdr_kit_status;
typedef struct grdr_kit_handle grdr_kit_handle;

typedef enum grdr_kit_encoding {
    GRDR_KIT_ENCODING_PROTOBUF = 0, /* canonical grdr.kit.v1alpha1.KitEvent wire bytes (default) */
    GRDR_KIT_ENCODING_JSON     = 1, /* ProtoJSON profile (wire_name enums, RFC 3339 timestamps) */
    GRDR_KIT_ENCODING_OCSF_1_9 = 2, /* OCSF 1.9.0 JSON via grdr-schema/mappings/ (opt-in) */
    GRDR_KIT_ENCODING_OCSF_1_3 = 3  /* OCSF 1.3.0 JSON via grdr-schema/mappings/ (opt-in) */
} grdr_kit_encoding;

typedef void (*grdr_kit_event_cb)(
    void *user_data,
    const uint8_t *event_ptr,
    size_t event_len
);
```

- **Proto-first configuration.** `KitConfig` is passed to `grdr_kit_start` and `grdr_kit_connect` as encoded `grdr.kit.v1alpha1.KitConfig` bytes in the encoding selected by `encoding` (`GRDR_KIT_ENCODING_PROTOBUF` or `GRDR_KIT_ENCODING_JSON`; when an OCSF output encoding is chosen, configuration bytes decode as ProtoJSON). Passing serialized proto/JSON avoids C struct-packing drift across languages while keeping `contracts/abi/grdr_kit.h` minimal.
- **No `aws-lc` symbol leakage.** Neither `libgrdr_kit.a` (`grdr_kit.lib`) nor exported `libgrdr_kit` dynamic symbols expose `aws-lc-rs`, `aws-lc-sys`, TLS, or allocator internals. Static closure verification checks that only `grdr_kit_*` ABI functions are exported dynamically and pure-Rust SHA-256 / HMAC primitives are used inside the kit closure.
- **Outputs on failure.** Any call returning a status other than `GRDR_KIT_OK` writes no output handle (`*out_handle` remains unmodified or set to `NULL` if cleared on entry) and stores a `LogSafe` UTF-8 diagnostic in the calling thread's error slot.

## 2. Exported Functions

```c
uint32_t        grdr_kit_abi_version(void);
const char     *grdr_kit_version(void);

grdr_kit_status grdr_kit_start(
    const uint8_t *config_ptr,
    size_t config_len,
    grdr_kit_encoding encoding,
    uint32_t expected_abi,
    grdr_kit_handle **out_handle
);

grdr_kit_status grdr_kit_connect(
    const char *endpoint,
    const uint8_t *config_ptr,
    size_t config_len,
    grdr_kit_encoding encoding,
    uint32_t expected_abi,
    grdr_kit_handle **out_handle
);

grdr_kit_status grdr_kit_subscribe(
    grdr_kit_handle *handle,
    grdr_kit_event_cb callback,
    void *user_data
);

grdr_kit_status grdr_kit_stop(grdr_kit_handle *handle);

grdr_kit_status grdr_kit_last_error(
    char *buf,
    size_t buf_len,
    size_t *out_len
);
```

| Function | Contract | Status returns |
|---|---|---|
| `grdr_kit_abi_version` | Returns packed ABI version `(major << 16) \| minor` (`0x0000_0001` in 0.1). Call before or alongside `expected_abi`. | No status |
| `grdr_kit_version` | Returns a static, immutable NUL-terminated UTF-8 SemVer string (`"0.x.y"`). Caller must never free it. | No status |
| `grdr_kit_start` | Checks `expected_abi`, validates `config_ptr`/`config_len` bounds against `kit.max_config_bytes`, decodes `KitConfig`, validates P8 keys & signed `AgentDeclaration`s, starts configured in-process sources, and writes `*out_handle`. | `GRDR_KIT_OK`, `GRDR_KIT_E_ARG`, `GRDR_KIT_E_ABI`, `GRDR_KIT_E_DECODE`, `GRDR_KIT_E_CONFIG`, `GRDR_KIT_E_RESOURCE`, `GRDR_KIT_E_INTERNAL` |
| `grdr_kit_connect` | Connects out of process over local named pipe / Unix socket (`endpoint == NULL` resolves the canonical `EndpointServiceKind::Kit` path via `grdr-wire`), runs `verify_server_peer`, negotiates `KitHello` (`expected_abi` and schema rev), sends `KitSubscribe`, and yields a `grdr_kit_handle *` usable with `grdr_kit_subscribe` and `grdr_kit_stop`. | `GRDR_KIT_OK`, `GRDR_KIT_E_ARG`, `GRDR_KIT_E_ABI`, `GRDR_KIT_E_DECODE`, `GRDR_KIT_E_CONFIG`, `GRDR_KIT_E_VERSION`, `GRDR_KIT_E_AUTH`, `GRDR_KIT_E_CONNECT`, `GRDR_KIT_E_RESOURCE`, `GRDR_KIT_E_INTERNAL` |
| `grdr_kit_subscribe` | Registers one subscriber callback on `handle` and starts the kit-owned delivery thread. At most one subscriber may be bound per handle; a second call fails cleanly without replacing the active subscriber. Events buffered before subscribe up to the bounded queue capacity are delivered in sequence order. | `GRDR_KIT_OK`, `GRDR_KIT_E_ARG`, `GRDR_KIT_E_STATE`, `GRDR_KIT_E_RESOURCE`, `GRDR_KIT_E_INTERNAL` |
| `grdr_kit_stop` | Transitions handle state to stopping, halts sources/connection, signals the delivery thread, waits for any in-flight `callback` invocation to return, and frees `handle`. Null handle returns `GRDR_KIT_E_ARG`. Double stop or stopping from inside `callback` returns `GRDR_KIT_E_STATE`. | `GRDR_KIT_OK`, `GRDR_KIT_E_ARG`, `GRDR_KIT_E_STATE`, `GRDR_KIT_E_INTERNAL` |
| `grdr_kit_last_error` | Writes the NUL-terminated UTF-8 last error message for the calling OS thread into `buf` (`buf_len` bytes). Writes required byte count (including NUL) to `out_len` if non-null. Text is `LogSafe`: never includes captured prompts, arguments, paths, or secret bytes. | `GRDR_KIT_OK`, `GRDR_KIT_E_ARG`, `GRDR_KIT_E_RESOURCE` |

> **Test-only replay export (`conformance-replay`):** Default and release builds of `libgrdr_kit` export only the functions above. When built explicitly with `--features conformance-replay` for cross-language golden-vector tests, `grdr_kit.h` includes an `GRDR_KIT_CONFORMANCE_REPLAY`-guarded replay entrypoint that drives recorded synthetic observations through the live capture filter and subscriber queue. CI verifies that release artifacts never export this symbol.

## 3. ABI Version Check Rules

1. `grdr_kit_abi_version()` encodes `(major << 16) | minor`. While experimental (`0.x` in `contracts/surfaces.toml`, `D-60`), `major == 0` and minor bumps may only occur with generated binding regeneration (`#988`). Once promoted to `stable`, major versions follow additive-only evolution within a major.
2. Callers pass their compiled ABI constant as `expected_abi` to `grdr_kit_start` / `grdr_kit_connect`. Passing `expected_abi == 0` disables caller expectation if the caller checks `grdr_kit_abi_version()` itself; otherwise:
   - `expected_major != lib_major` returns `GRDR_KIT_E_ABI`.
   - `expected_minor > lib_minor` returns `GRDR_KIT_E_ABI` (caller assumes newer features absent in loaded `libgrdr_kit`).
   - `expected_major == lib_major && expected_minor <= lib_minor` succeeds (backwards compatible within major).

## 4. Threading, Callbacks, Reentrancy and Back-Pressure

- **Dedicated delivery thread:** Every subscribed `grdr_kit_handle` spawns one kit-owned delivery thread. All invocations of `callback` for that handle occur strictly sequentially from that thread in increasing per-stream `seq` order. A vendor never receives concurrent callbacks on one handle.
- **Borrowed frame lifetime:** The slice `(event_ptr, event_len)` passed to `callback` is borrowed from the delivery buffer and is valid **only until `callback` returns**. The vendor must copy any bytes it needs after returning. No memory is allocated by `malloc` or transferred for caller `free`.
- **No return value or feedback channel:** `grdr_kit_event_cb` returns `void`. The kit exposes no synchronous hold, verdict, ask, or block response path from callbacks back to agents or sensors.
- **Reentrancy (`stop` inside callback):** If vendor code invokes `grdr_kit_stop(handle)` on the same `handle` from inside the executing `callback`, the library detects that the caller is the handle's own delivery thread and immediately returns `GRDR_KIT_E_STATE` without freeing the handle or deadlocking. From any other thread, `grdr_kit_stop(handle)` blocks until the active `callback` returns, then joins the delivery thread and releases all resources cleanly.
- **Panic boundary:** Every `extern "C"` export and every `callback` invocation runs inside `std::panic::catch_unwind`. If Rust kit code panics, or if a foreign callback unwinds (where ABI unwind occurs), the boundary catches it, records `GRDR_KIT_E_INTERNAL` or `GRDR_KIT_E_CALLBACK` in thread-local last error, stops delivery on that handle, and never aborts the host process.
- **Pointer & slice validation:** Every pointer/length pair is checked for null, alignment, `len > isize::MAX`, and `kit.max_config_bytes` before calling `slice::from_raw_parts`. A zero-length slice (`ptr == NULL, len == 0` vs invalid non-null rules) on `config_ptr` fails with `GRDR_KIT_E_DECODE` or `GRDR_KIT_E_ARG` depending on parameter contract; nullable optional pointers are documented explicitly in the ABI descriptor.
- **Bounded queue, back-pressure, and gap accounting:** Each handle maintains a single fixed-capacity queue sized from `contracts/limits.toml` `[kit]`. Collectors and OS sensor polling never block waiting for a slow vendor callback, and memory never grows unboundedly. When the queue reaches capacity, the oldest undelivered events are dropped (`drop_count += 1`), and on delivery recovery the kit injects a synthetic `KitHealth` event stating `source`, `drop_count`, `first_dropped_seq`, `last_dropped_seq`, and window bounds (`P9`).

## 5. Event Encoding Options

- **`GRDR_KIT_ENCODING_PROTOBUF` (`0`, default):** Wire bytes of `grdr.kit.v1alpha1.KitEvent`, validated against `contracts/proto/grdr/kit/v1alpha1/` and subject to `buf breaking` (`FILE` rule).
- **`GRDR_KIT_ENCODING_JSON` (`1`):** UTF-8 ProtoJSON conforming to `docs/design/04-event-model-and-schemas.md` section 15 (enum values serialized as `wire_name` strings, IDs and digests as strings, timestamps as RFC 3339 UTC with nanoseconds).
- **`GRDR_KIT_ENCODING_OCSF_1_9` (`2`) / `GRDR_KIT_ENCODING_OCSF_1_3` (`3`):** UTF-8 JSON objects mapped through `crates/grdr-schema/mappings/ocsf/<version>.yaml` (`#981`), omitting `security_control`, `disposition`, and any `adr.decision` field.
- **Invariant parity:** All encodings operate strictly on the post-capture-filter `KitEvent` so withheld prompt or tool-argument fields never appear in protobuf, JSON, or OCSF bytes.

## 6. macOS Vendor Endpoint Security Input

Because Apple binds Endpoint Security (`com.apple.developer.endpoint-security.client`) and Network Extension entitlements to the signing Team ID and bundle identifier of a system extension (`D-18`, `docs/design/09-sensor-macos.md`), a vendor cannot ship Loonaro's signed system extension or share Loonaro's entitlement inside its own product.

On macOS, `grdr-kit` runs tier-1 sources (`MacOsTier1EventSource`, process probes, FSEvents, and `grdr-kit-hook` capture) out of the box and reports unavailable ES/NE tiers in `KitHealth`. An EDR vendor that holds its own Apple Endpoint Security entitlement feeds its ES events into `grdr-kit` through the declared vendor ES input hook (configured in `KitConfig` / Rust `Kit::ingest_macos_es_event` and framed over the kit input channel), where those observations flow through the shared `ActionAttempt`-to-`KitEvent` normaliser, `SecretAccess` locator matching, `grdr-session-join` attribution, and `P8` capture filter without adding verdict logic.
