# grdr-ffi

A one-call JSON interface to the Guardrails decision engine, for programs that are not written in Rust.

## Who uses it

Developers embedding Guardrails decisions in another language or tool.

## What it does

The Rust function `evaluate_json_str` (and the C function `grdr_ffi_eval_json` over it) takes a JSON request holding an action attempt, optional policy packs and optional Grants, and returns JSON holding a Receipt and the fast-path version. If you pass no packs, it uses the built-in Essentials pack. Input larger than `MAX_FFI_JSON_BYTES` (1 MiB) is refused, and malformed input returns a coded error object instead of failing.

## Use it

```sh
cargo test -p grdr-ffi --locked
```

## Limits

- The crate exports three C functions: `grdr_ffi_eval_json(input_ptr, input_len)` evaluates a request, `grdr_ffi_essentials_pack_json()` returns the built-in Essentials pack, and `grdr_ffi_free_string(ptr)` releases a result. Every string they return must be released with `grdr_ffi_free_string` and nothing else, once. `grdr_ffi_eval_json` returns a null pointer for a null, empty or oversize input.
- There is no generated C header yet; write the declarations from `src/lib.rs`.
- Each call starts with an empty session, so rules that depend on earlier actions in the same session do not carry across calls.

## Related

- [`grdr-core`](../grdr-core/): the engine this wraps.
- [`grdr-wasm`](../grdr-wasm/): the same idea for in-browser use.
- [`grdr-fastpath-ffi`](../grdr-fastpath-ffi/): the C-compatible floor check.
