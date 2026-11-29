# grdr-fastpath-ffi

A C-compatible function that lets code written in another language run the fast floor check from [`grdr-fastpath`](../grdr-fastpath/).

## Who uses it

Developers who embed the check in a non-Rust program. It exports one function, `grdr_fastpath_eval_rules`.

## What it does

`grdr_fastpath_eval_rules` takes an action code, an agent name, a target and an array of rules (`GrdrFastRuleC`), and writes back a verdict and the index of the rule that matched. It returns a status code (`GrdrFastStatus`): success, null pointer, invalid argument or limit exceeded. It never allocates memory on the heap, and it rejects more than `MAX_FASTPATH_RULES` rules.

## Use it

Add it to your build as a Rust library and call the exported function from your own code. The function is `unsafe`: every pointer must be valid for the length you pass.

```sh
cargo test -p grdr-fastpath-ffi --locked
```

## Limits

- One function only. There is no header file generated yet; write the declaration yourself from the signature in `src/lib.rs`.
- No evaluation of Cedar policies. Use [`grdr-ffi`](../grdr-ffi/) for that.

## Related

- [`grdr-fastpath`](../grdr-fastpath/): the Rust implementation underneath.
