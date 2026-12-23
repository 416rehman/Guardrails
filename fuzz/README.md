# fuzz

Fuzz tests: programs that feed random and mangled input to Guardrails' parsers to make sure they return an error instead of crashing or hanging.

## Who uses it

Contributors who change a parser, and CI.

## Targets

Sixteen targets in `fuzz_targets/`, registered with their schedule in [`security/fuzz-targets.toml`](../security/fuzz-targets.toml):

| Target | What it exercises |
| --- | --- |
| `fuzz_normalizers` | Shell, PowerShell and path normalisation (also on every pull request) |
| `fuzz_hook_codec` | Signed floor table decoding and floor-rule matching |
| `fuzz_hook_capture` | Bounded capture-only hook JSON parser across all catalogued dialects |
| `fuzz_wire_frame` | Wire frames between local programs |
| `fuzz_cedar_compile` | Cedar policy compilation and layering |
| `fuzz_mcp_jsonrpc` | Model Context Protocol (MCP) messages |
| `fuzz_llm_proto` | Model-provider protocols |
| `fuzz_tuf_dsse` | Update metadata and signed envelopes |
| `fuzz_otlp` | The OpenTelemetry receiver |
| `fuzz_pack_manifest` | Pack manifest verification |
| `fuzz_fastpath_scan` | The fast-path scanner |
| `fuzz_sensor_linux_cri` | Linux sensor CRI container metadata decoder |
| `fuzz_sensor_linux_dns` | Linux sensor DNS packet and label compression decoder |
| `fuzz_sensor_linux_fanotify` | Linux sensor fanotify event framing |
| `fuzz_sensor_linux_ring_frame` | Linux sensor eBPF ring-buffer wire decoder |
| `fuzz_sensor_linux_seccheck` | Linux sensor gVisor seccheck wire decoder |

## Use it

You need a nightly Rust toolchain and [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz). Run from this folder, which is its own Cargo workspace:

```sh
cd fuzz
cargo +nightly fuzz run fuzz_normalizers
```

CI runs the targets with ClusterFuzzLite (`.clusterfuzzlite/`) and the `fuzz` workflow.

## Related

- [`security/`](../security/): the target register.
- [`.github/workflows/fuzz.yml`](../.github/workflows/fuzz.yml): the CI job.
