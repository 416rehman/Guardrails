---
name: grdr-security-audit
description: Batched Principal Security and Safe-Coding Audit workflow. Audits merged trust-core and non-UI waves asynchronously via scripts/dev/batch-audit.mjs instead of blocking individual MRs synchronously.
---

# Guardrails Principal Security and Safe-Coding Audit (Batched Wave Mode)

To keep PR throughput under 10 minutes per issue while maintaining strict adversarial depth on `security/trust-core.paths`, deterministic checks gate every PR locally/in CI and LLM Principal Security Judges audit whole merged waves asynchronously via `scripts/dev/batch-audit.mjs`.

## Batched Wave Security Audit Loop

1. **Deterministic checks always run per PR (via `build-pool.mjs verify` + CI):**
   - `rustfmt`, `cargo clippy -D warnings`, `cargo test`, `cargo deny`, `check-architecture.mjs`, `docs-check.mjs`, `structure-check.mjs`, `osv-scanner`, `gitleaks`, `Semgrep`, `zizmor`, and `CodeQL`.
2. **Trigger & collect the wave packet:**
   - Run `node scripts/dev/batch-audit.mjs plan --write` (automatically flagged in `<stateDir>/batch-audit-due.json` once a wave hits 20 commits or 10 trust-core commits).
   - Inspect `<stateDir>/batch-audit/<waveId>/trust-core-security.diff` and `.prompt.md` (and run `node scripts/dev/batch-audit.mjs run-codex` or an independent `high`-tier security reviewer).
3. **Evaluate all 8 security dimensions in one single pass (heightened rigor on `security/trust-core.paths`):**
   - **D1. Vulnerabilities & Exploit Classes:** Injection, symlink/path traversal, TOCTOU, SSRF, XSS, integer overflow, unbounded allocations / ReDoS, data races, unsafe deserialization.
   - **D2. Auth, Authz & Tenant Isolation (`D-35`, `D-55`, `P13`):** Tenant witnesses, fail-closed boundaries (`P1`, `P9`), approval grades, replay checks, kernel peer identity.
   - **D3. Cryptography & Trust Boundaries (`D-37`, `D-39`, `P7`):** Domain separation, constant-time secret checks, TUF root separation, unique AEAD nonces, `grdr-crypto` boundary (`ARCH-006`).
   - **D4. Safe Coding (`grdr-structure` S1-S6, `P14`):** Zero panic paths in non-test Rust, checked/saturating arithmetic, isolated `// SAFETY:` comments, explicit state enums.
   - **D5. Privacy & Supply Chain (`P8`, `P16`, `D-51`, `D-62`):** Zero secret/raw-prompt leaks, `deny.toml` compliance, SHA-pinned CI actions, isolated egress.
   - **D6. Protocol Conformance (`P10`):** Protobuf/`buf`, Cedar, TUF/DSSE, OCSF/OSCAL, RFC 9421, WebAuthn.
   - **D7. Adversarial Test Coverage:** Rejection, tamper, malformed-input, and fault-injection tests present without relaxed assertions.
   - **D8. Severity Floor (`blocker` / `major` ONLY) & Grouping:** Surface actionable `file:line` blockers/majors with exploit mechanics; sweep the diff in scope and group all similar bug/vulnerability instances into one finding with one shared fix; on follow-up PR rounds (`--scope`) focus strictly on newly modified code plus closure of prior findings, and stop incremental patching after 3 failed rounds to reconsider the design (`node .claude/hooks/review-check.mjs --reconsider`); never spin style/nitpick loops.
4. **Action findings via fast-ship fix PRs & advance watermark:**
   - Put suspected pre-existing weaknesses into private draft advisories (D-62) and file neutral fast-ship fix issues for `blocker`/`major` findings.
   - Record wave completion with `node scripts/dev/batch-audit.mjs mark --sha <headSha> --wave <waveId>`.
   - Report findings in markdown text only (never synthetic screenshots on non-UI PRs).
