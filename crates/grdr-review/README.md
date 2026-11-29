# grdr-review

Helpers for the optional, model-assisted review of findings and sessions. A person can ask for an explanation or a summary; the answer never changes a Verdict.

## Who uses it

The server's review surfaces. The plain-language rule drafting is not called by any program yet.

## What it does

- **Explain and summarise**: shapes the model's output into a short, safe text (`build_explain_finding_output`, `build_summarise_session_output`). The text is treated as untrusted and rendered inert (`render_inert_explanation`), capped at `MAX_INERT_EXPLANATION_CHARS`.
- **Sealed job records**: frames and signs each review request and result so it can be checked later (`seal_job_record`, `verify_job_record`).
- **Policy diff and risk**: compares two versions of a pack and rates how risky the change is (`diff_policy_packs`, `assess_diff_risk`).
- **Draft rules from plain language**: turns a natural-language request into a Cedar `forbid` draft limited to a catalogue of allowed targets. Drafts are Watch-only (`nl2cedar`).
- **Prompt and model pack bookkeeping**: rollout state and a canary health monitor.
- A check that a rule never depends on a model to decide (`validate_rule_never_model_dependent`).

## Use it

```sh
cargo test -p grdr-review --locked
```

## Limits

The crate does not call a model itself. The model call goes through the `JudgeBackend` trait in [`grdr-ports`](../grdr-ports/), and the program that supplies a backend decides which model is used.

## Related

- [`grdr-server`](../../programs/grdr-server/): hosts the review queue.
- [`grdr-infer`](../../programs/grdr-infer/): the separate, offline advisory detector.
