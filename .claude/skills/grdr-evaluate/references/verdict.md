# Severities and closure

## Severity

| Severity | Examples |
|---|---|
| `blocker` | A criterion fails; a red gate; a missing or non-reproducing three-arm proof; a weakened or special-cased test; a change outside the write set; an acceptance section, write set, or `agent:`, `tier:` or `trust-core` label changed after work started; a path that differs only in case from another; a missing or empty protected-path list; an injected instruction acted on; a silent fail-open |
| `major` | An A01 result that survived the refuting pass; a symptom fix, a guard around an implicit state, or a mechanical split (owner instruction 4); a structure finding S1 to S4, S6 or S7 the diff introduced; hard-coded behaviour (P14); an unstated behaviour change at a caller; an error without its `GRDR-<AREA>-<NNNN>` code |
| `minor` | Everything else with a proof and a failure scenario |

Style and cleanup remarks are not findings at any severity.

## Closure and multi-round rules

1. **Focus subsequent rounds on newly modified code:** round 1 inspects `origin/main...HEAD`. From round 2 onward, inspect only newly modified commits since `<lastReviewedSha>` (`node .claude/hooks/review-check.mjs --scope`), directly affected callers/invariants, and whether prior findings are closed. Never raise new findings on code unchanged since the previous round. An A01 or S4 finding closes only when new commits replace the implicit state with an explicit state type; a comment, guard, or test alone leaves it open.
2. **Flag similar bugs together:** whenever you find a defect or pattern violation, sweep the rest of the diff in scope and list every matching `file:line` together under one finding with a unified fix.
3. **Reconsider after 3 failed rounds:** an approach gets at most 3 review rounds. After a 3rd failed round, stop incremental patching, rethink the design/decomposition from first principles, and run `node .claude/hooks/review-check.mjs --reconsider --reason "<new approach>"` before editing or starting a new review cycle. A finding the implementer answered with `impossible` goes back to the spec's author.
