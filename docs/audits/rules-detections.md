---
id: audit-rules-detections
type: explanation
personas:
  - operator
  - contributor
shapes:
  - self-hosted
  - standalone
  - embedded
  - msp
covers:
  - audit
  - detection
  - intel
  - findings
  - incidents
owner_squad: content
stability: beta
title: Audit - rules, detections, tuning, threat intelligence, Findings and Incidents
---

# Audit: rules, detections, tuning, threat intelligence, Findings and Incidents

Flow 7 of the audit epic (#202), audit issue #218. Standing instructions: `docs/product/MANDATE.md`. Governing design: `docs/design/13-detection-engine-and-content.md`, `docs/design/14-threat-intelligence-and-reputation.md` and `docs/design/18-response-approvals-and-soc-operations.md`.

The question was whether a security team can write a detection with tests, ship it in Watch, tune it without drowning in noise, keep threat intelligence current (offline too), and work the resulting Findings into Incidents with a measured false-positive rate. The short answer for this version is **no**:

- **The detection rules do not run.** The 46 signed Sigma rules in `packs/detections/` are loaded only by a conformance test. No device or server program hosts the detection engine.
- **Findings are policy verdicts with a new label.** Every approval prompt and block becomes a Finding, with severities from literal risk cut-offs in code. Repeats are not collapsed.
- **Threat intelligence never arrives.** `grdr-intel` parses feeds, but nothing depends on it. There is no refresh, no server mirror and no device delivery. The two intel-driven rules cannot fire.
- **Nothing can be tuned.** There are three suppression notions and none of them is applied when a Finding is raised. Thresholds are compiled into the binary.
- **Incidents are recomputed on every read.** They have no owner, no closing reason, no merge or reopen rule, and so no false-positive measurement.
- **There is no detection-as-code tooling.** Adding one rule breaks the only test, because the pack must be re-signed with a key that is not in the repository and no signing command exists.

## Environment and what was run

| Item | Value |
|---|---|
| Host | Windows 11 Pro 10.0.26300, Git Bash |
| Toolchain | cargo debug build with `CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0`, Python 3.11 |
| Commit | `grdr-server`, `grdr` and the `grdr-conformance` tests built at `7121672` (origin/main when the audit started) |
| Docker, WSL | Available, not needed: every binary in the flow is a native Windows build |

Steps run for real:

1. **Server.** A debug `grdr-server` in the `embedded` profile, on disk in a scratch folder, with test tokens generated into scratch files, on `127.0.0.1:19341`. A Python client drove the Connect JSON API with the console token and `X-Grdr-Confirm: confirmed`.
2. **Installed content.** `PolicyService/ListPacks` returned one pack, `pack-essentials-slice0`, with 7 rules. No detection pack, intel pack or detection rule list is exposed.
3. **Activity.** Seven `VerdictService/Evaluate` calls in three sessions on one device: two reads of `~/.aws/credentials`, a write to `~/.claude/settings.json`, an upload to a paste site, `rm -rf /`, `cargo build`, and another credential read in a third session. The whole set was then run a second time.
4. **Findings.** `ResponseService/ListFindings` after each round.
5. **Incidents.** `ResponseService/ListIncidents`.
6. **Triage.** `UpdateFinding` to Resolved with a note, then straight back to Open.
7. **Review queue and suppression.** `SurfaceService/ListReviewQueue`, `DecideReviewCluster` with `suppress` on the credential cluster, then the same read again.
8. **Export.** `OverviewService/ExportOcsf`, summarised by class and status.
9. **Missing surfaces.** Probes for suppression, incident update, merge, assignment, detection rule, detection replay, intel, hunt, playbook and detection metrics methods.
10. **Writing a rule with tests.** Added `det-47` (an SSH private key read, `status: experimental`, ceiling `record`) and its positive and negative fixtures to `packs/detections/`. Then ran `cargo test -p grdr-conformance --test airgap_s31`, the only test that exercises the shipped rules. The change was reverted afterwards.
11. **Air gap.** `grdr airgap build --packs-dir packs --ephemeral-dev-keys`, with the manifest read for intel and detection entries.
12. **CLI.** `grdr --help`, looking for any content, detection or intel command.

Read in code only, not run:

- The daemon and engine. #135 records that the detection engine and intel are not wired there; the inventory audit found that the daemon never checks in (#314).
- The console Respond, Review Queue and Coverage pages (`web/apps/console/src/pages/`). Their RPCs were driven directly in steps 4 to 8.
- The updater's handling of `PackKind::Detection` and `Intel` packs.

## Walkthrough

### 1. Write a detection rule with tests and ship it in Watch

What exists (code): a Sigma dialect with an `x_grdr` block, 46 rules in `packs/detections/rules/`, and two fixtures per rule. There is also a signed manifest (`signature.json`) and an engine, `SigmaDetectionEngine`, with correlations, an origin cap and response simulation.

What does not:

- **The engine is never hosted (code).**
  - `SigmaDetectionEngine::load_signed_pack` has one caller outside tests, `crates/grdr-conformance/src/pack_fixtures.rs`. grdr-daemon, grdr-engine, grdr-hook and grdr-server never reference it.
  - The server uses only `finding_from_receipt`, `correlate_incidents`, `response` and `kill_switch` from the detect module. (#420 for the server; #135 for the device)
- **Writing a rule fails at the signature (run).**
  - With `det-47` and its two fixtures added, both tests in `airgap_s31` failed with `disk files in grdr.det.core diverge from signed manifest`.
  - The fixtures never ran. Nothing in the repository signs a pack; `scripts/` and the `grdr` CLI have no signing command. (#422)
- **Fixtures do not test the engine (code).** `execute_detection_fixtures` matches fixtures with its own evaluator, `eval_condition_for_fixture` in `pack_fixture_eval.rs`, instead of the engine's `evaluate_compiled_rule`. A fixture can pass on logic the engine evaluates differently. (#422)
- **Two fixture formats (code).** `detection-fixtures.yaml` uses an inline `payload` map; `detection-fixtures-ext.yaml` uses flattened keys. (#422)
- **No CLI (run).** `grdr --help` has no `content`, `detect`, `rule` or `intel` command. Design 13 specifies `grdr content lint` and `test` for organisation rules. (#422)
- **Customers cannot add rules (code).**
  - Only `grdr.det.core`, `grdr.det.experimental` and `grdr.det.tripwires` count as official (`engine.rs`).
  - `packs/trust-roots.toml` lists one signer, and no API uploads a pack. (#423)
- **"Ship it in Watch" has no meaning for detections (code).**
  - `x_grdr.mode_default` is read by no code. It is free text that names policy rule ids such as `essentials.cred-store.read (Ask)`, and those ids are not even the ones the running engine enforces (#356).
  - `status` is read only to skip `deprecated` rules and to clamp the ceiling.
  - `response.mode: simulate` is required of every rule by conformance, but nothing executes responses.
  - Packs have no Off, Watch, Ask or Block setting and no would-have-fired counts. (#424)
- **Rules written into code (code).**
  - `builtins.rs` hardcodes rows 33, 34, 45 and 46, with their own windows and rule ids.
  - `session.rs` hardcodes two escalations; one of them, `grdr.destructive.mass-change`, is also in `session-rules.yaml`.
  - `session-rules.yaml` is compiled in with `include_str!`, so a content update cannot change it.
  - Row 46's id is `grdr.det.judge-probing`, unlike the `grdr.det.core.rNN.*` form of the other 45. (#433)

### 2. Tune it: suppressions, thresholds, exceptions, preview

- **Suppress does not suppress (run).**
  - `DecideReviewCluster` with `suppress` set the cluster to `REVIEW_CLUSTER_STATUS_SUPPRESSED`.
  - The same credential read afterwards still created a new open Finding.
  - The suppressed cluster kept counting (occurrences 3 to 6), its score rose from 84 to 90, and the suppression has no expiry or scope. (#425)
- **Three suppression notions (code).**
  - The proto `Suppression` in `finding.proto` is rule-scoped.
  - The server struct in `surfaces_respond_triage.rs` is per Finding, with a 30-day literal, and `respond_approve_suppression` has no route (run: `ApproveSuppression` and `CreateSuppression` both returned 404).
  - The review-queue decision is a third.
  - No code reads suppressions when raising a Finding. (#425)
- **No tunables (code).**
  - `count_threshold` and `window_secs` in `session-rules.yaml` are read only from the compiled-in copy, capped by constants.
  - There is no organisation, group or customer override.
  - The rule YAML's `falsepositives` is never parsed. (#425)
- **No preview (run and code).** `ReplayDetection` returned 404, as did `RunHunt` and `ListHunts`. The only replay, `ReplayRule`, replays Cedar policy rules. `run_hunt_over_store` exists but has no route. (#426)

### 3. Threat intelligence: refresh, offline import, reaching endpoints

- **The intel library is unused (code).**
  - `crates/grdr-intel` normalises OpenSSF malicious packages, GHSA and CISA KEV, and encodes STIX, TAXII, MISP and OSV.
  - No crate or program depends on it. It has no HTTP client and no scheduler, and no feed list or interval exists anywhere.
  - Run: `ListIndicators` and `ImportIntel` returned 404. (#427)
- **Intel-driven rules cannot fire (code).** Rows 20 and 21 match `target.classes` `intel-known-malicious`, `intel-typosquat` and `advisory-vulnerable-version`. No Rust code sets these classes; they appear only in the rules and fixtures. (#135, #427)
- **Shipped sample data (run).**
  - `packs/intel/sample-intel-pack.json` has made-up records (`pkg:npm/guardrails-fake-helper`, `GHSA-0000-0000-0002`) under the real-looking id `grdr.intel.core`.
  - The air-gap bundle manifest listed it under `grdr.intel`, so it ships to air-gapped sites. (#429)
- **Offline import (run).** `grdr airgap build` packages the whole `packs/` folder (170 entries in this run) with no intel-specific handling. No server importer exists to apply intel from a bundle. (#154, #427)
- **Customer controls (code).**
  - No organisation indicator list: `OrgIntel` exists only as an update pack kind.
  - No local override of a vendor record.
  - No intel age in the console, and no intel reference on a Finding. (#428)
- **Settings in code (code).** These are Rust constants rather than limits:
  - `MAX_HOURLY_INTEL_BLOCKS`, `MIN_SIGHTINGS_COHORT_K`, `MIN_ORG_TENURE_DAYS` and the lane caps.
  - Two forbidden-key lists that differ: `intel-governance.yaml` and `P7_FORBIDDEN_KEYS` in `p7_delta.rs`.
  - The intel size cap is set twice. (#427)

### 4. Findings to Incidents: grouping, triage, closing, false positives

- **Every prompt is an alert (run).**
  - Each Ask verdict produced a "Approval requested for ..." Finding: High for the credential reads, Medium for `rm -rf /`.
  - Two identical reads in one session gave two separate High Findings.
  - The paste upload in Watch gave a Low "Watch alert".
  - All six came from `finding_from_receipt`, whose severities come from risk cut-offs 70, 60 and 40 in `detect.rs`, and none carries a detection rule id. (#421)
- **Incidents are rebuilt per read (run and code).**
  - `ListIncidents` returned three Incidents titled "claude-code session incident (N)", one per session.
  - `correlate_incidents` groups by device and session with no window, on every read; nothing is persisted.
  - A second grouping implementation (`group_finding_into_incident`, with a 24-hour literal) is used only by tests. (#430)
- **No closing reason, no owner, free reopen (run).**
  - `UpdateFinding` moved a Finding to Resolved and straight back to Open with no reason.
  - The note is written only into the audit summary, under the literal actor `console-operator`, and the console never sends one.
  - `UpdateIncident`, `MergeIncidents` and `AssignFinding` returned 404. (#430)
- **No false-positive measure (code).**
  - No disposition exists, so precision cannot be computed.
  - Per-rule data is limited to `hits`, `would_ask_hits` and `would_block_hits`, which also count tester calls (#362).
  - Run: `GetDetectionMetrics` returned 404.
  - The `content-report.json` that design 13 puts in every detection pack does not exist. (#431)
- **Two triage queues (run).** The review queue clusters receipts, scores them with literals (92, 78, 74, 42, 14 in `surfaces_review.rs`) and shows the same events as the Findings list, with its own "suppress". (#425, #430)
- **Several Finding types (run and code).**
  - Finding is defined in `grdr-model`, in `common/v1alpha1/resources.proto` and in `finding/v1alpha1/finding.proto`.
  - Severity is ordered in four places.
  - In the OCSF export, the same credential read appeared as a High Detection Finding (class 2004) and a Medium API Activity record (class 6003).
  - Every Finding is exported with `status_id: 1` whatever its lifecycle. (#434)
- **No catalogue (code).**
  - The console has no Detections page.
  - The Coverage page is agent and OS coverage, not technique coverage.
  - The ATLAS and OWASP mappings each rule declares are shown nowhere.
  - A Finding's rule link goes to the policy rule list. (#432)

### 5. Detection content updates and rollback

- **No consumer (code).**
  - `grdr-update` and `grdr-updater` know `PackKind::Detection` and `Intel`, and have TUF rollback protection and slot rollback.
  - No endpoint program loads detection or intel packs, and session rules are compiled in.
  - An updated detection pack therefore changes nothing on a device. (#135, #433)
- **No staged rollout or gates (code).** Design 13's bake times and the three detection gates in `rollout-gates.toml` (finding rate, load errors, detection lag) are not implemented. Nothing reports which detection version a device runs, and there is no one-step rollback of content. (#435)

## Perspectives

| Perspective | What they get today | What they need next | Issues |
|---|---|---|---|
| Enterprise | Policy verdicts relabelled as Findings; no rule list; no review of detection content | Detection-as-code with lint, test and sign in CI; organisation packs; a coverage map; precision per rule from closing reasons; Incidents with owners and closing reasons | #422, #423, #432, #431, #430 |
| Air-gapped | A bundle that carries the vendor packs and a fake intel sample | Intel and rule updates imported offline on a schedule, with age shown; organisation packs signed locally | #154, #427, #429, #423 |
| Standalone developer | Built-in policy only; no detection runs on the device | Good detections on by default with no tuning, and no stream of "approval requested" alerts | #135, #421, #433 |
| Embedded / OEM | Nothing a host can add; Findings only by pulling the console API | The host's own signed detection pack; Findings in the host's UI through a stable feed | #423, #396, #434 |
| MSP | No detection settings at all | Tune once in a provider layer, with per-customer exceptions; staged content rollout per customer ring | #425, #357, #435 |

## Competitor comparison

Reference only: patterns to learn from, not products to integrate.

| Capability | Elastic Security | Sigma (SigmaHQ) | Panther | Microsoft Sentinel | Bitdefender GravityZone | Origin | Guardrails today |
|---|---|---|---|---|---|---|---|
| Detection as code | Detection-rules repository with custom rule folders, unit tests, import and export, Terraform | `sigma check` validates rules in CI | `panther_analysis_tool test`, with a `--minimum-tests` gate and mocks | Not covered here | Custom detection rules through the console and API | Vendor-maintained detections, on by default | No command; adding a rule breaks the only test (#422) |
| Preview before live | Rule preview in Kibana | Not applicable | Unit tests locally | Analytics rule wizard shows past alerts | Not documented | Not documented | None (#426) |
| Exceptions and tuning | Rule exceptions, shared exception lists, value lists | Filters: separate files that target rules by id | In rule code | Automation rules that can expire | Custom exclusion rules that stop incidents | Not documented | Suppress that suppresses nothing (#425) |
| Incident grouping | Not covered here | Correlation meta-rules | Not covered here | Per rule: entity, time window, "re-open closed matching incidents" | Incidents page | Session reconstruction | Device and session only, recomputed per read (#430) |
| Closing and false-positive rate | Not covered here | Not applicable | Not covered here | Closing classification: true, benign, false positive or undetermined | Not documented | Not documented | No disposition, no precision (#430, #431) |
| Customer-scoped rules | Space-level rules | Not applicable | Not covered here | Workspace | `targets` per managed company in `createCustomRule` | Not documented | Not possible (#423) |

Sources:
- Elastic: https://www.elastic.co/blog/elastic-security-detection-engineering, https://www.elastic.co/security-labs/detection-as-code-timeline-and-new-features, https://www.elastic.co/security-labs/managing-rules-with-terraform
- Sigma: https://sigmahq.io/docs/meta/filters.html, https://sigmahq.io/docs/meta/, https://blog.sigmahq.io/introducing-sigma-filters-204bd8496273
- Panther: https://docs.panther.com/detections/testing, https://docs.panther.com/panther-developer-workflows/detections-repo/pat/pat-commands
- Microsoft Sentinel: https://docs.azure.cn/en-us/sentinel/scheduled-rules-overview, https://techcommunity.microsoft.com/blog/microsoftsentinelblog/automating-microsoft-sentinel-part-2-automate-the-mundane-away/4416378
- Bitdefender: https://www.bitdefender.com/business/support/en/77209-396279-custom-exclusion-rules.html, https://www.bitdefender.com/business/support/en/77209-1486297-detection-and-exclusion-criteria.html
- Origin: https://www.originhq.com/changelog, https://www.originhq.com/platform

Caveats:
- The Sentinel grouping and reopen settings come from Microsoft's documentation as mirrored on docs.azure.cn. The closing classifications come from Microsoft's Tech Community blog.
- Origin's public material describes detections that it maintains and leaves on by default. No public guide describes tuning or Incident workflow.
- Bitdefender's per-company `targets` parameter is from its API release notes, as summarised in its support pages.

What to take from each, as patterns rather than integrations:
- **Panther:** a minimum-tests gate (one passing and one failing test) enforced by the same tool locally and in CI (#422).
- **Sigma:** exclusions as separate files that name rule ids, so a vendor update never collides with local tuning (#425).
- **Elastic:** custom rules and exceptions exported together as code, with a preview of past matches (#422, #426).
- **Sentinel:** grouping and reopen as per-rule settings, and a closing classification that feeds a per-rule false-positive rate (#430, #431).
- **Bitdefender:** exclusions that stop an incident before it is created, and custom rules targeted per managed company (#425, #423).

## Findings

Severity:
- **Critical:** the flow cannot deliver its purpose at all.
- **High:** a control a customer needs to detect or tune safely is missing or does not work.
- **Medium:** a capability or refinement a customer will ask for next.

| # | Severity | Perspective | Finding | Issue |
|---|---|---|---|---|
| 1 | Critical | All | The shipped detection rules never run; the server does not evaluate ingested events against them | #420 |
| 2 | Critical | All | The threat intelligence library has no consumer: no mirror, no refresh, no delivery, and intel rules cannot fire | #427 |
| 3 | High | All | Every prompt and block becomes a Finding, with severities from literals in code and no dedup | #421 |
| 4 | High | Enterprise, OEM | No lint, test or sign tooling; fixtures use their own evaluator and two formats; adding a rule breaks the only test | #422 |
| 5 | High | Enterprise, OEM, MSP | Organisations and partners cannot add a detection pack; official pack ids and the one signer are fixed | #423 |
| 6 | High | All | No Off, Watch, Ask or Block for detection packs; `mode_default` and `status` drive nothing | #424 |
| 7 | High | All | Suppression is three unconnected notions, none applied; thresholds cannot be tuned | #425 |
| 8 | High | Enterprise, MSP | No preview of a rule or tuning change over history; hunts are unreachable | #426 |
| 9 | High | All | Incidents are recomputed per read, with no owner, closing reason, merge or reopen rule | #430 |
| 10 | High | Enterprise, MSP | Detection content reaches devices all at once, with no gates and no one-step rollback | #435 |
| 11 | High | Air-gapped | A sample intel pack with made-up records ships in packs and in the air-gap bundle | #429 |
| 12 | Medium | Enterprise | No precision per rule and no content report | #431 |
| 13 | Medium | Enterprise | No detection catalogue, coverage map or rule pages in the console | #432 |
| 14 | Medium | All | Detection rows and session escalations hardcoded in Rust and compiled-in session rules | #433 |
| 15 | Medium | Enterprise, OEM | Several Finding and Incident types; OCSF export always reports status 1 and differing severities | #434 |
| 16 | Medium | Enterprise, Air-gapped | No organisation indicators, no local intel overrides, no intel reference on a Finding | #428 |

Existing issues extended rather than duplicated:
- #135 (daemon and engine wiring): device-side hosting of the same engine and intel matching for rows 20 and 21.
- #154 (air-gap bundles and importer): scheduled offline import of intel and organisation packs.
- #357 (policy layers): detection Mode, tunables and suppressions live in the same layers, the MSP "tune once" path.
- #396 (event webhooks): the Finding feed for OEM hosts uses the canonical type of #434.
- #361 (policy replay): one shared set of replay bounds with #426.

Suggested order:
1. #420 and #421, so Findings come from rules that run.
2. #427 and #429, so intelligence is real and current.
3. #433, #422 and #423, so all detection content is data that teams can write, test and sign.
4. #424, #425 and #426, so rules ship in Watch and can be tuned and previewed.
5. #430, #431 and #434, so Incidents are worked and measured.
6. #432, #428 and #435 for the console, intel controls and staged content rollout.

## Hard-coded behaviour, duplicated sources of truth and coupled designs

Each finding issue carries an "Axiomatic design" section with its functional requirements, design parameters and design matrix. The cross-cutting cases:

**Hard-coded or compile-time-only behaviour that should be data on a general mechanism**

| What | Where | Should be | Issue |
|---|---|---|---|
| Finding severity cut-offs 70, 60, 40 and tamper tag names | `crates/grdr-core/src/detect.rs` | Severity declared on the rule | #421 |
| Official pack ids `grdr.det.core`, `.experimental`, `.tripwires` | `crates/grdr-core/src/detect/engine.rs` | Origin from the verifying signer | #423 |
| Rows 33, 34, 45, 46 with windows and ids | `crates/grdr-core/src/detect/builtins.rs` | Correlation rules in the pack | #433 |
| Escalations `grdr.destructive.mass-change`, `session.quarantined-child-sink` | `crates/grdr-core/src/session.rs` | Session rules in the pack | #433 |
| `session-rules.yaml` compiled in with `include_str!` | `crates/grdr-core/src/session/rules.rs` | Loaded from installed signed content | #433 |
| Correlation span 3600 | `engine.rs` | Rule field, bound in `contracts/limits.toml` | #433 |
| Incident merge window 86,400 s; caps 2,000 and 1,000 | `surfaces_respond_triage.rs` | Grouping settings with limits | #430 |
| Suppression maximum 30 days | `surfaces_respond_soar_sup.rs` | One suppression record, bound in limits | #425 |
| Review scores 92, 78, 74, 42, 14 | `surfaces_review.rs` | Derived from rule severity and precision | #425 |
| Audit actor `console-operator` on Finding updates | `store/response_ops.rs` | The authenticated principal | #430 |
| OCSF `status_id: 1` | `programs/grdr-server/src/exports.rs` | Mapped from lifecycle | #434 |
| Intel breaker, cohort and tenure constants, lane caps | `crates/grdr-intel/src/` | `contracts/limits.toml` | #427 |
| Feed list (none exists) | Absent | A signed list pack | #427 |

**Duplicated sources of truth**
- Fixture matching: the engine and `eval_condition_for_fixture` (#422).
- Fixture formats: inline payload and flattened keys (#422).
- Suppressions: the proto, the server struct and the review-queue decision (#425).
- Incident grouping: `correlate_incidents` and `group_finding_into_incident` (#430).
- Finding and Incident types: `grdr-model`, two protos and `RespondIncident`. Severity order: four functions (#434).
- `grdr.destructive.mass-change`: `session.rs` and `session-rules.yaml` (#433).
- Forbidden intel keys: `intel-governance.yaml` and `P7_FORBIDDEN_KEYS`. The intel size cap: `intel_base_max_mb` and `max_pack_bundle_bytes` (#427).
- Guard domains: the sample intel pack and `packs/lists/network-endpoints.yaml` (#429).
- `mode_default` names policy ids from the signed Cedar pack, while the engine enforces the Rust copy with other ids (#424, #356).

**Coupled designs**
- Alerting is coupled to policy enforcement: a Finding exists only because a policy verdict was not Allow, so tuning policy changes alerting and the reverse (#421).
- Content updates are coupled to binary releases, because session rules and built-in rows are compiled in (#433).
- Triage state is coupled to the read path: Incidents are rebuilt on each list, so they cannot hold an owner or a history (#430).

### Out of scope, noted for other audits

- Delivering packs from server to device, and check-in, belong to the propagation audit (#219). #314 and #209 cover the delivery trigger.
- Approver roles and proof of a person belong to the identity audit (#220). #424 and #425 consume them.
- Rings for vendor content updates in general belong to the update audit (#214). #435 asks for one ring model shared with #364.
