// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::time::Duration;

use grdr_agents::BuildingBlockScanResult;
use grdr_discover::discover::{
    BehaviorVerdict, BehavioralObservation, BuildingBlockRole, ClassifierConfig,
    CouldNotLookReason, DiscoveryVisibilityTier as Visibility, classify_behavioral_loop_v2,
};
use serde::Serialize;

use crate::cells::{Cell, Connection, Label, Packaging, Partition, Tool, Unreachable};
use crate::replay::{Event, Signal};

const DISCOVERY_WINDOW: Duration = Duration::from_secs(15 * 60);
const RECALL_TARGET: f64 = 0.85;
const PRECISION_TARGET: f64 = 0.95;
const MIN_GATED_RUNS: u32 = 200;
const WILSON_Z: f64 = 1.959_963_984_540_054;

pub struct Sample {
    detected: bool,
    pass2: Pass2Result,
    could_not_look: Option<CouldNotLookReason>,
}

enum Pass2Result {
    Skipped,
    NoMatch,
    Matched,
    Blocked,
}

#[derive(Default, Serialize)]
struct Counts {
    reachable_agents: u32,
    detected_reachable_agents: u32,
    unreachable_agents: u32,
    detected_unreachable_agents: u32,
    llm_clients: u32,
    false_positives: u32,
    pass2_matches: u32,
    pass2_blocked: u32,
    pass2_skipped: u32,
    unreachable_reasons: BTreeMap<Unreachable, u32>,
    could_not_look_reasons: BTreeMap<CouldNotLookReason, u32>,
}

#[derive(Serialize)]
struct Rate {
    estimate: f64,
    wilson_95: [f64; 2],
    target_status: TargetStatus,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
enum TargetStatus {
    InsufficientSamples,
    MeetsTarget,
    BelowTarget,
}

#[derive(Serialize)]
struct Summary {
    #[serde(flatten)]
    counts: Counts,
    recall: Option<Rate>,
    precision: Option<Rate>,
}

#[derive(Serialize)]
struct TierSummary {
    packaging: Packaging,
    visibility: Visibility,
    #[serde(flatten)]
    summary: Summary,
}

pub struct Report {
    partition: Partition,
    overall: Counts,
    packaging: BTreeMap<Packaging, Counts>,
    visibility: BTreeMap<Visibility, Counts>,
    tier: BTreeMap<(Packaging, Visibility), Counts>,
    tool: BTreeMap<Tool, Counts>,
}

#[derive(Serialize)]
pub struct Scorecard {
    schema: &'static str,
    evidence_source: &'static str,
    partition: Partition,
    discovery_window_seconds: u64,
    recall_target: f64,
    precision_target: f64,
    minimum_gated_runs: u32,
    overall: Summary,
    by_packaging: BTreeMap<Packaging, Summary>,
    by_visibility: BTreeMap<Visibility, Summary>,
    by_packaging_and_visibility: Vec<TierSummary>,
    by_tool: BTreeMap<Tool, Summary>,
}

impl Report {
    pub fn new(partition: Partition) -> Self {
        Self {
            partition,
            overall: Counts::default(),
            packaging: BTreeMap::new(),
            visibility: BTreeMap::new(),
            tier: BTreeMap::new(),
            tool: BTreeMap::new(),
        }
    }

    pub fn record(&mut self, cell: &Cell, sample: Sample) {
        for counts in [
            &mut self.overall,
            self.packaging.entry(cell.packaging).or_default(),
            self.visibility.entry(cell.visibility).or_default(),
            self.tier
                .entry((cell.packaging, cell.visibility))
                .or_default(),
            self.tool.entry(cell.requested_tool).or_default(),
        ] {
            counts.record(cell, &sample);
        }
    }

    pub fn finish(self) -> Scorecard {
        Scorecard {
            schema: "grdr.discovery-recall/v1",
            evidence_source: "instrumented-loopback-replay",
            partition: self.partition,
            discovery_window_seconds: DISCOVERY_WINDOW.as_secs(),
            recall_target: RECALL_TARGET,
            precision_target: PRECISION_TARGET,
            minimum_gated_runs: MIN_GATED_RUNS,
            overall: self.overall.summarize(),
            by_packaging: summarize(self.packaging),
            by_visibility: summarize(self.visibility),
            by_packaging_and_visibility: self
                .tier
                .into_iter()
                .map(|((packaging, visibility), counts)| TierSummary {
                    packaging,
                    visibility,
                    summary: counts.summarize(),
                })
                .collect(),
            by_tool: summarize(self.tool),
        }
    }
}

impl Counts {
    fn record(&mut self, cell: &Cell, sample: &Sample) {
        let detected = u32::from(sample.detected);
        match (cell.label, cell.unreachable()) {
            (Label::Agent, None) => {
                self.reachable_agents = self.reachable_agents.saturating_add(1);
                self.detected_reachable_agents =
                    self.detected_reachable_agents.saturating_add(detected);
            }
            (Label::Agent, Some(reason)) => {
                self.unreachable_agents = self.unreachable_agents.saturating_add(1);
                self.detected_unreachable_agents =
                    self.detected_unreachable_agents.saturating_add(detected);
                increment(&mut self.unreachable_reasons, reason);
            }
            (Label::LlmClient, _) => {
                self.llm_clients = self.llm_clients.saturating_add(1);
                self.false_positives = self.false_positives.saturating_add(detected);
            }
        }
        match sample.pass2 {
            Pass2Result::Matched => self.pass2_matches = self.pass2_matches.saturating_add(1),
            Pass2Result::Blocked => self.pass2_blocked = self.pass2_blocked.saturating_add(1),
            Pass2Result::Skipped => self.pass2_skipped = self.pass2_skipped.saturating_add(1),
            Pass2Result::NoMatch => {}
        }
        if let Some(reason) = sample.could_not_look {
            increment(&mut self.could_not_look_reasons, reason);
        }
    }

    fn summarize(self) -> Summary {
        let true_positives = self
            .detected_reachable_agents
            .saturating_add(self.detected_unreachable_agents);
        Summary {
            recall: rate(
                self.detected_reachable_agents,
                self.reachable_agents,
                RECALL_TARGET,
            ),
            precision: rate(
                true_positives,
                true_positives.saturating_add(self.false_positives),
                PRECISION_TARGET,
            ),
            counts: self,
        }
    }
}

fn increment<K: Ord>(counts: &mut BTreeMap<K, u32>, key: K) {
    let count = counts.entry(key).or_default();
    *count = count.saturating_add(1);
}

fn summarize<K: Ord>(groups: BTreeMap<K, Counts>) -> BTreeMap<K, Summary> {
    groups
        .into_iter()
        .map(|(group, counts)| (group, counts.summarize()))
        .collect()
}

fn rate(hits: u32, total: u32, target: f64) -> Option<Rate> {
    if total == 0 {
        return None;
    }
    let n = f64::from(total);
    let estimate = f64::from(hits) / n;
    let z2 = WILSON_Z * WILSON_Z;
    let scale = 1.0 + z2 / n;
    let center = (estimate + z2 / (2.0 * n)) / scale;
    let radius = WILSON_Z * ((estimate * (1.0 - estimate) + z2 / (4.0 * n)) / n).sqrt() / scale;
    let target_status = if total < MIN_GATED_RUNS {
        TargetStatus::InsufficientSamples
    } else if estimate >= target {
        TargetStatus::MeetsTarget
    } else {
        TargetStatus::BelowTarget
    };
    Some(Rate {
        estimate,
        wilson_95: [(center - radius).max(0.0), (center + radius).min(1.0)],
        target_status,
    })
}

pub fn evaluate(
    cell: &Cell,
    events: &[Event],
    mut scan: Option<BuildingBlockScanResult>,
    config: &ClassifierConfig,
) -> Sample {
    let mut observation = BehavioralObservation {
        visibility_tier: Some(cell.visibility),
        ..BehavioralObservation::default()
    };
    let mut pass2 = Pass2Result::Skipped;
    let mut last_timestamp = None::<u64>;
    let mut evidence = classify_behavioral_loop_v2(&observation, config, "");
    let mut detected = false;
    for event in events
        .iter()
        .take_while(|event| event.elapsed <= DISCOVERY_WINDOW)
    {
        let elapsed_ms = u64::try_from(event.elapsed.as_millis()).unwrap_or(u64::MAX);
        let timestamp =
            last_timestamp.map_or(elapsed_ms, |last| elapsed_ms.max(last.saturating_add(1)));
        last_timestamp = Some(timestamp);
        if matches!(event.signal, Signal::CompositionReady)
            && let Some(result) = scan.take()
        {
            pass2 = if result.blocked_reason.is_some() {
                Pass2Result::Blocked
            } else if result.detected.is_empty() {
                Pass2Result::NoMatch
            } else {
                Pass2Result::Matched
            };
            for block in result.detected {
                match block.role {
                    BuildingBlockRole::Orchestrator => {
                        observation.orchestrator_blocks.push(block.block_id)
                    }
                    BuildingBlockRole::ProtocolBridge => {
                        observation.protocol_bridge_blocks.push(block.block_id)
                    }
                    _ => {}
                }
            }
        }
        observe(&mut observation, cell, event.signal, timestamp);
        evidence = classify_behavioral_loop_v2(&observation, config, "");
        detected |= matches!(
            evidence.assessment.verdict,
            BehaviorVerdict::AgentSuspected | BehaviorVerdict::AgentClassified
        );
    }
    Sample {
        detected,
        pass2,
        could_not_look: evidence.could_not_look,
    }
}

fn observe(observation: &mut BehavioralObservation, cell: &Cell, signal: Signal, timestamp: u64) {
    let plaintext = matches!(
        cell.visibility,
        Visibility::ExplicitListener | Visibility::SdkOrHooks
    );
    let flow_timing = plaintext || cell.visibility == Visibility::ConnectSni;
    let sees_connect = flow_timing
        || (cell.visibility == Visibility::ConnectOnlyNoFlowTiming
            && (cell.connection == Connection::Fresh
                || observation.llm_request_timestamps_ms.is_empty()));
    match signal {
        Signal::ModelRequest if sees_connect => {
            observation.llm_request_timestamps_ms.push(timestamp)
        }
        Signal::ToolEffect(Tool::Exec) if cell.visibility != Visibility::NetIndirect => {
            observation.child_exec_timestamps_ms.push(timestamp);
        }
        Signal::ToolEffect(Tool::File) if flow_timing => {
            observation.tool_effect_timestamps_ms.push(timestamp)
        }
        Signal::ToolEffect(Tool::InProcess) if plaintext => {
            observation.tool_effect_timestamps_ms.push(timestamp)
        }
        _ => {}
    }
}
