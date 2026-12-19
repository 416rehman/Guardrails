// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! What the control points have seen each program do, kept for a window and handed to the engine
//! to classify (design 05, pass 3). It records when a program called a model host and when it
//! acted afterwards; it never keeps arguments, paths or content.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use grdr_model::discovery_probe::ProcessObservation;
use grdr_schema::limits::EndpointDiscoveryLimits;
use grdr_wire::messages::WireActionClass;

/// What one event says about the program that caused it.
enum Activity {
    ModelCall,
    ToolEffect,
    ChildExec,
    Contact,
}

#[derive(Default)]
struct ProgramActivity {
    model_calls: VecDeque<u64>,
    tool_effects: VecDeque<u64>,
    child_execs: VecDeque<u64>,
    hosts: BTreeSet<String>,
    last_seen_ms: u64,
}

#[derive(Default)]
pub(crate) struct ObservationTracker {
    window_ms: u64,
    max_programs: usize,
    max_events: usize,
    model_hosts: BTreeSet<String>,
    programs: BTreeMap<String, ProgramActivity>,
}

impl ObservationTracker {
    pub(crate) fn new(limits: &EndpointDiscoveryLimits) -> Self {
        Self {
            window_ms: limits.behavior_window_s.saturating_mul(1_000),
            max_programs: limits.behavior_max_processes,
            max_events: limits.behavior_max_events_per_process,
            ..Self::default()
        }
    }

    /// The model hosts of the catalogue, so a plain connection to one counts as a model call.
    pub(crate) fn set_model_hosts(&mut self, hosts: &[String]) {
        self.model_hosts = hosts.iter().cloned().collect();
    }

    pub(crate) fn record(
        &mut self,
        program: &str,
        class: WireActionClass,
        target: &str,
        now_ms: u64,
    ) {
        let program = program.trim().to_ascii_lowercase();
        if program.is_empty() {
            return;
        }
        let host = host_of(target);
        let Some(activity) = self.classify(class, &host) else {
            return;
        };
        if !self.programs.contains_key(&program) && self.programs.len() >= self.max_programs {
            self.evict_stalest();
        }
        let max_events = self.max_events;
        let entry = self.programs.entry(program).or_default();
        entry.last_seen_ms = now_ms;
        let series = match activity {
            Activity::ModelCall => Some(&mut entry.model_calls),
            Activity::ToolEffect => Some(&mut entry.tool_effects),
            Activity::ChildExec => Some(&mut entry.child_execs),
            Activity::Contact => None,
        };
        if let Some(series) = series {
            push_bounded(series, now_ms, max_events);
        }
        if !host.is_empty() && entry.hosts.len() < max_events {
            entry.hosts.insert(host);
        }
    }

    /// The activity inside the window, oldest events dropped; programs gone quiet are forgotten.
    pub(crate) fn snapshot(&mut self, now_ms: u64) -> Vec<ProcessObservation> {
        let cutoff = now_ms.saturating_sub(self.window_ms);
        self.programs
            .retain(|_, activity| activity.last_seen_ms >= cutoff);
        self.programs
            .iter_mut()
            .map(|(name, activity)| {
                for series in [
                    &mut activity.model_calls,
                    &mut activity.tool_effects,
                    &mut activity.child_execs,
                ] {
                    series.retain(|at| *at >= cutoff);
                }
                ProcessObservation {
                    process_name: name.clone(),
                    llm_request_timestamps_ms: activity.model_calls.iter().copied().collect(),
                    tool_effect_timestamps_ms: activity.tool_effects.iter().copied().collect(),
                    child_exec_timestamps_ms: activity.child_execs.iter().copied().collect(),
                    observed_hosts: activity.hosts.iter().cloned().collect(),
                }
            })
            .collect()
    }

    fn classify(&self, class: WireActionClass, host: &str) -> Option<Activity> {
        match class {
            WireActionClass::LlmRequest => Some(Activity::ModelCall),
            WireActionClass::NetConnect | WireActionClass::NetRequest => {
                Some(if self.model_hosts.contains(host) {
                    Activity::ModelCall
                } else {
                    Activity::Contact
                })
            }
            WireActionClass::Exec | WireActionClass::AgentSpawn => Some(Activity::ChildExec),
            WireActionClass::FileWrite
            | WireActionClass::FileDelete
            | WireActionClass::McpCall
            | WireActionClass::ConfigChange => Some(Activity::ToolEffect),
            _ => None,
        }
    }

    fn evict_stalest(&mut self) {
        let stalest = self
            .programs
            .iter()
            .min_by_key(|(_, activity)| activity.last_seen_ms)
            .map(|(name, _)| name.clone());
        if let Some(name) = stalest {
            self.programs.remove(&name);
        }
    }
}

fn push_bounded(series: &mut VecDeque<u64>, at: u64, max_events: usize) {
    if series.len() >= max_events {
        series.pop_front();
    }
    series.push_back(at);
}

/// The lower-case host of a URL, `host:port` or bare host; empty when there is none.
fn host_of(target: &str) -> String {
    let without_scheme = target.split_once("://").map_or(target, |(_, rest)| rest);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let without_user = authority.rsplit('@').next().unwrap_or_default();
    let host = without_user.split(':').next().unwrap_or_default();
    host.trim().to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> EndpointDiscoveryLimits {
        EndpointDiscoveryLimits {
            scan_interval_min_s: 15,
            scan_interval_default_s: 300,
            scan_interval_max_s: 21_600,
            watch_debounce_s: 2,
            full_resync_interval_s: 86_400,
            max_watched_routes: 16,
            max_probe_files: 8,
            max_probe_total_bytes: 64,
            max_probe_depth: 3,
            max_declaration_bytes: 1_024,
            behavior_window_s: 10,
            behavior_max_processes: 2,
            behavior_max_events_per_process: 3,
        }
    }

    #[test]
    fn host_of_handles_urls_ports_and_userinfo() {
        assert_eq!(
            host_of("https://API.openai.com/v1/chat?x=1"),
            "api.openai.com"
        );
        assert_eq!(host_of("api.anthropic.com:443"), "api.anthropic.com");
        assert_eq!(host_of("https://user:pw@host.test:8080/p"), "host.test");
        assert_eq!(host_of(""), "");
    }

    #[test]
    fn model_calls_and_effects_are_kept_per_program_within_the_window() {
        let mut tracker = ObservationTracker::new(&limits());
        tracker.set_model_hosts(&["api.openai.com".to_owned()]);
        tracker.record(
            "Bot",
            WireActionClass::NetConnect,
            "api.openai.com:443",
            1_000,
        );
        tracker.record("bot", WireActionClass::FileWrite, "/tmp/out", 1_500);
        tracker.record(
            "bot",
            WireActionClass::NetConnect,
            "example.test:443",
            2_000,
        );
        let seen = tracker.snapshot(3_000);
        assert_eq!(seen.len(), 1);
        let bot = seen.first().expect("one program");
        assert_eq!(bot.process_name, "bot");
        assert_eq!(bot.llm_request_timestamps_ms, [1_000]);
        assert_eq!(bot.tool_effect_timestamps_ms, [1_500]);
        assert_eq!(bot.observed_hosts, ["api.openai.com", "example.test"]);
        assert!(tracker.snapshot(60_000).is_empty());
    }

    #[test]
    fn the_program_and_event_bounds_hold() {
        let mut tracker = ObservationTracker::new(&limits());
        for at in 0..10 {
            tracker.record("a", WireActionClass::LlmRequest, "", at);
        }
        tracker.record("b", WireActionClass::LlmRequest, "", 20);
        tracker.record("c", WireActionClass::LlmRequest, "", 30);
        let seen = tracker.snapshot(31);
        let names: Vec<&str> = seen.iter().map(|o| o.process_name.as_str()).collect();
        assert_eq!(names, ["b", "c"]);
        let mut tracker = ObservationTracker::new(&limits());
        for at in 0..10 {
            tracker.record("a", WireActionClass::LlmRequest, "", at);
        }
        let only = tracker.snapshot(10);
        assert_eq!(
            only.first().map(|o| o.llm_request_timestamps_ms.len()),
            Some(3)
        );
    }
}
