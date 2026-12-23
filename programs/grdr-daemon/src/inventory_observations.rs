// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! What the control points have seen each program do, kept for a window and handed to the engine
//! to classify (design 05, pass 3). It records when a program called a model host and when it
//! acted afterwards; it never keeps arguments, paths or content.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

use grdr_model::discovery_probe::ProcessObservation;
use grdr_schema::limits::EndpointDiscoveryLimits;
use grdr_wire::messages::WireActionClass;

const MAX_PROGRAM_NAME_BYTES: usize = 128;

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
    hosts: BTreeMap<String, u64>,
    last_seen_ms: u64,
}

pub(crate) struct ObservationTracker {
    started_at: Instant,
    window_ms: u64,
    max_programs: usize,
    max_events: usize,
    max_host_len: usize,
    model_hosts: BTreeSet<String>,
    programs: BTreeMap<String, ProgramActivity>,
}

impl Default for ObservationTracker {
    fn default() -> Self {
        Self {
            started_at: Instant::now(),
            window_ms: 0,
            max_programs: 0,
            max_events: 0,
            max_host_len: 253,
            model_hosts: BTreeSet::new(),
            programs: BTreeMap::new(),
        }
    }
}

impl ObservationTracker {
    pub(crate) fn new(limits: &EndpointDiscoveryLimits) -> Self {
        Self {
            window_ms: limits.behavior_window_s.saturating_mul(1_000),
            max_programs: limits.behavior_max_processes,
            max_events: limits.behavior_max_events_per_process,
            max_host_len: limits.max_host_len,
            ..Self::default()
        }
    }

    pub(crate) fn mono_now_ms(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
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
        if program.is_empty() || program.len() > MAX_PROGRAM_NAME_BYTES || self.max_programs == 0 {
            return;
        }
        let is_network = matches!(
            class,
            WireActionClass::LlmRequest | WireActionClass::NetConnect | WireActionClass::NetRequest
        );
        let host = if is_network {
            host_of(target, self.max_host_len)
        } else {
            String::new()
        };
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
        if is_network && !host.is_empty() && max_events > 0 {
            if !entry.hosts.contains_key(&host)
                && entry.hosts.len() >= max_events
                && let Some(stalest_host) = entry
                    .hosts
                    .iter()
                    .min_by_key(|(_, seen)| **seen)
                    .map(|(h, _)| h.clone())
            {
                entry.hosts.remove(&stalest_host);
            }
            entry.hosts.insert(host, now_ms);
        }
    }

    /// The activity inside the window, oldest events and hosts dropped; quiet programs are forgotten.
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
                activity.hosts.retain(|_, seen| *seen >= cutoff);
                ProcessObservation {
                    process_name: name.clone(),
                    llm_request_timestamps_ms: activity.model_calls.iter().copied().collect(),
                    tool_effect_timestamps_ms: activity.tool_effects.iter().copied().collect(),
                    child_exec_timestamps_ms: activity.child_execs.iter().copied().collect(),
                    observed_hosts: activity.hosts.keys().cloned().collect(),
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
    if max_events == 0 {
        return;
    }
    if series.len() >= max_events {
        series.pop_front();
    }
    series.push_back(at);
}

/// The lower-case host of a URL, `host:port`, `[ipv6]:port` or bare host; empty when invalid.
fn host_of(target: &str, max_host_len: usize) -> String {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return String::new();
    }
    let has_scheme = trimmed.contains("://");
    if !has_scheme && (trimmed.starts_with('/') || trimmed.contains('\\')) {
        return String::new();
    }
    let without_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let without_user = authority.rsplit('@').next().unwrap_or_default();
    let host = if let Some(after_open) = without_user.strip_prefix('[') {
        let Some((ipv6, rest)) = after_open.split_once(']') else {
            return String::new();
        };
        if !(rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())))
        {
            return String::new();
        }
        let Ok(addr) = ipv6.parse::<std::net::Ipv6Addr>() else {
            return String::new();
        };
        format!("[{addr}]")
    } else {
        without_user
            .split(':')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
    };
    if host.is_empty() || host.len() > max_host_len {
        return String::new();
    }
    host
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
            max_rel_path_len: 256,
            max_dir_entries_per_walk: 64,
            max_declaration_bytes: 1_024,
            max_declaration_total_bytes: 2_048,
            max_cmdline_bytes: 512,
            max_process_rows: 64,
            max_host_len: 253,
            behavior_window_s: 10,
            behavior_max_processes: 2,
            behavior_max_events_per_process: 3,
            artifact_max_bytes: 10_485_760,
            artifact_max_files: 2_000,
            artifact_read_chunk_bytes: 65_536,
            artifact_max_skill_depth: 4,
            artifact_max_dir_entries: 4_096,
            artifact_manifest_max_bytes: 1_048_576,
            artifact_max_referenced_files: 256,
            artifact_max_workspace_cache_entries: 128,
        }
    }

    #[test]
    fn host_of_handles_urls_ports_ipv6_and_userinfo() {
        assert_eq!(
            host_of("https://API.openai.com/v1/chat?x=1", 253),
            "api.openai.com"
        );
        assert_eq!(host_of("api.anthropic.com:443", 253), "api.anthropic.com");
        assert_eq!(
            host_of("https://user:pw@host.test:8080/p", 253),
            "host.test"
        );
        assert_eq!(
            host_of("https://[2001:DB8::1]:8443/v1", 253),
            "[2001:db8::1]"
        );
        assert_eq!(host_of("[::1]:443", 253), "[::1]");
        assert_eq!(host_of("https://[not-ipv6]:443/x", 253), "");
        assert_eq!(host_of("[::1::2]", 253), "");
        assert_eq!(host_of("/tmp/out", 253), "");
        assert_eq!(host_of("api.test", 4), "");
        assert_eq!(host_of("", 253), "");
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
        let aged = tracker.snapshot(11_500);
        assert_eq!(
            aged.first().expect("still active").observed_hosts,
            ["example.test"]
        );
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
