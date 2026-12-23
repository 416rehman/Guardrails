// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! What the daemon knows about its own agent inventory: the last scan, the last check-in, and the
//! snapshot the server holds, which decides what the next check-in sends (design 05, DI-31).

use grdr_model::discovery_probe::{AgentDrift, CatalogueRoutePlan};
use grdr_model::{
    Device, DeviceCheckinRequest, DiscoveryReport, HookInstallMode, Inventory, InventoryIndex,
};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::WireActionClass;
use serde::Serialize;

use crate::catalogue_packs::safe_route_plan;
use crate::hook_reconcile::HookStatus;
use crate::inventory_observations::ObservationTracker;
use crate::p8_scrub::scrub_p8_text;
use crate::uplink::CheckinIntent;

/// What a scan found, in counts; the items themselves live in `DaemonData::discovery`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ScanSuccess {
    pub(crate) at_unix_s: i64,
    pub(crate) agents: usize,
    pub(crate) mcp_servers: usize,
    pub(crate) artifacts: usize,
}

/// A step that did not complete: the registered code and why.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct StepFailure {
    pub(crate) at_unix_s: i64,
    pub(crate) code: String,
    pub(crate) reason: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum ScanStatus {
    #[default]
    NeverRun,
    Succeeded {
        last: ScanSuccess,
    },
    Failed {
        failure: StepFailure,
        last_success: Option<ScanSuccess>,
    },
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum CheckinStatus {
    #[default]
    NeverTried,
    Delivered {
        at_unix_s: i64,
    },
    Failed {
        failure: StepFailure,
        last_delivered_unix_s: Option<i64>,
    },
}

/// Where the daemon looks for agents, as the engine's catalogue says; nothing can be scanned
/// before the engine has answered.
pub(crate) enum CatalogueState {
    NotLoaded,
    Loaded {
        plan: CatalogueRoutePlan,
        /// The pack files the plan was derived from, so a change in them is noticed.
        packs_fingerprint: String,
    },
}

/// The inventory the server holds for this device, as its last verified reply showed it.
#[derive(Debug, Clone, Default)]
pub(crate) enum ServerHeld {
    #[default]
    Unknown,
    Echoed(InventoryIndex),
}

pub(crate) struct InventoryState {
    pub(crate) scan_interval_s: u64,
    /// The operator's `[discovery] hook_install`; unset, the daemon decides by enrolment.
    pub(crate) hook_install: Option<HookInstallMode>,
    pub(crate) hooks: HookStatus,
    pub(crate) catalogue: CatalogueState,
    pub(crate) scan: ScanStatus,
    pub(crate) checkin: CheckinStatus,
    pub(crate) server_held: ServerHeld,
    pub(crate) last_full_sent_unix_s: Option<i64>,
    pub(crate) pending_full_sent_unix_s: Option<i64>,
    pub(crate) drift: Vec<AgentDrift>,
    pub(crate) tracker: ObservationTracker,
}

impl CatalogueState {
    pub(crate) fn plan(&self) -> Option<&CatalogueRoutePlan> {
        match self {
            Self::NotLoaded => None,
            Self::Loaded { plan, .. } => Some(plan),
        }
    }

    pub(crate) fn packs_fingerprint(&self) -> &str {
        match self {
            Self::NotLoaded => "",
            Self::Loaded {
                packs_fingerprint, ..
            } => packs_fingerprint,
        }
    }
}

impl StepFailure {
    fn without_reason(&self) -> Self {
        Self {
            reason: String::new(),
            ..self.clone()
        }
    }
}

impl ScanStatus {
    fn without_reasons(&self) -> Self {
        match self {
            Self::Failed {
                failure,
                last_success,
            } => Self::Failed {
                failure: failure.without_reason(),
                last_success: last_success.clone(),
            },
            other => other.clone(),
        }
    }
}

impl CheckinStatus {
    fn without_reasons(&self) -> Self {
        match self {
            Self::Failed {
                failure,
                last_delivered_unix_s,
            } => Self::Failed {
                failure: failure.without_reason(),
                last_delivered_unix_s: *last_delivered_unix_s,
            },
            other => other.clone(),
        }
    }
}

impl InventoryState {
    /// `configured_interval_s` is the operator's `install.toml` value; the limits bound it.
    pub(crate) fn new(
        configured_interval_s: Option<u64>,
        hook_install: Option<HookInstallMode>,
    ) -> Self {
        Self {
            scan_interval_s: bounded_scan_interval(configured_interval_s),
            hook_install,
            hooks: HookStatus::NeverRun,
            catalogue: CatalogueState::NotLoaded,
            scan: ScanStatus::NeverRun,
            checkin: CheckinStatus::NeverTried,
            server_held: ServerHeld::Unknown,
            last_full_sent_unix_s: None,
            pending_full_sent_unix_s: None,
            drift: Vec::new(),
            tracker: embedded_limits().map_or_else(
                |_| ObservationTracker::default(),
                |limits| ObservationTracker::new(&limits.discovery),
            ),
        }
    }

    /// Keeps the engine's route plan and the catalogue pack files it was derived from.
    pub(crate) fn set_route_plan(&mut self, plan: CatalogueRoutePlan, packs_fingerprint: String) {
        let plan = safe_route_plan(plan);
        self.tracker.set_model_hosts(&plan.llm_hosts);
        self.catalogue = CatalogueState::Loaded {
            plan,
            packs_fingerprint,
        };
    }

    /// Notes what a control point saw a program do, for the behavioural pass of discovery.
    pub(crate) fn observe(
        &mut self,
        program: &str,
        class: WireActionClass,
        target: &str,
        now_ms: u64,
    ) {
        self.tracker.record(program, class, target, now_ms);
    }

    pub(crate) fn record_scan(&mut self, report: &DiscoveryReport, drift: Vec<AgentDrift>) {
        self.scan = ScanStatus::Succeeded {
            last: ScanSuccess {
                at_unix_s: report.scanned_at.as_second(),
                agents: report.agents.len(),
                mcp_servers: report.mcp_servers.len(),
                artifacts: report.artifacts.len(),
            },
        };
        self.drift = drift;
    }

    pub(crate) fn record_scan_failure(&mut self, at_unix_s: i64, code: &str, reason: &str) {
        let last_success = match &self.scan {
            ScanStatus::Succeeded { last } => Some(last.clone()),
            ScanStatus::Failed { last_success, .. } => last_success.clone(),
            ScanStatus::NeverRun => None,
        };
        self.scan = ScanStatus::Failed {
            failure: StepFailure {
                at_unix_s,
                code: code.to_owned(),
                reason: scrub_p8_text(reason),
            },
            last_success,
        };
    }

    pub(crate) fn record_checkin_delivered(&mut self, at_unix_s: i64) {
        self.checkin = CheckinStatus::Delivered { at_unix_s };
    }

    pub(crate) fn record_checkin_failure(&mut self, at_unix_s: i64, code: &str, reason: &str) {
        let last_delivered_unix_s = match &self.checkin {
            CheckinStatus::Delivered { at_unix_s } => Some(*at_unix_s),
            CheckinStatus::Failed {
                last_delivered_unix_s,
                ..
            } => *last_delivered_unix_s,
            CheckinStatus::NeverTried => None,
        };
        self.checkin = CheckinStatus::Failed {
            failure: StepFailure {
                at_unix_s,
                code: code.to_owned(),
                reason: scrub_p8_text(reason),
            },
            last_delivered_unix_s,
        };
    }

    /// The server's verified reply names the inventory it holds; the next check-in is the
    /// difference from it, so anything the server lost is sent again without being asked.
    pub(crate) fn note_server_copy(&mut self, device: &Device) {
        if let Some(sent_at) = self.pending_full_sent_unix_s.take() {
            self.last_full_sent_unix_s = Some(sent_at);
        }
        let held = Inventory {
            agents: device.agents.clone(),
            mcp_servers: device.mcp_servers.clone(),
            artifacts: device.artifacts.clone(),
        };
        self.server_held = match held.index() {
            Ok(index) => ServerHeld::Echoed(index),
            Err(_) => ServerHeld::Unknown,
        };
    }

    /// The scan and check-in state `grdr status` shows. An unprivileged caller sees only coarse
    /// lifecycle state, timestamps, and registered error codes: no reasons, counts, or drift.
    pub(crate) fn status_json(&self, reveal_reasons: bool) -> serde_json::Value {
        if reveal_reasons {
            return serde_json::json!({
                "scan": self.scan,
                "checkin": self.checkin,
                "scan_interval_s": self.scan_interval_s,
                "catalogue_loaded": self.catalogue.plan().is_some(),
                "server_holds_items": match &self.server_held {
                    ServerHeld::Unknown => None,
                    ServerHeld::Echoed(index) => Some(index.len()),
                },
                "drift": self.drift,
                "hooks": self.hooks,
            });
        }
        let redacted_scan = match self.scan.without_reasons() {
            ScanStatus::NeverRun => serde_json::json!({ "state": "never_run" }),
            ScanStatus::Succeeded { last } => serde_json::json!({
                "state": "succeeded",
                "last": { "at_unix_s": last.at_unix_s },
            }),
            ScanStatus::Failed {
                failure,
                last_success,
            } => serde_json::json!({
                "state": "failed",
                "failure": failure,
                "last_success": last_success.map(|last| serde_json::json!({ "at_unix_s": last.at_unix_s })),
            }),
        };
        serde_json::json!({
            "scan": redacted_scan,
            "checkin": self.checkin.without_reasons(),
            "scan_interval_s": self.scan_interval_s,
            "catalogue_loaded": self.catalogue.plan().is_some(),
            "server_holds_items": serde_json::Value::Null,
            "drift": serde_json::json!([]),
            "hooks": self.hooks.without_reasons(),
        })
    }
}

/// The report before the first scan: this machine's name and no items.
pub(crate) fn initial_report(
    hostname: &str,
    profile: grdr_model::InstallProfile,
    now: jiff::Timestamp,
) -> DiscoveryReport {
    DiscoveryReport {
        device_name: hostname.to_owned(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        install_profile: profile,
        agents: Vec::new(),
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
        scanned_paths: Vec::new(),
        warnings: Vec::new(),
        scanned_at: now,
    }
}

/// Fits what an operator asked for into the limits, and falls back to the shipped default.
fn bounded_scan_interval(configured_s: Option<u64>) -> u64 {
    let Ok(limits) = embedded_limits() else {
        return configured_s.unwrap_or(u64::MAX);
    };
    let bounds = &limits.discovery;
    configured_s
        .unwrap_or(bounds.scan_interval_default_s)
        .clamp(bounds.scan_interval_min_s, bounds.scan_interval_max_s)
}

/// Rewrites the inventory of a routine check-in to what changed since the server's copy. The
/// whole inventory goes when the server's copy is unknown, on enrolment, and once per
/// `full_resync_interval_s`, so a lost or corrupted copy heals within a day at the latest.
pub(crate) fn shape_checkin_inventory(
    request: &mut DeviceCheckinRequest,
    state: &mut InventoryState,
    intent: CheckinIntent,
    now_unix_s: i64,
) {
    let resync_due = embedded_limits().map_or(true, |limits| {
        state.last_full_sent_unix_s.is_none_or(|sent| {
            now_unix_s.saturating_sub(sent)
                >= i64::try_from(limits.discovery.full_resync_interval_s).unwrap_or(i64::MAX)
        })
    });
    let acked = match (&state.server_held, intent, resync_due) {
        (ServerHeld::Echoed(index), CheckinIntent::Routine, false) => Some(index),
        _ => None,
    };
    let delta = acked.and_then(|index| {
        let whole = Inventory {
            agents: request.agents.clone(),
            mcp_servers: request.mcp_servers.clone(),
            artifacts: request.artifacts.clone(),
        };
        whole.delta_against(index).ok()
    });
    match delta {
        Some((changed, delta)) => {
            request.agents = changed.agents;
            request.mcp_servers = changed.mcp_servers;
            request.artifacts = changed.artifacts;
            request.inventory_delta = Some(delta);
        }
        None => state.pending_full_sent_unix_s = Some(now_unix_s),
    }
}

#[cfg(test)]
mod tests {
    use grdr_model::{
        AssuranceLevel, AssuranceRecord, ControlStrength, DiscoveredAgent, InstallProfile,
        OnFailure, TamperGrade, Visibility,
    };
    use jiff::Timestamp;

    use super::*;

    fn agent(id: &str) -> DiscoveredAgent {
        DiscoveredAgent {
            id: id.to_owned(),
            name: id.to_owned(),
            kind: id.to_owned(),
            config_path: format!("~/.{id}"),
            hook_installed: false,
            mcp_count: 0,
            assurance: AssuranceRecord {
                visibility: Visibility::Observed,
                control: ControlStrength::None,
                on_failure: OnFailure::Open,
                tamper: TamperGrade::User,
            },
            assurance_level: AssuranceLevel::Al1Observed,
            sponsor: None,
            detected_at: Timestamp::UNIX_EPOCH,
        },
        protection: grdr_model::HookProtection::NotProtected,
    }

    fn request(agents: Vec<DiscoveredAgent>) -> DeviceCheckinRequest {
        DeviceCheckinRequest {
            device_id: Some("dev".to_owned()),
            hostname: "host".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            install_profile: InstallProfile::User,
            daemon_version: "0".to_owned(),
            hook_effective: true,
            agents,
            mcp_servers: Vec::new(),
            artifacts: Vec::new(),
            user_id: None,
            user_display: None,
            device_public_key: None,
            last_refusal: None,
            server_tls: None,
            leaving: false,
            inventory_delta: None,
        }
    }

    fn held(agents: &[DiscoveredAgent]) -> ServerHeld {
        let inventory = Inventory {
            agents: agents.to_vec(),
            ..Inventory::default()
        };
        ServerHeld::Echoed(inventory.index().expect("index"))
    }

    #[test]
    fn unknown_server_copy_sends_the_whole_inventory() {
        let mut state = InventoryState::new(None);
        let mut req = request(vec![agent("a")]);
        shape_checkin_inventory(&mut req, &mut state, CheckinIntent::Routine, 1_000);
        assert_eq!(req.agents.len(), 1);
        assert!(req.inventory_delta.is_none());
        assert_eq!(state.last_full_sent_unix_s, None);
        assert_eq!(state.pending_full_sent_unix_s, Some(1_000));
        state.note_server_copy(&Device {
            id: "dev".to_owned(),
            hostname: "host".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            install_profile: InstallProfile::User,
            daemon_version: "0".to_owned(),
            online: true,
            hook_effective: true,
            agents: req.agents,
            mcp_servers: Vec::new(),
            artifacts: Vec::new(),
            user_id: None,
            user_display: None,
            last_seen: Timestamp::UNIX_EPOCH,
            public_key: None,
            last_refusal: None,
        });
        assert_eq!(state.last_full_sent_unix_s, Some(1_000));
        assert_eq!(state.pending_full_sent_unix_s, None);
    }

    #[test]
    fn unchanged_inventory_sends_no_item_bodies() {
        let mut state = InventoryState::new(None);
        state.last_full_sent_unix_s = Some(1_000);
        state.server_held = held(&[agent("a")]);
        let mut req = request(vec![agent("a")]);
        shape_checkin_inventory(&mut req, &mut state, CheckinIntent::Routine, 1_100);
        assert!(req.agents.is_empty() && req.mcp_servers.is_empty() && req.artifacts.is_empty());
        let delta = req.inventory_delta.expect("delta");
        assert!(delta.removed_item_keys.is_empty());
    }

    #[test]
    fn a_new_item_is_the_only_body_sent_and_a_gone_item_is_named() {
        let mut state = InventoryState::new(None);
        state.last_full_sent_unix_s = Some(1_000);
        state.server_held = held(&[agent("a"), agent("b")]);
        let mut req = request(vec![agent("a"), agent("c")]);
        shape_checkin_inventory(&mut req, &mut state, CheckinIntent::Routine, 1_100);
        assert_eq!(req.agents.len(), 1);
        assert_eq!(req.agents.first().map(|a| a.id.as_str()), Some("c"));
        let delta = req.inventory_delta.expect("delta");
        assert_eq!(delta.removed_item_keys, ["5:agent;1:b;"]);
    }

    #[test]
    fn enrolment_and_the_daily_resync_send_everything() {
        let mut state = InventoryState::new(None);
        state.last_full_sent_unix_s = Some(1_000);
        state.server_held = held(&[agent("a")]);
        let mut joining = request(vec![agent("a")]);
        shape_checkin_inventory(&mut joining, &mut state, CheckinIntent::Join, 1_100);
        assert!(joining.inventory_delta.is_none() && joining.agents.len() == 1);

        let day_later = 1_100 + 86_400;
        let mut routine = request(vec![agent("a")]);
        shape_checkin_inventory(&mut routine, &mut state, CheckinIntent::Routine, day_later);
        assert!(routine.inventory_delta.is_none() && routine.agents.len() == 1);
        assert_eq!(state.last_full_sent_unix_s, Some(1_000));
        assert_eq!(state.pending_full_sent_unix_s, Some(day_later));
    }

    #[test]
    fn configured_interval_is_held_within_the_limits() {
        let limits = embedded_limits().expect("limits").discovery;
        assert_eq!(
            InventoryState::new(None, None).scan_interval_s,
            limits.scan_interval_default_s
        );
        assert_eq!(
            InventoryState::new(Some(1), None).scan_interval_s,
            limits.scan_interval_min_s
        );
        assert_eq!(
            InventoryState::new(Some(u64::MAX), None).scan_interval_s,
            limits.scan_interval_max_s
        );
    }

    #[test]
    fn failures_keep_the_last_good_result_for_status() {
        let mut state = InventoryState::new(None);
        state.record_checkin_delivered(5);
        state.record_checkin_failure(9, "GRDR-DAEM-0002", "server unreachable");
        let json = state.status_json(true);
        assert_eq!(json["checkin"]["state"], "failed");
        assert_eq!(json["checkin"]["last_delivered_unix_s"], 5);
        assert_eq!(json["checkin"]["failure"]["code"], "GRDR-DAEM-0002");
        assert_eq!(json["scan"]["state"], "never_run");
    }

    #[test]
    fn unprivileged_status_redacts_counts_drift_and_server_items() {
        let mut state = InventoryState::new(None);
        state.server_held = held(&[agent("a")]);
        state.record_scan(
            &DiscoveryReport {
                device_name: "host".to_owned(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                install_profile: InstallProfile::User,
                agents: vec![agent("a")],
                mcp_servers: Vec::new(),
                artifacts: Vec::new(),
                scanned_paths: Vec::new(),
                warnings: Vec::new(),
                scanned_at: Timestamp::UNIX_EPOCH,
            },
            vec![AgentDrift {
                agent_id: "a".to_owned(),
                diff_state: "ShadowOrDrift".to_owned(),
                drift_kinds: vec!["Unexpected".to_owned()],
            }],
        );
        let unpriv = state.status_json(false);
        assert!(unpriv["server_holds_items"].is_null());
        assert_eq!(unpriv["drift"], serde_json::json!([]));
        assert!(unpriv["scan"]["last"].get("agents").is_none());
        let priv_json = state.status_json(true);
        assert_eq!(priv_json["server_holds_items"], 1);
        assert_eq!(priv_json["drift"].as_array().map(Vec::len), Some(1));
        assert_eq!(priv_json["scan"]["last"]["agents"], 1);
    }
}
