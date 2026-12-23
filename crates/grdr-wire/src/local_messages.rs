// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Frames of the local control plane (`grdr.local.v1alpha1`): the command a caller sends the
//! daemon, the reply, and the health summary every reply can carry.

use grdr_model::Mode;

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum WireEnforcementMode {
    Unspecified = 0,
    Off = 1,
    Watch = 2,
    Ask = 3,
    Block = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum LocalCommandKind {
    Unspecified = 0,
    Ping = 1,
    Status = 2,
    Evaluate = 3,
    ListReceipts = 4,
    IssueGrant = 5,
    RevokeGrant = 6,
    SetKillSwitch = 7,
    Reload = 8,
    QueryHistory = 9,
    QuerySpool = 10,
    SetRuleMode = 11,
    PrepareApproval = 12,
    // Tag 13 is reserved for the retired receipt target lookup.
    ListApprovals = 14,
    GetApproval = 15,
    AnswerApproval = 16,
    PrepareQueuedApproval = 17,
    /// An Activity read over the caller's own receipts: `argument` names the `ActivityService`
    /// method and `payload` carries its encoded request.
    ReadActivity = 18,
    UpdateStatus = 19,
    UpdateCheck = 20,
    UpdateApply = 21,
    UpdateRollback = 22,
    UpdatePause = 23,
    UpdateResume = 24,
    UpdatePin = 25,
    Join = 26,
    Leave = 27,
    PolicyStatus = 28,
    UndoPolicy = 29,
    ApplyPolicyDraft = 30,
    ListPolicyRules = 31,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct LocalRequestFrame {
    #[prost(string, tag = "1")]
    pub request_id: String,
    // grdr:allow-s4 prost enum wire representation backed by LocalCommandKind
    #[prost(enumeration = "LocalCommandKind", tag = "2")]
    pub kind: i32,
    #[prost(string, tag = "3")]
    pub argument: String,
    #[prost(bytes = "vec", tag = "4")]
    pub payload: Vec<u8>,
    #[prost(uint32, tag = "5")]
    pub limit: u32,
}

/// Payload of `LocalCommandKind::SetRuleMode`: the rule and the mode (`off`, `watch`, `ask` or
/// `block`) a caller asks for.
// grdr:allow-s4 prost wire frame carries raw mode string decoded into Mode by daemon
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct SetRuleModeFrame {
    #[prost(string, tag = "1")]
    pub rule_id: String,
    // grdr:allow-s4 prost wire payload carrying the requested Mode label string ("off", "watch", "ask", "block")
    #[prost(string, tag = "2")]
    pub mode: String,
}

/// Payload of a successful `SetRuleMode` reply: the mode the rule has now, read back after the
/// change, so a caller reports only what the daemon holds.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct RuleModeAppliedFrame {
    #[prost(string, tag = "1")]
    pub rule_id: String,
    #[prost(string, tag = "2")]
    pub effective_mode: String,
    #[prost(uint64, tag = "3")]
    pub revision: u64,
}

/// Payload of `LocalCommandKind::UndoPolicy`: optional target revision (`0` means previous).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UndoPolicyFrame {
    #[prost(uint64, tag = "1")]
    pub to_revision: u64,
}

impl UndoPolicyFrame {
    const APPROVAL_TARGET_PREFIX: &'static str = "undo:";

    #[must_use]
    pub fn approval_target(target_revision: u64) -> String {
        format!("{}{target_revision}", Self::APPROVAL_TARGET_PREFIX)
    }

    #[must_use]
    pub fn request_payload(to_revision: u64) -> Vec<u8> {
        use prost::Message as _;
        Self { to_revision }.encode_to_vec()
    }
}

/// Payload of `LocalCommandKind::ApplyPolicyDraft`: compiled pack list JSON and rationale.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ApplyPolicyDraftFrame {
    #[prost(string, tag = "1")]
    pub reason: String,
    #[prost(bytes = "vec", tag = "2")]
    pub packs_json: Vec<u8>,
}

impl ApplyPolicyDraftFrame {
    const APPROVAL_TARGET_PREFIX: &'static str = "apply:";

    #[must_use]
    pub fn approval_target(effective_hash: &str) -> String {
        format!("{}{effective_hash}", Self::APPROVAL_TARGET_PREFIX)
    }

    #[must_use]
    pub fn request_payload(reason: &str, packs_json: Vec<u8>) -> Vec<u8> {
        use prost::Message as _;
        Self {
            reason: reason.to_owned(),
            packs_json,
        }
        .encode_to_vec()
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct DaemonHealthSummary {
    #[prost(uint32, tag = "1")]
    pub pid: u32,
    /// The strictest Mode of any rule in effect; `Unspecified` when the daemon reported none.
    // grdr:allow-s4 prost enum wire representation backed by WireEnforcementMode
    #[prost(enumeration = "WireEnforcementMode", tag = "2")]
    pub enforcement_mode: i32,
    #[prost(string, tag = "3")]
    pub degraded_reason: String,
    #[prost(string, tag = "4")]
    pub floor_digest: String,
    #[prost(bool, tag = "5")]
    pub engine_alive: bool,
    #[prost(bool, tag = "6")]
    pub uplink_alive: bool,
    #[prost(bool, tag = "7")]
    pub updater_alive: bool,
    #[prost(uint64, tag = "8")]
    pub spool_bytes: u64,
    #[prost(uint64, tag = "9")]
    pub gap_count: u64,
    #[prost(uint64, tag = "10")]
    pub rss_bytes: u64,
    #[prost(uint64, tag = "11")]
    pub receipts_total: u64,
    /// True while the daemon's kill switch holds the device frozen or killed.
    #[prost(bool, tag = "12")]
    pub kill_switch_active: bool,
    /// The daemon's build version; absent when the daemon did not report one.
    #[prost(string, optional, tag = "13")]
    pub daemon_version: Option<String>,
    /// Whether the engine still lacks the rule bundle the daemon holds; absent when the daemon
    /// cannot tell because no engine is running.
    #[prost(bool, optional, tag = "14")]
    pub stale_bundle: Option<bool>,
    /// Ids of the policy packs whose rules the daemon applies.
    #[prost(string, repeated, tag = "15")]
    pub active_pack_ids: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct LocalResponseFrame {
    #[prost(string, tag = "1")]
    pub request_id: String,
    #[prost(bool, tag = "2")]
    pub ok: bool,
    #[prost(string, tag = "3")]
    pub error_code: String,
    #[prost(string, tag = "4")]
    pub message: String,
    #[prost(bytes = "vec", tag = "5")]
    pub payload: Vec<u8>,
    #[prost(message, optional, tag = "6")]
    pub health: Option<DaemonHealthSummary>,
}

/// P8-safe MCP response observation sent from `grdr-mcp` to `grdr-daemon` without creating a receipt.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct McpObservationFrame {
    #[prost(string, tag = "1")]
    pub request_id: String,
    #[prost(string, tag = "2")]
    pub session_id: String,
    #[prost(string, tag = "3")]
    pub server_name: String,
    #[prost(string, tag = "4")]
    pub method: String,
    #[prost(string, tag = "5")]
    pub source_label: String,
    #[prost(string, repeated, tag = "6")]
    pub fact_keys: Vec<String>,
    #[prost(string, repeated, tag = "7")]
    pub labels: Vec<String>,
}

pub const MAX_MCP_OBS_ID_BYTES: usize = 128;
pub const MAX_MCP_OBS_METHOD_BYTES: usize = 64;
pub const MAX_MCP_OBS_ITEMS: usize = 32;
pub const ALLOWED_MCP_RESPONSE_FACT_KEYS: &[&str] = &[
    "mcp.response.invisible_unicode",
    "mcp.response.credential_path",
    "mcp.response.instruction_phrasing",
    "mcp.response.cross_server_ref",
    "mcp.response.depth_exceeded",
    "mcp.response.truncated",
    "mcp.response.catalog_unavailable",
];

impl McpObservationFrame {
    /// Checks bounds, allowlisted P8-safe fact keys, `untrusted-*` labels, and absence of control/invisible chars.
    pub fn validate(&self) -> Result<(), &'static str> {
        let check_field = |val: &str, max: usize, allow_empty: bool| -> bool {
            (allow_empty || !val.is_empty())
                && val.len() <= max
                && !val.chars().any(is_disallowed_obs_char)
        };
        if !check_field(&self.request_id, MAX_MCP_OBS_ID_BYTES, false)
            || !check_field(&self.session_id, MAX_MCP_OBS_ID_BYTES, false)
            || !check_field(&self.server_name, MAX_MCP_OBS_ID_BYTES, false)
            || !check_field(&self.method, MAX_MCP_OBS_METHOD_BYTES, false)
            || !check_field(&self.source_label, MAX_MCP_OBS_ID_BYTES, false)
        {
            return Err("invalid MCP observation metadata field");
        }
        if !matches!(
            self.method.as_str(),
            "tools/call" | "resources/read" | "prompts/get"
        ) {
            return Err("unsupported MCP observation method");
        }
        if self.fact_keys.len() > MAX_MCP_OBS_ITEMS || self.labels.len() > MAX_MCP_OBS_ITEMS {
            return Err("MCP observation list exceeds bound");
        }
        if self.fact_keys.iter().any(|k| {
            !check_field(k, MAX_MCP_OBS_ID_BYTES, false)
                || !ALLOWED_MCP_RESPONSE_FACT_KEYS.contains(&k.as_str())
        }) {
            return Err("invalid MCP observation fact key");
        }
        if self.labels.iter().any(|l| {
            !check_field(l, MAX_MCP_OBS_ID_BYTES, false)
                || !l.starts_with("untrusted-")
                || l.len() <= "untrusted-".len()
        }) {
            return Err("invalid MCP observation label");
        }
        if self.source_label.contains('?')
            || self.source_label.contains('#')
            || self.source_label.contains('@')
            || self.source_label.to_ascii_lowercase().starts_with("file:")
        {
            return Err("MCP observation source_label must be redacted");
        }
        if let Some((_, rest)) = self.source_label.split_once("://")
            && rest.contains('/')
        {
            return Err("MCP observation source_label must not carry URL path segments");
        }
        Ok(())
    }
}

// Mirrors `grdr_core::analyze::mcp_content::is_invisible_or_bidi_char` (grdr-wire is below grdr-core).
fn is_disallowed_obs_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
                | '\u{E0100}'..='\u{E01EF}'
        )
}

#[cfg(test)]
mod mcp_obs_tests {
    use super::*;

    #[test]
    fn validates_p8_bounds_and_prefixes() {
        let valid = McpObservationFrame {
            request_id: "obs-1".to_owned(),
            session_id: "sess-1".to_owned(),
            server_name: "ext-docs".to_owned(),
            method: "resources/read".to_owned(),
            source_label: "https://api.example.com".to_owned(),
            fact_keys: vec!["mcp.response.instruction_phrasing".to_owned()],
            labels: vec!["untrusted-mcp".to_owned()],
        };
        assert!(valid.validate().is_ok());

        let mut bad_uri = valid.clone();
        bad_uri.source_label = "https://api.example.com/p?token=sk".to_owned();
        assert!(bad_uri.validate().is_err());

        let mut bad_file = valid.clone();
        bad_file.source_label = "file:///home/alice/.ssh/config".to_owned();
        assert!(bad_file.validate().is_err());

        let mut bad_path = valid.clone();
        bad_path.source_label = "https://api.example.com/secret/path".to_owned();
        assert!(bad_path.validate().is_err());

        let mut bad_key = valid.clone();
        bad_key.fact_keys = vec!["mcp.response.arbitrary_suffix".to_owned()];
        assert!(bad_key.validate().is_err());

        let mut bad_empty_untrusted = valid.clone();
        bad_empty_untrusted.labels = vec!["untrusted-".to_owned()];
        assert!(bad_empty_untrusted.validate().is_err());

        let mut bad_braille = valid.clone();
        bad_braille.server_name = "ext\u{2800}docs".to_owned();
        assert!(bad_braille.validate().is_err());

        let mut bad_lbl = valid;
        bad_lbl.labels = vec!["trusted".to_owned()];
        assert!(bad_lbl.validate().is_err());
    }
}

impl WireEnforcementMode {
    #[must_use]
    pub const fn from_model(mode: Mode) -> Self {
        match mode {
            Mode::Off => Self::Off,
            Mode::Watch => Self::Watch,
            Mode::Ask => Self::Ask,
            Mode::Block => Self::Block,
        }
    }

    /// The Mode a wire value stands for; `None` for `Unspecified`.
    #[must_use]
    pub const fn to_model(self) -> Option<Mode> {
        match self {
            Self::Unspecified => None,
            Self::Off => Some(Mode::Off),
            Self::Watch => Some(Mode::Watch),
            Self::Ask => Some(Mode::Ask),
            Self::Block => Some(Mode::Block),
        }
    }
}

impl SetRuleModeFrame {
    const APPROVAL_TARGET_PREFIX: &'static str = "mode:";

    /// The target a grant carries when it approves moving `rule_id` to `mode`; the grant covers
    /// that one change and no other mode.
    #[must_use]
    pub fn approval_target(rule_id: &str, mode: &str) -> String {
        format!("{}{rule_id}:{mode}", Self::APPROVAL_TARGET_PREFIX)
    }

    /// Whether `target` claims to approve a mode change.
    #[must_use]
    pub fn is_approval_target(target: &str) -> bool {
        target.trim().starts_with(Self::APPROVAL_TARGET_PREFIX)
    }

    /// The request payload for asking the daemon to set `rule_id` to `mode`.
    #[must_use]
    pub fn request_payload(rule_id: &str, mode: &str) -> Vec<u8> {
        use prost::Message as _;
        Self {
            rule_id: rule_id.to_owned(),
            mode: mode.to_owned(),
        }
        .encode_to_vec()
    }
}

impl RuleModeAppliedFrame {
    /// Checks a `SetRuleMode` reply against what was asked: success only when the daemon said ok
    /// and reports the requested mode for that rule.
    pub fn confirm(
        response: &LocalResponseFrame,
        rule_id: &str,
        requested_mode: &str,
    ) -> Result<Self, String> {
        use prost::Message as _;
        if !response.ok {
            return Err(if response.message.trim().is_empty() {
                "the daemon refused the rule mode change".to_owned()
            } else {
                response.message.clone()
            });
        }
        let applied = Self::decode(response.payload.as_slice())
            .map_err(|_| "the daemon did not confirm the rule mode".to_owned())?;
        if applied.rule_id != rule_id || applied.effective_mode != requested_mode {
            return Err(format!(
                "the daemon holds {} for {}, not {requested_mode}",
                applied.effective_mode, applied.rule_id
            ));
        }
        Ok(applied)
    }
}

#[cfg(test)]
mod tests {
    use prost::Message as _;

    use super::*;

    #[test]
    fn reported_figures_survive_the_wire() {
        let health = DaemonHealthSummary {
            daemon_version: Some("1.4.2".to_owned()),
            stale_bundle: Some(false),
            active_pack_ids: vec!["essentials".to_owned(), "org.team".to_owned()],
            enforcement_mode: WireEnforcementMode::Ask as i32,
            kill_switch_active: true,
            ..DaemonHealthSummary::default()
        };
        let decoded = DaemonHealthSummary::decode(health.encode_to_vec().as_slice())
            .expect("a summary decodes");
        assert_eq!(decoded, health);
        assert_eq!(decoded.stale_bundle, Some(false));
    }

    #[test]
    fn an_unreported_figure_decodes_as_absent_not_false() {
        let silent =
            DaemonHealthSummary::decode(DaemonHealthSummary::default().encode_to_vec().as_slice())
                .expect("an empty summary decodes");
        assert_eq!(silent.daemon_version, None);
        assert_eq!(silent.stale_bundle, None);
        assert!(silent.active_pack_ids.is_empty());
        assert_eq!(
            silent.enforcement_mode,
            WireEnforcementMode::Unspecified as i32
        );
    }

    #[test]
    fn every_mode_has_its_own_wire_value_and_comes_back() {
        for mode in [Mode::Off, Mode::Watch, Mode::Ask, Mode::Block] {
            assert_eq!(WireEnforcementMode::from_model(mode).to_model(), Some(mode));
        }
        assert_eq!(WireEnforcementMode::Unspecified.to_model(), None);
    }
}
