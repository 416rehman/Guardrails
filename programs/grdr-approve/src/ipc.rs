// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use grdr_model::InstallProfile;
use grdr_strings::MessageKey;
use grdr_ui_model::{detect_locale, say};
use grdr_wire::messages::{DaemonHealthSummary, LocalCommandKind, LocalResponseFrame};
use grdr_wire::peer_auth::Profile;

use crate::error::ApproveError;
use crate::prompt::ModeArg;

pub use crate::ipc_transport::{
    current_platform, default_data_dir, detect_active_profile, resolve_local_endpoint,
    send_local_command,
};

pub trait LocalDaemonClient {
    fn send_command(
        &self,
        profile: Profile,
        endpoint_override: Option<&str>,
        kind: LocalCommandKind,
        argument: String,
        payload: Vec<u8>,
        limit: u32,
    ) -> Result<LocalResponseFrame, ApproveError>;
}

pub struct LiveDaemonClient;

#[derive(Clone, Debug)]
pub struct DaemonContext {
    pub profile: Profile,
    pub install_profile: InstallProfile,
    pub device_id: String,
    pub managed_org: Option<String>,
    pub health: DaemonHealthSummary,
    /// Rule id and title pairs from the status reply's rule list.
    pub rule_titles: Vec<(String, String)>,
    /// Rule id and current mode pairs from the same list.
    pub rule_modes: Vec<(String, ModeArg)>,
}

#[derive(serde::Deserialize)]
pub(crate) struct StatusRuleList {
    #[serde(default)]
    device_id: String,
    #[serde(default)]
    rules: Vec<StatusRuleTitle>,
}

#[derive(serde::Deserialize)]
struct StatusRuleTitle {
    id: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    mode: Option<String>,
}

impl LocalDaemonClient for LiveDaemonClient {
    fn send_command(
        &self,
        profile: Profile,
        endpoint_override: Option<&str>,
        kind: LocalCommandKind,
        argument: String,
        payload: Vec<u8>,
        limit: u32,
    ) -> Result<LocalResponseFrame, ApproveError> {
        send_local_command(profile, endpoint_override, kind, argument, payload, limit)
    }
}

impl DaemonContext {
    /// The mode the daemon holds for `rule_id` now, when its rule list gives one.
    #[must_use]
    pub fn rule_mode(&self, rule_id: &str) -> Option<ModeArg> {
        self.rule_modes
            .iter()
            .find(|(id, _)| id == rule_id)
            .map(|(_, mode)| *mode)
    }

    /// The title the daemon's rule list gives `rule_id`, when it gives one.
    #[must_use]
    pub fn rule_title(&self, rule_id: &str) -> Option<&str> {
        self.rule_titles
            .iter()
            .find(|(id, _)| id == rule_id)
            .map(|(_, title)| title.as_str())
    }
}

/// The id and title pairs of a status reply's rule list; a rule with no title is left out.
pub fn rule_titles_from_status(payload: &[u8]) -> Vec<(String, String)> {
    serde_json::from_slice::<StatusRuleList>(payload)
        .map(|list| {
            list.rules
                .into_iter()
                .filter_map(|rule| {
                    rule.title
                        .filter(|title| !title.trim().is_empty())
                        .map(|title| (rule.id, title))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The id and current mode pairs of a status reply's rule list; a rule with no known mode is left out.
pub fn rule_modes_from_status(payload: &[u8]) -> Vec<(String, ModeArg)> {
    serde_json::from_slice::<StatusRuleList>(payload)
        .map(|list| {
            list.rules
                .into_iter()
                .filter_map(|rule| {
                    let mode = ModeArg::from_wire(rule.mode.as_deref()?)?;
                    Some((rule.id, mode))
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn fetch_daemon_context(
    profile: Profile,
    endpoint_override: Option<&str>,
) -> Result<DaemonContext, ApproveError> {
    let status = send_local_command(
        profile,
        endpoint_override,
        LocalCommandKind::Status,
        String::new(),
        Vec::new(),
        1,
    )?;
    if !status.ok {
        return Err(ApproveError::DaemonIpc(format!(
            "{}: {}",
            status.error_code, status.message
        )));
    }
    let health = status.health.ok_or_else(|| {
        ApproveError::DaemonIpc("daemon status response omitted health summary".to_owned())
    })?;
    let install_profile = grdr_wire::data_dirs::install_profile_from_status_payload(
        &status.payload,
    )
    .unwrap_or(match profile {
        Profile::Protected => InstallProfile::Protected,
        Profile::User | Profile::Inherited => InstallProfile::User,
    });
    let managed_org = health
        .uplink_alive
        .then(|| say(detect_locale(), MessageKey::ManagedOrgUnnamed, &[]));
    let device_id = serde_json::from_slice::<StatusRuleList>(&status.payload)
        .map_err(|err| ApproveError::DaemonIpc(format!("decode daemon status: {err}")))?
        .device_id;
    let rule_titles = rule_titles_from_status(&status.payload);
    let rule_modes = rule_modes_from_status(&status.payload);
    Ok(DaemonContext {
        profile,
        install_profile,
        device_id,
        managed_org,
        health,
        rule_titles,
        rule_modes,
    })
}
