// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::io::Read;
use std::path::Path;

use grdr_crypto::{SigningKeypair, sha256_hex};
use grdr_model::{DecisionReceipt, InstallProfile};
use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
use grdr_store_local::daemon_codecs::decode_receipt_list_json;
use grdr_strings::MessageKey;
use grdr_ui_model::{detect_locale, say};
use grdr_wire::messages::{DaemonHealthSummary, LocalCommandKind};
use grdr_wire::peer_auth::Profile;
use zeroize::Zeroizing;

use crate::error::ApproveError;
use crate::prompt::ModeArg;

pub use crate::ipc_transport::{
    current_platform, default_data_dir, detect_active_profile, resolve_local_endpoint,
    send_local_command,
};

const MAX_KEY_FILE_BYTES: u64 = 4_096;
const MAX_STATE_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct DaemonContext {
    pub profile: Profile,
    pub install_profile: InstallProfile,
    pub managed_org: Option<String>,
    pub health: DaemonHealthSummary,
    pub receipts: Vec<DecisionReceipt>,
    /// Rule id and title pairs from the status reply's rule list.
    pub rule_titles: Vec<(String, String)>,
    /// Rule id and current mode pairs from the same list.
    pub rule_modes: Vec<(String, ModeArg)>,
}

#[derive(serde::Deserialize)]
pub(crate) struct StatusRuleList {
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
    let install_profile = match profile {
        Profile::Protected => InstallProfile::Protected,
        Profile::User | Profile::Inherited => InstallProfile::User,
    };
    let managed_org = health
        .uplink_alive
        .then(|| say(detect_locale(), MessageKey::ManagedOrgUnnamed, &[]));
    let rule_titles = rule_titles_from_status(&status.payload);
    let rule_modes = rule_modes_from_status(&status.payload);
    let list_resp = send_local_command(
        profile,
        endpoint_override,
        LocalCommandKind::ListReceipts,
        String::new(),
        Vec::new(),
        256,
    )?;
    let receipts = if list_resp.ok && !list_resp.payload.is_empty() {
        decode_receipt_list_json(&list_resp.payload)
            .map_err(|e| ApproveError::DaemonIpc(format!("decode receipts: {e}")))?
    } else {
        Vec::new()
    };

    Ok(DaemonContext {
        profile,
        install_profile,
        managed_org,
        health,
        receipts,
        rule_titles,
        rule_modes,
    })
}

pub fn find_receipt_in_user_snapshot(
    profile: Profile,
    data_dir: &Path,
    wanted: &str,
) -> Result<Option<DecisionReceipt>, ApproveError> {
    if profile == Profile::Protected {
        return Ok(None);
    }
    let wal_path = data_dir.join("snapshot-store").join("receipts.wal.jsonl");
    if let Err(err) = std::fs::symlink_metadata(&wal_path) {
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(ApproveError::DaemonIpc(format!(
            "failed probing user receipt log: {err}"
        )));
    }
    let file = open_nofollow_file(&wal_path, OpenNofollowAccess::ReadOnly, 0o600)
        .map_err(|e| ApproveError::DaemonIpc(format!("failed opening user receipt log: {e}")))?;
    verify_open_file_trust(&file, false).map_err(|e| {
        ApproveError::DaemonIpc(format!("untrusted user receipt log ownership/mode: {e}"))
    })?;
    let mut raw = String::new();
    file.take(MAX_STATE_SNAPSHOT_BYTES as u64)
        .read_to_string(&mut raw)
        .map_err(|e| ApproveError::DaemonIpc(format!("failed reading user receipt log: {e}")))?;
    for line in raw.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rcpt) = serde_json::from_str::<DecisionReceipt>(trimmed)
            && (rcpt.receipt_id == wanted || rcpt.attempt_id == wanted)
        {
            return Ok(Some(rcpt));
        }
    }
    Ok(None)
}

pub fn load_existing_daemon_keypair(data_dir: &Path) -> Result<SigningKeypair, ApproveError> {
    match load_user_daemon_keypair(Profile::User, data_dir)? {
        Some(kp) => Ok(kp),
        None => Err(ApproveError::StepUpFailed(
            "signing key not found for User grant approval".to_owned(),
        )),
    }
}

pub fn load_user_daemon_keypair(
    profile: Profile,
    data_dir: &Path,
) -> Result<Option<SigningKeypair>, ApproveError> {
    if profile == Profile::Protected {
        return Err(ApproveError::StepUpFailed(
            "Protected profile prohibits unprivileged grdr-approve reading daemon signing key"
                .to_owned(),
        ));
    }
    let key_path = data_dir.join("daemon-signing.key");
    if let Err(err) = std::fs::symlink_metadata(&key_path) {
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(ApproveError::StepUpFailed(format!(
            "signing key inaccessible for grant approval ({err})"
        )));
    }
    let file = open_nofollow_file(&key_path, OpenNofollowAccess::ReadOnly, 0o600).map_err(|e| {
        ApproveError::StepUpFailed(format!("signing key inaccessible for grant approval ({e})"))
    })?;
    let meta = file.metadata().map_err(|e| {
        ApproveError::StepUpFailed(format!("failed reading signing key metadata ({e})"))
    })?;
    if !meta.is_file() || meta.len() > MAX_KEY_FILE_BYTES {
        return Err(ApproveError::StepUpFailed(
            "signing key invalid or exceeds maximum length".to_owned(),
        ));
    }
    verify_open_file_trust(&file, false).map_err(|e| {
        ApproveError::StepUpFailed(format!("untrusted signing key ownership/mode: {e}"))
    })?;
    let mut raw = Zeroizing::new(String::new());
    file.take(MAX_KEY_FILE_BYTES)
        .read_to_string(&mut raw)
        .map_err(|e| ApproveError::StepUpFailed(format!("cannot read signing key ({e})")))?;
    let kp = SigningKeypair::from_seed_b64(&raw)
        .map_err(|e| ApproveError::StepUpFailed(format!("invalid signing key: {e}")))?;
    Ok(Some(kp))
}

#[must_use]
pub fn derive_device_id(keypair: &SigningKeypair) -> String {
    let hex = sha256_hex(keypair.public_key_b64().as_bytes());
    let short = hex.get(..24).unwrap_or(&hex);
    format!("dev-{short}")
}
