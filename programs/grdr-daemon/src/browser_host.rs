// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The daemon side of the `grdr.browser` native messaging host: the signed list of extensions the
//! host accepts, the signed policy summary a `hello` reply carries, and browser events as claimed
//! attempts in the decision lane (`docs/design/17` section 4).

use std::collections::{HashSet, VecDeque};
use std::path::Path;

use grdr_crypto::{SigningKeypair, sha256_hex};
use grdr_model::{ActionAttempt, ActionClass, ControlPoint, ProvenanceSource};
use grdr_store_local::daemon_codecs::encode_attempt_json;
use grdr_store_local::spool_io::SpoolLane;
use grdr_wire::browser_allowlist::{
    BROWSER_ALLOWLIST_FILENAME, ExtensionAllowlist, FloorSyncFields, is_valid_firefox_extension_id,
    parse_chromium_origin,
};
use grdr_wire::browser_frames::{BrowserFieldCheck, validate_browser_fields};
use grdr_wire::browser_native::NATIVE_PROTOCOL_VERSION;
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{
    BrowserEventAckFrame, BrowserEventFrame, BrowserHelloRequestFrame, BrowserHelloResponseFrame,
    WireBrowser, WireBrowserEventKind,
};
use serde::Deserialize;

use crate::browser_policy::{fail_closed_on_degraded, summarise};
use crate::dir_guard::session_recorder_key;
use crate::floor_compiler::write_state_file;
use crate::p8_scrub::scrub_p8_text;
use crate::receipt_audit::{now_wall_checked, persist_checkpoint};
use crate::session_lineage::{BROWSER_HOST_EXE_STEMS, verify_sibling_caller};
use crate::state::{CallerPrincipal, DaemonState};

/// Error code of a browser host request the daemon refused or could not record.
pub(crate) const CODE_BROWSER_HOST: &str = "GRDR-DAEM-0023";
const EMBEDDED_DECLARATION: &str =
    include_str!("../../../contracts/browser/native-messaging-host.json");

#[derive(Deserialize)]
struct HostDeclaration {
    allowed_extensions: AllowedExtensions,
    degraded_policy_rule_ids: Vec<String>,
}

#[derive(Deserialize)]
struct AllowedExtensions {
    chrome: Vec<String>,
    edge: Vec<String>,
    firefox: Vec<String>,
}

#[derive(Default)]
pub(crate) struct BrowserEventDedup {
    order: VecDeque<(String, uuid::Uuid)>,
    seen: HashSet<(String, uuid::Uuid)>,
}

impl BrowserEventDedup {
    fn contains(&self, session_id: &str, event_id: uuid::Uuid) -> bool {
        self.seen.contains(&(session_id.to_owned(), event_id))
    }

    fn record(&mut self, session_id: String, event_id: uuid::Uuid, cap: usize) {
        if cap == 0 {
            return;
        }
        let key = (session_id, event_id);
        if !self.seen.insert(key.clone()) {
            return;
        }
        self.order.push_back(key);
        while self.order.len() > cap {
            if let Some(evicted) = self.order.pop_front() {
                self.seen.remove(&evicted);
            }
        }
    }
}

fn validate_declared_extensions(allowed: &AllowedExtensions) -> Result<(), String> {
    for id in allowed.chrome.iter().chain(allowed.edge.iter()) {
        if parse_chromium_origin(&format!("chrome-extension://{id}/")).is_none() {
            return Err(format!(
                "invalid Chromium extension ID in declaration: {id}"
            ));
        }
    }
    for id in &allowed.firefox {
        if !is_valid_firefox_extension_id(id) {
            return Err(format!("invalid Firefox extension ID in declaration: {id}"));
        }
    }
    Ok(())
}

fn check_org_id_matches(
    enrolled_org_id: Option<&str>,
    requested_org_id: &str,
    max_field_bytes: usize,
) -> Result<(), String> {
    if requested_org_id.len() > max_field_bytes || requested_org_id.chars().any(char::is_control) {
        return Err(
            "browser organization_id exceeds limit or contains control characters".to_owned(),
        );
    }
    if let Some(enrolled) = enrolled_org_id
        && !requested_org_id.is_empty()
        && requested_org_id != enrolled
    {
        return Err("browser organization_id does not match enrolled device".to_owned());
    }
    Ok(())
}

fn declaration() -> Result<HostDeclaration, String> {
    let decl: HostDeclaration = serde_json::from_str(EMBEDDED_DECLARATION)
        .map_err(|err| format!("the browser host declaration is invalid: {err}"))?;
    validate_declared_extensions(&decl.allowed_extensions)?;
    Ok(decl)
}

/// Writes the extension allow-list the hook checks its caller against, signed with the key behind
/// `floor.pub` so the hook trusts it exactly as far as it trusts the floor.
pub(crate) fn write_signed_browser_allowlist(
    state_dir: &Path,
    signing_key: &SigningKeypair,
) -> Result<(), String> {
    let allowed = declaration()?.allowed_extensions;
    let list = ExtensionAllowlist {
        chrome: allowed.chrome,
        edge: allowed.edge,
        firefox: allowed.firefox,
    };
    write_state_file(
        state_dir,
        BROWSER_ALLOWLIST_FILENAME,
        list.render_signed(signing_key).as_bytes(),
    )
    .map_err(|err| err.to_string())
}

pub(crate) fn handle_browser_hello(
    state: &DaemonState,
    req: &BrowserHelloRequestFrame,
    caller: &CallerPrincipal,
) -> Result<BrowserHelloResponseFrame, String> {
    let limits = embedded_limits().map_err(|err| err.to_string())?;
    let rule_ids = declaration()?.degraded_policy_rule_ids;
    let guard = state
        .inner
        .lock()
        .map_err(|_| "daemon state lock poisoned".to_owned())?;
    verify_sibling_caller(&guard, caller, &BROWSER_HOST_EXE_STEMS)?;
    check_org_id_matches(
        guard
            .enrolled_org_id
            .as_deref()
            .or_else(|| guard.server_enrolment.org_id()),
        &req.organization_id,
        limits.browser_field_max_bytes,
    )?;
    let fail_closed = fail_closed_on_degraded(&guard.packs, &rule_ids);
    let summary = summarise(
        &guard.packs,
        guard.epoch,
        &guard.floor.digest_hex,
        fail_closed,
    );
    let signature = FloorSyncFields {
        device_id: &guard.device_id,
        policy_epoch: guard.epoch,
        policy_revision: &summary.revision,
        floor_digest: &guard.floor.digest_hex,
        policy_digest: &summary.digest,
        fail_closed_on_degraded: fail_closed,
    }
    .sign(&guard.signing_key);
    Ok(BrowserHelloResponseFrame {
        protocol_version: NATIVE_PROTOCOL_VERSION,
        daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
        device_id: guard.device_id.clone(),
        policy_revision: summary.revision,
        policy_epoch: guard.epoch,
        floor_digest: guard.floor.digest_hex.clone(),
        policy_digest: summary.digest,
        floor_signer_key_id: guard.signing_key.key_id().to_owned(),
        floor_signature_b64: signature,
        fail_closed_on_degraded: fail_closed,
    })
}

/// Records one browser event as a claimed attempt with control point `browser`; the uplink ships
/// the decision lane to the server.
pub(crate) fn handle_browser_event(
    state: &DaemonState,
    req: &BrowserEventFrame,
    caller: &CallerPrincipal,
) -> Result<BrowserEventAckFrame, String> {
    let now = now_wall_checked()?;
    let limits = embedded_limits().map_err(|err| err.to_string())?;
    let event_id =
        uuid::Uuid::parse_str(&req.event_id).map_err(|_| "invalid browser event id".to_owned())?;
    let browser = WireBrowser::try_from(req.browser)
        .ok()
        .filter(|b| *b != WireBrowser::Unspecified)
        .ok_or_else(|| "invalid browser target".to_owned())?;
    let kind = WireBrowserEventKind::try_from(req.kind)
        .ok()
        .filter(|k| *k != WireBrowserEventKind::Unspecified)
        .ok_or_else(|| "invalid browser event kind".to_owned())?;
    validate_browser_fields(BrowserFieldCheck {
        hostname: &req.hostname,
        transport: &req.transport,
        tool_name: &req.tool_name,
        server_id: &req.server_id,
        organization_id: &req.organization_id,
        secret_rule_ids: &req.secret_rule_ids,
        file_extensions: &req.file_extensions,
        max_field_bytes: limits.browser_field_max_bytes,
        max_list_items: limits.browser_list_max_items,
    })
    .map_err(str::to_owned)?;
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| "daemon state lock poisoned".to_owned())?;
    verify_sibling_caller(&guard, caller, &BROWSER_HOST_EXE_STEMS)?;
    check_org_id_matches(
        guard
            .enrolled_org_id
            .as_deref()
            .or_else(|| guard.server_enrolment.org_id()),
        &req.organization_id,
        limits.browser_field_max_bytes,
    )?;
    let session_id = browser.session_id(&guard.device_id);
    let attempt_id = format!(
        "att-browser-{}",
        sha256_hex(format!("{session_id}:{event_id}").as_bytes())
    );
    if guard.seen_browser_events.contains(&session_id, event_id) {
        return Ok(BrowserEventAckFrame {
            event_id: req.event_id.clone(),
            accepted: true,
            attempt_id,
        });
    }
    let hostname = scrub_p8_text(&req.hostname);
    let tool = scrub_p8_text(&req.tool_name);
    let target = if tool.is_empty() {
        hostname
    } else {
        format!("webmcp:{hostname}/{tool}")
    };
    let attempt = ActionAttempt {
        id: attempt_id.clone(),
        session_id: session_id.clone(),
        device_id: guard.device_id.clone(),
        device_name: guard.hostname.clone(),
        agent_name: browser.agent_name(),
        action_class: event_action_class(kind),
        control_point: ControlPoint::Browser,
        target,
        summary: format!(
            "browser {} via {} (secrets={}, files={})",
            kind.label(),
            scrub_p8_text(&req.transport),
            req.secret_rule_ids.len(),
            req.file_extensions.len()
        ),
        timestamp: now,
        provenance: ProvenanceSource::Claimed,
        ..ActionAttempt::default()
    };
    let bytes = encode_attempt_json(&attempt).map_err(|err| err.to_string())?;
    guard
        .spool
        .append(SpoolLane::Decision, &bytes, false)
        .map_err(|err| format!("append browser event: {err}"))?;
    guard
        .seen_browser_events
        .record(session_id.clone(), event_id, limits.browser_event_dedup_max);
    let recorder_key = session_recorder_key(&guard.device_id, &session_id);
    let head_seq = match guard.recorder.append_event(
        now.as_second(),
        "decision",
        "browser_event",
        &recorder_key,
        &bytes,
    ) {
        Ok(id) => {
            let seq = u64::try_from(id).unwrap_or(guard.last_recorder_head_seq);
            guard.last_recorder_head_seq = seq;
            seq
        }
        Err(err) => {
            guard.persistence_errors = guard.persistence_errors.saturating_add(1);
            tracing::warn!(error = %err, "flight recorder browser event append failed");
            guard.last_recorder_head_seq
        }
    };
    persist_checkpoint(&mut guard, now, head_seq)?;
    Ok(BrowserEventAckFrame {
        event_id: req.event_id.clone(),
        accepted: true,
        attempt_id,
    })
}

const fn event_action_class(kind: WireBrowserEventKind) -> ActionClass {
    match kind {
        WireBrowserEventKind::Upload => ActionClass::DataFlow,
        WireBrowserEventKind::Prompt => ActionClass::LlmRequest,
        WireBrowserEventKind::McpCall
        | WireBrowserEventKind::ToolActivated
        | WireBrowserEventKind::ToolCancel => ActionClass::McpCall,
        WireBrowserEventKind::DnrApplied => ActionClass::ConfigChange,
        WireBrowserEventKind::Unspecified => ActionClass::NetRequest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_declaration_validates_declared_extensions() {
        let decl = declaration().expect("embedded declaration parses");
        assert!(!decl.allowed_extensions.firefox.is_empty());
        assert!(!decl.degraded_policy_rule_ids.is_empty());
        assert!(
            validate_declared_extensions(&AllowedExtensions {
                chrome: vec!["grdrkjhmpfghijklmno".to_owned()],
                edge: Vec::new(),
                firefox: Vec::new(),
            })
            .is_err()
        );
    }

    #[test]
    fn event_dedup_evicts_oldest_and_org_mismatch_is_refused() {
        let mut dedup = BrowserEventDedup::default();
        let e1 = uuid::Uuid::from_u128(1);
        let e2 = uuid::Uuid::from_u128(2);
        let e3 = uuid::Uuid::from_u128(3);
        dedup.record("s1".to_owned(), e1, 2);
        dedup.record("s1".to_owned(), e2, 2);
        assert!(dedup.contains("s1", e1));
        assert!(dedup.contains("s1", e2));
        dedup.record("s1".to_owned(), e3, 2);
        assert!(!dedup.contains("s1", e1));
        assert!(dedup.contains("s1", e2));
        assert!(dedup.contains("s1", e3));

        assert!(check_org_id_matches(Some("org-a"), "org-a", 64).is_ok());
        assert!(check_org_id_matches(Some("org-a"), "", 64).is_ok());
        assert!(check_org_id_matches(Some("org-a"), "org-b", 64).is_err());
        assert!(check_org_id_matches(None, "org-b", 64).is_ok());
        assert!(check_org_id_matches(None, "bad\norg", 64).is_err());
    }

    #[test]
    fn events_map_to_the_action_class_the_console_groups_them_under() {
        assert_eq!(
            event_action_class(WireBrowserEventKind::Upload),
            ActionClass::DataFlow
        );
        assert_eq!(
            event_action_class(WireBrowserEventKind::ToolCancel),
            ActionClass::McpCall
        );
        assert_eq!(
            event_action_class(WireBrowserEventKind::DnrApplied),
            ActionClass::ConfigChange
        );
    }
}
