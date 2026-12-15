// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Endpoint enrolment state, voucher authentication, origin validation, and symlink-safe persistence.

use std::path::{Path, PathBuf};

use grdr_crypto::verify_bytes;
use grdr_model::enrolment::{DeviceLifecycleState, ENROLMENT_RECORD_FILE};
use grdr_update::canonical_sha256;
use grdr_wire::data_dirs::data_dirs;
use grdr_wire::enrolment_file::EnrolmentFile;
use grdr_wire::limits::EmbeddedLimits;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::brand::cli_limits;
use crate::egress::parse_endpoint_host_port;
use crate::enrol::EnrolCliError;
use crate::fs_safe::{
    atomic_write_bytes, read_bounded_regular, read_bounded_utf8, secure_delete_file,
};

const LOCAL_AUDIT_FILE_NAME: &str = "audit.log.jsonl";
const ENROL_VOUCHER_DOMAIN: &str = "grdr.enrol.voucher.v1";
const CODE_ENROL_PROTECT_VERIFY: &str = "GRDR-ENROL-0007";

#[derive(Deserialize)]
struct EnrolVoucherDoc {
    token: String,
    server_url: Option<String>,
    server_org_id: Option<String>,
    #[serde(default)]
    readers: Vec<String>,
    #[serde(default)]
    locked_rules: Vec<String>,
    /// The person the voucher was issued for.
    #[serde(default)]
    enrolled_user: Option<String>,
    project_root_fingerprint: Option<String>,
    deployment_root_fingerprint: Option<String>,
    verifier_ed25519_b64: Option<String>,
    signature_b64: Option<String>,
}

pub struct ConsumedEnrolMaterial {
    pub server_org_id: String,
    pub readers: Vec<String>,
    pub locked_rules: Vec<String>,
    pub server_tls_anchors: Option<String>,
    /// Who the enrolment voucher names, when it names anyone.
    pub enrolled_user: Option<String>,
    pub project_root_fingerprint: Option<String>,
    pub deployment_root_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnrolmentRootPins {
    pub project_root_fingerprint: Option<String>,
    pub deployment_root_fingerprint: Option<String>,
}

#[derive(Serialize)]
struct SignedEnrolVoucherPayload<'a> {
    server: &'a str,
    server_org_id: &'a str,
    token: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    enrolled_user: Option<&'a str>,
    project_root_fingerprint: Option<&'a str>,
    deployment_root_fingerprint: Option<&'a str>,
    readers: &'a [String],
    locked_rules: &'a [String],
}

fn limits() -> Result<EmbeddedLimits, EnrolCliError> {
    cli_limits().map_err(EnrolCliError::Invalid)
}

pub fn consume_enrol_credential(
    enrol_file: Option<&Path>,
    server: &str,
    cli_readers: &[String],
    locked_rules_from_pack: Vec<String>,
) -> Result<ConsumedEnrolMaterial, EnrolCliError> {
    let path = enrol_file.ok_or_else(|| {
        EnrolCliError::Invalid(
            "GRDR-ENROL-0002: --enrol-file enrolment credential is required".into(),
        )
    })?;
    let raw = Zeroizing::new(
        read_bounded_regular(path, limits()?.enrolment_credential_max_bytes)
            .map_err(|e| io_err(path, &e.to_string()))?,
    );
    let text = std::str::from_utf8(&raw)
        .map_err(|_| EnrolCliError::Invalid("enrolment credential must be UTF-8".into()))?;
    let trimmed = text.trim();
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
        || trimmed.starts_with("version =")
    {
        let mut file: EnrolmentFile = toml::from_str(trimmed)
            .map_err(|_| EnrolCliError::Invalid("invalid enrolment TOML".into()))?;
        let server = crate::enrol_tls::verify_server(&file, server)?;
        let mut material =
            parse_enrol_payload(&file.token, &server, cli_readers, locked_rules_from_pack)?;
        material.server_tls_anchors = file.server_tls_anchors.take();
        return Ok(material);
    }
    if !trimmed.starts_with('{')
        && !trimmed.trim_end_matches('=').bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
    {
        return Err(EnrolCliError::Invalid(
            "invalid enrolment credential file".into(),
        ));
    }
    parse_enrol_payload(trimmed, server, cli_readers, locked_rules_from_pack)
}

pub fn delete_enrol_credential(path: &Path) -> Result<(), EnrolCliError> {
    secure_delete_file(path).map_err(|e| io_err(path, &e.to_string()))
}

fn parse_enrol_payload(
    trimmed: &str,
    server: &str,
    cli_readers: &[String],
    default_locked_rules: Vec<String>,
) -> Result<ConsumedEnrolMaterial, EnrolCliError> {
    let server_trimmed = server.trim();
    if server_trimmed.is_empty()
        || server_trimmed.contains('|')
        || server_trimmed.chars().any(char::is_control)
    {
        return Err(EnrolCliError::Invalid(
            "server origin must not be empty or contain `|` or control characters".into(),
        ));
    }
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(EnrolCliError::Invalid(
            "enrolment token must not be empty or contain control characters".into(),
        ));
    }
    if trimmed.starts_with('{') {
        let doc: EnrolVoucherDoc = serde_json::from_str(trimmed)
            .map_err(|_| EnrolCliError::Invalid("invalid enrolment voucher JSON".into()))?;
        let token = Zeroizing::new(doc.token);
        let token_trimmed = token.trim();
        if token_trimmed.len() < 8 {
            return Err(EnrolCliError::Invalid(
                "enrolment voucher token must be at least 8 characters".into(),
            ));
        }
        let org_trimmed = doc.server_org_id.as_deref().map(str::trim).unwrap_or("");
        for (label, value) in [("token", token_trimmed), ("server_org_id", org_trimmed)] {
            if value.contains('|') || value.chars().any(char::is_control) {
                return Err(EnrolCliError::Invalid(format!(
                    "enrolment voucher `{label}` must not contain `|` or control characters"
                )));
            }
        }
        if let Some(expected_srv) = doc.server_url.as_deref()
            && parse_endpoint_host_port(expected_srv)? != parse_endpoint_host_port(server_trimmed)?
        {
            return Err(EnrolCliError::Invalid(
                "enrolment voucher server_url does not match --server".into(),
            ));
        }
        let project_root_fingerprint =
            validate_opt_pin(doc.project_root_fingerprint, "project_root_fingerprint")?;
        let deployment_root_fingerprint = validate_opt_pin(
            doc.deployment_root_fingerprint,
            "deployment_root_fingerprint",
        )?;
        let voucher_readers = normalize_voucher_list(doc.readers, "readers")?;
        let voucher_locked_rules = normalize_voucher_list(doc.locked_rules, "locked_rules")?;
        let enrolled_user = doc
            .enrolled_user
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty());
        match (
            doc.verifier_ed25519_b64.as_deref(),
            doc.signature_b64.as_deref(),
        ) {
            (Some(pk), Some(sig)) => {
                let payload = SignedEnrolVoucherPayload {
                    server: server_trimmed,
                    server_org_id: org_trimmed,
                    token: token_trimmed,
                    enrolled_user: enrolled_user.as_deref(),
                    project_root_fingerprint: project_root_fingerprint.as_deref(),
                    deployment_root_fingerprint: deployment_root_fingerprint.as_deref(),
                    readers: &voucher_readers,
                    locked_rules: &voucher_locked_rules,
                };
                let msg = Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| {
                    EnrolCliError::Invalid("failed to encode enrolment voucher".into())
                })?);
                verify_bytes(pk, ENROL_VOUCHER_DOMAIN, &msg, sig).map_err(|e| {
                    EnrolCliError::Invalid(format!(
                        "enrolment voucher signature verification failed: {e}"
                    ))
                })?;
            }
            (None, None) => {}
            _ => {
                return Err(EnrolCliError::Invalid(
                    "enrolment voucher must provide both verifier_ed25519_b64 and signature_b64"
                        .into(),
                ));
            }
        }
        let server_org_id = if !org_trimmed.is_empty() {
            org_trimmed.to_owned()
        } else {
            derive_org_id(server_trimmed, token_trimmed)
        };
        let readers = if !voucher_readers.is_empty() {
            voucher_readers
        } else if !cli_readers.is_empty() {
            cli_readers.to_vec()
        } else {
            vec!["local-operator".into()]
        };
        let locked_rules = if !voucher_locked_rules.is_empty() {
            voucher_locked_rules
        } else {
            default_locked_rules
        };
        return Ok(ConsumedEnrolMaterial {
            server_org_id,
            readers,
            locked_rules,
            enrolled_user,
            project_root_fingerprint,
            deployment_root_fingerprint,
            server_tls_anchors: None,
        });
    }

    if trimmed.len() < 8 {
        return Err(EnrolCliError::Invalid(
            "enrolment credential token must be at least 8 characters".into(),
        ));
    }
    let readers = if cli_readers.is_empty() {
        vec!["local-operator".into()]
    } else {
        cli_readers.to_vec()
    };
    Ok(ConsumedEnrolMaterial {
        server_org_id: derive_org_id(server, trimmed),
        readers,
        locked_rules: default_locked_rules,
        enrolled_user: None,
        project_root_fingerprint: None,
        deployment_root_fingerprint: None,
        server_tls_anchors: None,
    })
}

fn normalize_voucher_list(items: Vec<String>, label: &str) -> Result<Vec<String>, EnrolCliError> {
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(EnrolCliError::Invalid(format!(
                "enrolment voucher `{label}` entries must be non-empty without control characters"
            )));
        }
        out.push(trimmed.to_owned());
    }
    Ok(out)
}

fn validate_opt_pin(raw: Option<String>, label: &str) -> Result<Option<String>, EnrolCliError> {
    let Some(val) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if val.len() > 128
        || val.contains('|')
        || val
            .chars()
            .any(|c| c.is_control() || c.is_ascii_whitespace())
    {
        return Err(EnrolCliError::Invalid(format!(
            "invalid enrolment `{label}` value"
        )));
    }
    Ok(Some(val))
}

fn derive_org_id(server: &str, token: &str) -> String {
    let tok_hash = canonical_sha256(token.as_bytes());
    let bound = canonical_sha256(format!("{server}:{tok_hash}").as_bytes());
    format!("org_{}", bound.get(..12).unwrap_or("enrolled"))
}

pub fn discover_final_policy_rules(packs_dir: Option<&Path>) -> Vec<String> {
    let candidate = packs_dir
        .map(|p| p.join("essentials/rules/essentials.cedar"))
        .unwrap_or_else(|| PathBuf::from("packs/essentials/rules/essentials.cedar"));
    if let Some(pack_cap) = limits()
        .ok()
        .and_then(|l| u64::try_from(l.essentials_max_bytes).ok())
        && let Ok(src) = read_bounded_utf8(&candidate, pack_cap)
    {
        let mut locked = Vec::new();
        for block in src.split(';') {
            if !block.contains("@final(\"true\")") {
                continue;
            }
            if let Some(id_start) = block.find("@id(\"")
                && let Some(rest) = block.get(id_start.saturating_add(5)..)
                && let Some(end) = rest.find('"')
                && let Some(id) = rest.get(..end)
            {
                locked.push(id.to_owned());
            }
        }
        if !locked.is_empty() {
            return locked;
        }
    }
    if packs_dir.is_none() {
        return grdr_core::policy::essentials_pack()
            .rules
            .into_iter()
            .filter(|r| r.locked)
            .map(|r| r.id)
            .collect();
    }
    Vec::new()
}

fn pick_state_dir_for_profile(
    profile: grdr_wire::peer_auth::Profile,
    override_dir: Option<&Path>,
) -> Result<PathBuf, EnrolCliError> {
    match override_dir {
        Some(d) => {
            if d.as_os_str().is_empty() {
                return Err(EnrolCliError::Invalid(
                    "--state-dir must not be empty".to_owned(),
                ));
            }
            Ok(d.to_path_buf())
        }
        None => Ok(data_dirs(profile)
            .ok_or_else(|| {
                EnrolCliError::Invalid("brand manifest names no data directory".to_owned())
            })?
            .state_dir),
    }
}

fn pick_state_dir_path(override_dir: Option<&Path>) -> Result<PathBuf, EnrolCliError> {
    pick_state_dir_for_profile(crate::cli_term::detect_wire_profile(), override_dir)
}

pub fn resolve_state_dir_readonly(override_dir: Option<&Path>) -> Result<PathBuf, EnrolCliError> {
    let dir = pick_state_dir_path(override_dir)?;
    crate::fs_safe::reject_symlinks_on_existing_prefixes(&dir)
        .map_err(|e| map_fs_safe_err(&dir, e))?;
    Ok(dir)
}

pub fn resolve_state_dir(override_dir: Option<&Path>) -> Result<PathBuf, EnrolCliError> {
    let dir = pick_state_dir_path(override_dir)?;
    crate::fs_safe::ensure_private_target_dir(&dir).map_err(|e| map_fs_safe_err(&dir, e))?;
    Ok(dir)
}

pub fn load_or_init_state(dir: &Path) -> Result<DeviceLifecycleState, EnrolCliError> {
    let path = dir.join(ENROLMENT_RECORD_FILE);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(io_err(
                    &path,
                    "state file must be a regular non-symlink file",
                ));
            }
            let raw = read_bounded_utf8(&path, limits()?.enrolment_record_max_bytes)
                .map_err(|e| io_err(&path, &e.to_string()))?;
            serde_json::from_str(&raw).map_err(|e| EnrolCliError::Invalid(e.to_string()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let defaults = grdr_wire::defaults::load_effective_defaults_for_state_dir(Some(dir))
                .map_err(|err| EnrolCliError::Invalid(err.to_string()))?;
            let _ = grdr_wire::defaults::parse_install_profile(&defaults.config.install.profile)
                .map_err(|err| EnrolCliError::Invalid(err.to_string()))?;
            let capture_level = grdr_wire::defaults::parse_endpoint_capture_level(
                &defaults.config.capture.endpoint_level,
            )
            .map_err(|err| EnrolCliError::Invalid(err.to_string()))?;
            Ok(DeviceLifecycleState::Standalone {
                capture_level,
                local_org_id: defaults.config.install.local_org_id,
                history_preserved_entries: count_local_audit_entries(dir),
                updated_at: Timestamp::now(),
            })
        }
        Err(e) => Err(io_err(&path, &e.to_string())),
    }
}

pub fn save_state(dir: &Path, state: &DeviceLifecycleState) -> Result<(), EnrolCliError> {
    state
        .validate()
        .map_err(|e| EnrolCliError::Invalid(format!("enrolment record rejected: {e}")))?;
    let path = dir.join(ENROLMENT_RECORD_FILE);
    let json =
        serde_json::to_vec_pretty(state).map_err(|e| EnrolCliError::Invalid(e.to_string()))?;
    if u64::try_from(json.len()).unwrap_or(u64::MAX) > limits()?.enrolment_record_max_bytes {
        return Err(io_err(&path, "enrolment record exceeds the size limit"));
    }
    atomic_write_bytes(&path, &json, true).map_err(|e| io_err(&path, &e.to_string()))
}

pub fn load_enrolment_root_pins(state_dir: &Path) -> Result<EnrolmentRootPins, EnrolCliError> {
    let path = state_dir.join(ENROLMENT_RECORD_FILE);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(io_err(
                    &path,
                    "enrolment state file must be a regular non-symlink file",
                ));
            }
            let raw = read_bounded_utf8(&path, limits()?.enrolment_record_max_bytes)
                .map_err(|e| map_fs_safe_err(&path, e))?;
            let state: DeviceLifecycleState = serde_json::from_str(&raw).map_err(|e| {
                EnrolCliError::Invalid(format!("corrupt enrolment state `{}`: {e}", path.display()))
            })?;
            match state {
                DeviceLifecycleState::Enrolled {
                    project_root_fingerprint,
                    deployment_root_fingerprint,
                    ..
                } => Ok(EnrolmentRootPins {
                    project_root_fingerprint,
                    deployment_root_fingerprint,
                }),
                DeviceLifecycleState::Standalone { .. } => Ok(EnrolmentRootPins::default()),
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(EnrolmentRootPins::default()),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(EnrolCliError::ProtectRefused {
                code: CODE_ENROL_PROTECT_VERIFY,
                detail: format!("permission denied reading `{}`: {err}", path.display()),
            })
        }
        Err(err) => Err(io_err(&path, &err.to_string())),
    }
}

pub fn load_enrolled_server(state_dir: Option<&Path>) -> Option<String> {
    let dir = resolve_state_dir_readonly(state_dir).ok()?;
    let path = dir.join(ENROLMENT_RECORD_FILE);
    let raw = read_bounded_utf8(&path, limits().ok()?.enrolment_record_max_bytes).ok()?;
    match serde_json::from_str::<DeviceLifecycleState>(&raw).ok()? {
        DeviceLifecycleState::Enrolled { server_url, .. } => Some(server_url),
        DeviceLifecycleState::Standalone { .. } => None,
    }
}

pub fn count_local_audit_entries(dir: &Path) -> usize {
    let path = dir.join(LOCAL_AUDIT_FILE_NAME);
    let Some(cap) = limits().ok().map(|l| l.enrolment_audit_scan_max_bytes) else {
        return 0;
    };
    let Ok(raw) = read_bounded_utf8(&path, cap) else {
        return 0;
    };
    raw.lines().filter(|l| !l.trim().is_empty()).count()
}

pub(crate) fn is_permission_denied_detail(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    lower.contains("permission denied")
        || lower.contains("access is denied")
        || lower.contains("operation not permitted")
        || lower.contains("os error 5)")
        || lower.contains("os error 13)")
}

fn map_fs_safe_err(path: &Path, err: crate::fs_safe::FsSafeError) -> EnrolCliError {
    if matches!(&err, crate::fs_safe::FsSafeError::Io { detail, .. } if is_permission_denied_detail(detail))
    {
        return EnrolCliError::ProtectRefused {
            code: CODE_ENROL_PROTECT_VERIFY,
            detail: err.to_string(),
        };
    }
    io_err(path, &err.to_string())
}

fn io_err(path: &Path, detail: &str) -> EnrolCliError {
    EnrolCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrol_voucher_rejects_pipe_and_control_chars_and_trims_org_id() {
        let kp = grdr_crypto::SigningKeypair::generate().unwrap();
        let server = "https://server.airgap.test:8443";

        let bad_org = serde_json::json!({
            "token": "valid-token-1234",
            "server_org_id": "org|injected",
        })
        .to_string();
        assert!(parse_enrol_payload(&bad_org, server, &[], Vec::new()).is_err());

        let bad_token = serde_json::json!({
            "token": "token|with|pipes",
            "server_org_id": "org-1",
        })
        .to_string();
        assert!(parse_enrol_payload(&bad_token, server, &[], Vec::new()).is_err());

        let readers = vec!["ops-reader".to_owned()];
        let locked_rules = vec!["GRDR-R-001".to_owned()];
        let msg = serde_json::to_vec(&SignedEnrolVoucherPayload {
            server,
            server_org_id: "org-trimmed",
            token: "valid-token-1234",
            enrolled_user: None,
            project_root_fingerprint: None,
            deployment_root_fingerprint: None,
            readers: &readers,
            locked_rules: &locked_rules,
        })
        .unwrap();
        let sig = kp.sign_bytes(ENROL_VOUCHER_DOMAIN, &msg);
        let padded_ok = serde_json::json!({
            "token": "  valid-token-1234  ",
            "server_org_id": "  org-trimmed  ",
            "readers": [" ops-reader "],
            "locked_rules": [" GRDR-R-001 "],
            "verifier_ed25519_b64": kp.public_key_b64(),
            "signature_b64": sig,
        })
        .to_string();
        let consumed = parse_enrol_payload(&padded_ok, server, &[], Vec::new()).unwrap();
        assert_eq!(consumed.server_org_id, "org-trimmed");
        assert_eq!(consumed.readers, readers);
        assert_eq!(consumed.locked_rules, locked_rules);

        let tampered_readers = serde_json::json!({
            "token": "valid-token-1234",
            "server_org_id": "org-trimmed",
            "readers": ["evil-reader"],
            "locked_rules": ["GRDR-R-001"],
            "verifier_ed25519_b64": kp.public_key_b64(),
            "signature_b64": sig,
        })
        .to_string();
        assert!(parse_enrol_payload(&tampered_readers, server, &[], Vec::new()).is_err());

        let tampered_locked = serde_json::json!({
            "token": "valid-token-1234",
            "server_org_id": "org-trimmed",
            "readers": ["ops-reader"],
            "locked_rules": ["GRDR-R-999"],
            "verifier_ed25519_b64": kp.public_key_b64(),
            "signature_b64": sig,
        })
        .to_string();
        assert!(parse_enrol_payload(&tampered_locked, server, &[], Vec::new()).is_err());
    }

    #[test]
    fn install_override_changes_fresh_cli_standalone_state() {
        let dir = std::env::temp_dir().join(format!(
            "cli-defaults-override-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(
            dir.join("install.toml"),
            "[install]\nprofile = \"protected\"\nlocal_org_id = \"org_custom_override\"\n[capture]\nendpoint_level = \"structural\"\n",
        )
        .expect("write install.toml");

        let state = load_or_init_state(&dir).expect("load state with override");
        match state {
            DeviceLifecycleState::Standalone {
                capture_level,
                local_org_id,
                ..
            } => {
                assert_eq!(
                    capture_level,
                    grdr_model::enrolment::CaptureLevel::Structural
                );
                assert_eq!(local_org_id, "org_custom_override");
            }
            other => panic!("expected standalone state, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn readonly_state_dir_skips_creation_and_allows_relative_path() {
        let rel = std::path::PathBuf::from(format!(
            "rel-readonly-state-{}",
            uuid::Uuid::now_v7().simple()
        ));
        assert!(!rel.exists());
        let resolved = resolve_state_dir_readonly(Some(&rel))
            .expect("read-only resolution must allow absent relative path");
        assert_eq!(resolved, rel);
        assert!(
            !rel.exists(),
            "resolve_state_dir_readonly must not create absent state_dir"
        );
        let pins = load_enrolment_root_pins(&resolved)
            .expect("absent state_dir yields empty pins cleanly");
        assert!(pins.project_root_fingerprint.is_none());
        assert!(pins.deployment_root_fingerprint.is_none());

        let parent_escape = std::path::Path::new("bad/../state");
        assert!(matches!(
            resolve_state_dir_readonly(Some(parent_escape)),
            Err(EnrolCliError::Io { .. })
        ));
        assert!(matches!(
            resolve_state_dir_readonly(Some(std::path::Path::new(""))),
            Err(EnrolCliError::Invalid(_))
        ));
    }

    #[test]
    fn default_state_dir_resolution_separates_user_and_protected_profiles() {
        let user_dir =
            pick_state_dir_for_profile(grdr_wire::peer_auth::Profile::User, None).expect("user");
        let prot_dir = pick_state_dir_for_profile(grdr_wire::peer_auth::Profile::Protected, None)
            .expect("protected");
        assert_ne!(user_dir, prot_dir);
    }
}
