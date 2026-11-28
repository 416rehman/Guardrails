// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Directory security guards, P8 capture-level redaction, and local caller privilege checks.

use std::fs;
use std::path::{Component, Path, PathBuf};

use grdr_crypto::{SigningKeypair, sha256_hex};
#[cfg(unix)]
use grdr_peer_os::fs_open::restrict_dir_mode_value;
use grdr_peer_os::fs_open::{
    check_no_ancestor_symlinks, create_private_dir_all, open_nofollow_dir, verify_open_dir_trust,
};
use grdr_peer_os::{MAX_PARENT_CHAIN_DEPTH, OsPeerReader, ParentChainNode, PeerReader};
use grdr_store_local::fs_hardening::{is_symlink_or_reparse, redact_path_label};
use grdr_wire::peer_auth::{Profile, VerifiedPeer};

const MIN_PROTECTED_LOCAL_ADMIN_INTEGRITY_RID: u32 = 0x3000;
const MIN_USER_LOCAL_ADMIN_INTEGRITY_RID: u32 = 0x2000;

pub(crate) struct LocalCallerClaims<'a> {
    pub profile: Profile,
    pub integrity_rid: Option<u32>,
    pub windows_sid: Option<&'a str>,
    pub uid: Option<u32>,
    pub win_elevated_admin: Option<bool>,
}

pub(crate) fn private_ephemeral_base_dir() -> PathBuf {
    #[cfg(unix)]
    {
        for key in ["XDG_RUNTIME_DIR", "HOME"] {
            if let Some(val) = std::env::var_os(key)
                && !val.is_empty()
            {
                let candidate = PathBuf::from(val);
                if candidate.is_absolute() {
                    return candidate;
                }
            }
        }
    }
    #[cfg(windows)]
    {
        for key in ["LOCALAPPDATA", "USERPROFILE"] {
            if let Some(val) = std::env::var_os(key)
                && !val.is_empty()
            {
                let candidate = PathBuf::from(val);
                if candidate.is_absolute() {
                    return candidate;
                }
            }
        }
    }
    std::env::temp_dir()
}

pub(crate) fn ensure_dir_secure(dir: &Path, public_readable: bool) -> Result<(), String> {
    check_no_ancestor_symlinks(dir).map_err(|e| format!("{}: {e}", redact_path_label(dir)))?;
    if !public_readable {
        create_private_dir_all(dir)
            .map_err(|e| format!("create private dir {}: {e}", redact_path_label(dir)))?;
        let handle = open_nofollow_dir(dir)
            .map_err(|e| format!("open private dir {}: {e}", redact_path_label(dir)))?;
        #[cfg(unix)]
        {
            restrict_dir_mode_value(&handle, 0o700)
                .map_err(|e| format!("chmod 0700 {}: {e}", redact_path_label(dir)))?;
        }
        verify_open_dir_trust(&handle, dir, false)
            .map_err(|e| format!("verify private dir {}: {e}", redact_path_label(dir)))?;
        return Ok(());
    }

    create_shared_dir_components(dir)?;
    let handle = open_nofollow_dir(dir)
        .map_err(|e| format!("open state dir {}: {e}", redact_path_label(dir)))?;
    #[cfg(unix)]
    {
        restrict_dir_mode_value(&handle, 0o755)
            .map_err(|e| format!("chmod 0755 {}: {e}", redact_path_label(dir)))?;
        verify_shared_unix_dir(&handle, dir)?;
    }
    verify_open_dir_trust(&handle, dir, false)
        .map_err(|e| format!("verify state dir {}: {e}", redact_path_label(dir)))?;
    Ok(())
}

fn create_shared_dir_components(dir: &Path) -> Result<(), String> {
    let mut acc = PathBuf::new();
    for comp in dir.components() {
        acc.push(comp.as_os_str());
        if matches!(
            comp,
            Component::Prefix(_) | Component::RootDir | Component::CurDir
        ) {
            continue;
        }
        match fs::symlink_metadata(&acc) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return Err(format!(
                        "refusing symlink or non-directory at {}",
                        redact_path_label(&acc)
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                create_single_shared_dir(&acc)?;
            }
            Err(err) => {
                return Err(format!("stat {}: {err}", redact_path_label(&acc)));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn create_single_shared_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut b = fs::DirBuilder::new();
    b.mode(0o755);
    b.create(dir)
        .map_err(|e| format!("create {}: {e}", redact_path_label(dir)))
}

#[cfg(not(unix))]
fn create_single_shared_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir(dir).map_err(|e| format!("create {}: {e}", redact_path_label(dir)))
}

#[cfg(unix)]
fn verify_shared_unix_dir(handle: &fs::File, dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let meta = handle
        .metadata()
        .map_err(|e| format!("stat {}: {e}", redact_path_label(dir)))?;
    let uid = meta.uid();
    let mode = meta.permissions().mode();
    let my_uid = grdr_peer_os::unix_peer::current_effective_ids()
        .map(|ids| ids.0)
        .unwrap_or(u32::MAX);
    if uid != 0 && uid != my_uid {
        return Err(format!("foreign owner on {}", redact_path_label(dir)));
    }
    if (mode & 0o022) != 0 {
        return Err(format!(
            "group/world writable bit set on {}",
            redact_path_label(dir)
        ));
    }
    Ok(())
}

pub(crate) fn derive_device_id(key: &SigningKeypair) -> String {
    let hex = sha256_hex(key.public_key_b64().as_bytes());
    let short = hex.get(..24).unwrap_or(&hex);
    format!("dev-{short}")
}

pub(crate) fn session_recorder_key(device_id: &str, session_id: &str) -> String {
    let digest = sha256_hex(format!("grdr.session.v1\0{device_id}\0{session_id}").as_bytes());
    let short = digest.get(..32).unwrap_or(&digest);
    format!("sess-{short}")
}

#[must_use]
pub(crate) fn p8_redact_target(target: &str) -> String {
    let hex = sha256_hex(format!("grdr.target.v1\0{target}").as_bytes());
    let short = hex.get(..16).unwrap_or(&hex);
    format!("sha256:{short}")
}

#[must_use]
pub(crate) fn scrub_p8_text(raw: &str) -> String {
    scrub_p8_text_capped(raw, 256)
}

#[must_use]
pub(crate) fn scrub_p8_json_bytes(raw: &[u8]) -> Vec<u8> {
    match serde_json::from_slice::<serde_json::Value>(raw) {
        Ok(mut value) => {
            scrub_json_value(&mut value);
            serde_json::to_vec(&value).unwrap_or_else(|_| {
                scrub_p8_text_capped(&String::from_utf8_lossy(raw), 1024).into_bytes()
            })
        }
        Err(_) => scrub_p8_text_capped(&String::from_utf8_lossy(raw), 1024).into_bytes(),
    }
}

fn scrub_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => {
            let scrubbed = scrub_p8_text_capped(text, 1024);
            if scrubbed != *text {
                *text = scrubbed;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                scrub_json_value(v);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

fn scrub_p8_text_capped(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for word in raw.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&scrub_p8_word(word));
        if out.len() >= max_len {
            break;
        }
    }
    out
}

fn scrub_p8_word(word: &str) -> String {
    let lower = word.to_ascii_lowercase();
    if lower.contains("/users/")
        || lower.contains("\\users\\")
        || lower.contains("/home/")
        || lower.contains(":/users/")
    {
        return "<redacted-path>".to_owned();
    }
    if let Some((scheme, rest)) = word.split_once("://").filter(|(s, _)| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-')
    }) {
        let without_frag = rest.split('#').next().unwrap_or(rest);
        let (before_query, had_query) = match without_frag.split_once('?') {
            Some((prefix, _)) => (prefix, true),
            None => (without_frag, false),
        };
        let (authority, path) = match before_query.split_once('/') {
            Some((auth, tail)) => (auth, Some(tail)),
            None => (before_query, None),
        };
        let safe_auth = match authority.rsplit_once('@') {
            Some((_, host)) => format!("<redacted-userinfo>@{host}"),
            None => authority.to_owned(),
        };
        let mut rebuilt = format!("{scheme}://{safe_auth}");
        if let Some(tail) = path {
            rebuilt.push('/');
            rebuilt.push_str(&scrub_p8_path_segments(tail));
        }
        if had_query {
            rebuilt.push_str("?<redacted-query>");
        }
        return rebuilt;
    }
    for marker in [
        "sk-",
        "ghp_",
        "gho_",
        "ghs_",
        "glpat-",
        "akia",
        "xoxb-",
        "xoxp-",
        "token=",
        "password=",
        "secret=",
        "api_key=",
    ] {
        if lower.contains(marker) {
            return "<redacted-secret>".to_owned();
        }
    }
    word.to_owned()
}

fn scrub_p8_path_segments(tail: &str) -> String {
    let lower = tail.to_ascii_lowercase();
    for marker in [
        "sk-", "ghp_", "gho_", "ghs_", "glpat-", "akia", "xoxb-", "xoxp-",
    ] {
        if lower.contains(marker) {
            return "<redacted-secret>".to_owned();
        }
    }
    tail.to_owned()
}

pub(crate) fn caller_principal_from_peer(peer: &VerifiedPeer) -> crate::state::CallerPrincipal {
    crate::state::CallerPrincipal {
        uid: peer.uid(),
        windows_sid: peer.windows_sid().map(ToOwned::to_owned),
    }
}

pub(crate) fn default_principal() -> crate::state::CallerPrincipal {
    #[cfg(unix)]
    let uid = grdr_peer_os::unix_peer::current_effective_ids().map(|ids| ids.0);
    #[cfg(not(unix))]
    let uid = None;
    #[cfg(windows)]
    let windows_sid = grdr_peer_os::win_peer::current_process_sid().ok();
    #[cfg(not(windows))]
    let windows_sid = None;
    crate::state::CallerPrincipal { uid, windows_sid }
}

pub(crate) fn is_privileged_local_caller(
    peer: &VerifiedPeer,
    win_elevated_admin: Option<bool>,
) -> bool {
    let my_uid = grdr_peer_os::unix_peer::current_effective_ids().map_or(u32::MAX, |ids| ids.0);
    #[cfg(windows)]
    let expected_win_sid = grdr_peer_os::win_peer::current_process_sid().ok();
    #[cfg(not(windows))]
    let expected_win_sid: Option<String> = None;

    let agent_lineage = caller_has_agent_ancestry(peer.pid());
    let claims = LocalCallerClaims {
        profile: peer.profile(),
        integrity_rid: peer.integrity_rid(),
        windows_sid: peer.windows_sid(),
        uid: peer.uid(),
        win_elevated_admin,
    };
    is_privileged_local_caller_with_context(
        &claims,
        expected_win_sid.as_deref(),
        my_uid,
        agent_lineage,
    )
}

pub(crate) fn is_privileged_local_caller_with_context(
    claims: &LocalCallerClaims<'_>,
    expected_win_sid: Option<&str>,
    daemon_uid: u32,
    agent_ancestry: bool,
) -> bool {
    if agent_ancestry {
        return false;
    }
    if claims.integrity_rid.is_none() && claims.uid.is_none() {
        return false;
    }
    if claims.profile == Profile::Protected {
        if let Some(rid) = claims.integrity_rid {
            if rid < MIN_PROTECTED_LOCAL_ADMIN_INTEGRITY_RID {
                return false;
            }
            if let Some(sid) = claims.windows_sid
                && !is_protected_local_admin_sid(sid, expected_win_sid, claims.win_elevated_admin)
            {
                return false;
            }
        }
        if let Some(uid) = claims.uid
            && uid != 0
            && uid != daemon_uid
        {
            return false;
        }
        return true;
    }

    if let Some(rid) = claims.integrity_rid {
        if rid < MIN_USER_LOCAL_ADMIN_INTEGRITY_RID {
            return false;
        }
        if expected_win_sid.is_none() || claims.windows_sid != expected_win_sid {
            return false;
        }
    }
    if let Some(uid) = claims.uid
        && uid != 0
        && uid != daemon_uid
    {
        return false;
    }
    true
}

fn is_protected_local_admin_sid(
    sid: &str,
    daemon_sid: Option<&str>,
    win_elevated_admin: Option<bool>,
) -> bool {
    matches!(sid, "S-1-5-18")
        || sid.ends_with("-500")
        || daemon_sid.is_some_and(|d| d == sid)
        || win_elevated_admin == Some(true)
}

fn is_os_root_node(idx: usize, chain_len: usize, node: &ParentChainNode) -> bool {
    let is_last = idx.saturating_add(1) == chain_len;
    #[cfg(windows)]
    {
        node.pid == 0 || node.pid == 4 || (is_last && node.ppid == 0 && node.started_at_ticks <= 1)
    }
    #[cfg(not(windows))]
    {
        is_last && node.pid <= 2
    }
}

pub(crate) fn chain_has_agent_or_missing_lineage(
    chain: &[ParentChainNode],
    inspect_linux_cmdline: bool,
) -> bool {
    if chain.is_empty() {
        return true;
    }
    for (idx, node) in chain.iter().enumerate() {
        let os_root = is_os_root_node(idx, chain.len(), node);
        let Some(ref exe) = node.exe_path else {
            if !os_root {
                return true;
            }
            continue;
        };
        if !os_root && exe.ends_with(" (deleted)") {
            return true;
        }
        let stem = Path::new(exe)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if crate::catalogue_guard::is_agent_exe_stem(&stem) {
            return true;
        }
        if inspect_linux_cmdline && !os_root && linux_proc_cmdline_suspicious(node.pid) {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn linux_proc_cmdline_suspicious(pid: u32) -> bool {
    use std::io::Read as _;
    let path = format!("/proc/{pid}/cmdline");
    let Ok(mut file) = fs::File::open(path) else {
        return true;
    };
    let mut buf = [0u8; 8192];
    let Ok(n) = file.read(&mut buf) else {
        return true;
    };
    let joined = buf
        .get(..n)
        .unwrap_or(&[])
        .iter()
        .map(|&b| if b == 0 { b' ' } else { b })
        .collect::<Vec<u8>>();
    let lower = String::from_utf8_lossy(&joined).to_ascii_lowercase();
    crate::catalogue_guard::matches_agent_cmdline_lower(&lower)
}

#[cfg(not(target_os = "linux"))]
fn linux_proc_cmdline_suspicious(_pid: u32) -> bool {
    false
}

pub(crate) fn caller_has_agent_ancestry(pid: Option<u32>) -> bool {
    let Some(pid) = pid else {
        return true;
    };
    let reader = OsPeerReader;
    match reader.read_parent_chain(pid, MAX_PARENT_CHAIN_DEPTH) {
        Ok(chain) => chain_has_agent_or_missing_lineage(&chain, true),
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caller_has_agent_ancestry_fails_closed_on_missing_or_unverifiable_pid() {
        assert!(caller_has_agent_ancestry(None));
        assert!(caller_has_agent_ancestry(Some(u32::MAX - 1)));
    }

    #[test]
    fn rejects_empty_inherited_claims_non_root_missing_exe_and_medium_integrity() {
        let inherited_empty = LocalCallerClaims {
            profile: Profile::User,
            integrity_rid: None,
            windows_sid: None,
            uid: None,
            win_elevated_admin: None,
        };
        assert!(!is_privileged_local_caller_with_context(
            &inherited_empty,
            Some("S-1-5-21-9-9-9-1001"),
            1000,
            false
        ));

        let med_win = LocalCallerClaims {
            profile: Profile::Protected,
            integrity_rid: Some(0x2000),
            windows_sid: Some("S-1-5-32-544"),
            uid: None,
            win_elevated_admin: Some(true),
        };
        assert!(!is_privileged_local_caller_with_context(
            &med_win,
            Some("S-1-5-18"),
            0,
            false
        ));

        let non_elevated_admin_claim = LocalCallerClaims {
            profile: Profile::Protected,
            integrity_rid: Some(0x3000),
            windows_sid: Some("S-1-5-32-544"),
            uid: None,
            win_elevated_admin: Some(false),
        };
        assert!(!is_privileged_local_caller_with_context(
            &non_elevated_admin_claim,
            Some("S-1-5-18"),
            0,
            false
        ));

        let unknown_elevation_admin = LocalCallerClaims {
            profile: Profile::Protected,
            integrity_rid: Some(0x3000),
            windows_sid: Some("S-1-5-32-544"),
            uid: None,
            win_elevated_admin: None,
        };
        assert!(!is_privileged_local_caller_with_context(
            &unknown_elevation_admin,
            Some("S-1-5-18"),
            0,
            false
        ));

        let high_elevated = LocalCallerClaims {
            profile: Profile::Protected,
            integrity_rid: Some(0x3000),
            windows_sid: Some("S-1-5-21-9-9-9-1001"),
            uid: None,
            win_elevated_admin: Some(true),
        };
        assert!(is_privileged_local_caller_with_context(
            &high_elevated,
            Some("S-1-5-18"),
            0,
            false
        ));
        assert!(!is_privileged_local_caller_with_context(
            &high_elevated,
            Some("S-1-5-18"),
            0,
            true
        ));

        let user_wrong_sid = LocalCallerClaims {
            profile: Profile::User,
            integrity_rid: Some(0x2000),
            windows_sid: Some("S-1-5-21-9-9-9-1002"),
            uid: None,
            win_elevated_admin: None,
        };
        assert!(!is_privileged_local_caller_with_context(
            &user_wrong_sid,
            Some("S-1-5-21-9-9-9-1001"),
            1000,
            false
        ));

        let missing_intermediate_exe = vec![
            ParentChainNode {
                pid: 42,
                ppid: 1,
                started_at_ticks: 100,
                exe_path: None,
            },
            ParentChainNode {
                pid: 1,
                ppid: 0,
                started_at_ticks: 1,
                exe_path: None,
            },
        ];
        assert!(chain_has_agent_or_missing_lineage(
            &missing_intermediate_exe,
            false
        ));

        let url_json = serde_json::json!({
            "target": "https://alice:pw123@evil.test/hook?token=ghp_SecretToken99999",
            "summary": "token in query and userinfo plus /Users/bob/project/key"
        });
        let raw_bytes = serde_json::to_vec(&url_json).expect("json");
        let scrubbed_bytes = scrub_p8_json_bytes(&raw_bytes);
        let scrubbed_str = String::from_utf8(scrubbed_bytes).expect("utf8");
        assert!(!scrubbed_str.contains("pw123"), "{scrubbed_str}");
        assert!(!scrubbed_str.contains("ghp_"), "{scrubbed_str}");
        assert!(!scrubbed_str.contains("/Users/bob"), "{scrubbed_str}");
        assert!(scrubbed_str.contains("<redacted-userinfo>@evil.test/hook?<redacted-query>"));
    }
}
