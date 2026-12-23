// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Strict JSON `HandoverMarker` v1 reader, Ed25519 verifier, and bounded window validator (`0 < rem <= 2000ms`).

use std::fmt::Write as _;
use std::io::Read;
use std::path::Path;

use grdr_crypto::SignatureKind;
use grdr_os_clock::{Clock, SystemClock};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, open_nofollow_dir, open_nofollow_file, verify_open_dir_trust,
    verify_open_file_trust,
};

use grdr_hook_capture::json_lexer::JsonScanner;

pub const HANDOVER_MARKER_MAX_MS: u64 = 2_000;
const HANDOVER_MARKER_DOMAIN: &str = "grdr-handover-marker-v1";
const MAX_HANDOVER_MARKER_BYTES: u64 = 65_536;
const MAX_HANDOVER_PUB_BYTES: u64 = 512;
const MAX_HANDOVER_SKIP_DEPTH: usize = 8;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum HandoverMarkerStatus {
    #[default]
    MissingOrOther,
    Active,
}

#[derive(Default)]
struct HandoverFields {
    version: Option<u64>,
    marker_status: HandoverMarkerStatus,
    target_slot: Option<String>,
    target_binary_path: Option<String>,
    target_sha256: Option<String>,
    boot_id: Option<String>,
    created_mono_ms: Option<u64>,
    expires_mono_ms: Option<u64>,
    issued_wall_unix_ms: Option<i64>,
    expires_wall_unix_ms: Option<i64>,
    key_id: Option<String>,
    signature_b64: Option<String>,
}

/// Validate `<state_dir>/handover` signature against `<state_dir>/handover.pub`, enforcing
/// directory/file trust, `boot_id`, monotonic bounds, and `0 < rem <= 2000ms`.
#[must_use]
pub fn active_handover_remaining_ms_for_profile(
    state_dir: &Path,
    now_ms: u64,
    protected: bool,
) -> Option<u64> {
    let dir_file = open_nofollow_dir(state_dir).ok()?;
    verify_open_dir_trust(&dir_file, state_dir, protected).ok()?;

    let (trusted_kid, kind, pub_b64) = read_handover_pubkey(state_dir, protected)?;
    let raw_marker = read_trusted_marker_bytes(
        &state_dir.join("handover"),
        MAX_HANDOVER_MARKER_BYTES,
        protected,
    )?;
    let raw = std::str::from_utf8(&raw_marker).ok()?;
    let fields = parse_handover_marker_fields(raw)?;

    let host_boot_id = SystemClock::new().boot_id().ok();
    verify_handover_fields(
        &fields,
        &trusted_kid,
        kind,
        &pub_b64,
        host_boot_id.as_deref(),
        now_ms,
    )
}

/// Reads `kid:kind:public_key`; a two-field `kid:public_key` line is a file Ed25519 key.
fn read_handover_pubkey(
    state_dir: &Path,
    protected: bool,
) -> Option<(String, SignatureKind, String)> {
    let pub_bytes = read_trusted_marker_bytes(
        &state_dir.join("handover.pub"),
        MAX_HANDOVER_PUB_BYTES,
        protected,
    )?;
    let pub_str = std::str::from_utf8(&pub_bytes).ok()?;
    let (kid, rest) = pub_str.trim().split_once(':')?;
    let (kind, b64) = match rest.split_once(':') {
        Some((tag, b64)) => (SignatureKind::from_tag(tag.trim())?, b64),
        None => (SignatureKind::FileEd25519, rest),
    };
    let kid = kid.trim();
    let b64 = b64.trim();
    if kid.is_empty() || b64.is_empty() {
        return None;
    }
    Some((kid.to_owned(), kind, b64.to_owned()))
}

fn read_trusted_marker_bytes(path: &Path, max_bytes: u64, protected: bool) -> Option<Vec<u8>> {
    let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o644).ok()?;
    verify_open_file_trust(&file, protected).ok()?;
    let meta = file.metadata().ok()?;
    if meta.len() > max_bytes {
        return None;
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    let cap = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    if buf.len() > cap {
        return None;
    }
    Some(buf)
}

fn verify_handover_fields(
    fields: &HandoverFields,
    trusted_kid: &str,
    kind: SignatureKind,
    pub_b64: &str,
    host_boot_id: Option<&str>,
    now_ms: u64,
) -> Option<u64> {
    if fields.version != Some(1) || fields.marker_status != HandoverMarkerStatus::Active {
        return None;
    }
    let target_slot = fields.target_slot.as_deref()?;
    if !matches!(target_slot, "slot_a" | "slot_b") {
        return None;
    }
    let target_binary_path = fields.target_binary_path.as_deref()?;
    let target_sha256 = fields.target_sha256.as_deref()?;
    if target_binary_path.is_empty() || target_sha256.len() != 64 {
        return None;
    }
    let boot_id = fields.boot_id.as_deref().unwrap_or("");
    if !boot_id.is_empty()
        && let Some(host_boot) = host_boot_id
        && boot_id != host_boot
    {
        return None;
    }
    let created = fields.created_mono_ms?;
    let expires = fields.expires_mono_ms?;
    let issued_wall = fields.issued_wall_unix_ms?;
    let expires_wall = fields.expires_wall_unix_ms?;
    if now_ms < created {
        return None;
    }
    let window = expires.checked_sub(created)?;
    if window == 0 || window > HANDOVER_MARKER_MAX_MS {
        return None;
    }
    let remaining = expires.checked_sub(now_ms)?;
    if remaining == 0 || remaining > HANDOVER_MARKER_MAX_MS {
        return None;
    }
    let key_id = fields.key_id.as_deref()?;
    let sig_b64 = fields.signature_b64.as_deref()?;
    if key_id != trusted_kid || sig_b64.is_empty() {
        return None;
    }

    let canonical = format!(
        "{{\"version\":1,\"marker_status\":\"active\",\"target_slot\":\"{}\",\"target_binary_path\":\"{}\",\"target_sha256\":\"{}\",\"boot_id\":\"{}\",\"created_mono_ms\":{created},\"expires_mono_ms\":{expires},\"issued_wall_unix_ms\":{issued_wall},\"expires_wall_unix_ms\":{expires_wall}}}",
        serde_escape_json(target_slot),
        serde_escape_json(target_binary_path),
        serde_escape_json(target_sha256),
        serde_escape_json(boot_id),
    );
    kind.verify(
        pub_b64,
        HANDOVER_MARKER_DOMAIN,
        canonical.as_bytes(),
        sig_b64,
    )
    .ok()?;
    Some(remaining)
}

fn serde_escape_json(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

fn parse_handover_marker_fields(raw: &str) -> Option<HandoverFields> {
    let mut scanner = JsonScanner::new(raw.as_bytes());
    let mut fields = HandoverFields::default();
    scan_handover_object(&mut scanner, &mut fields).ok()?;
    scanner.skip_ws();
    if scanner.pos() != raw.len() {
        return None;
    }
    Some(fields)
}

fn scan_handover_object(scanner: &mut JsonScanner<'_>, out: &mut HandoverFields) -> Result<(), ()> {
    scanner.skip_ws();
    if scanner.next_byte() != Some(b'{') {
        return Err(());
    }
    scanner.skip_ws();
    if scanner.peek() == Some(b'}') {
        scanner.advance(1);
        return Ok(());
    }
    loop {
        scanner.skip_ws();
        let key = scanner.read_string().map_err(|_| ())?;
        scanner.skip_ws();
        if scanner.next_byte() != Some(b':') {
            return Err(());
        }
        scanner.skip_ws();
        match scanner.peek() {
            Some(b'"') => {
                let val = scanner.read_string().map_err(|_| ())?;
                match key.as_str() {
                    "marker_status" => {
                        out.marker_status = if val == "active" {
                            HandoverMarkerStatus::Active
                        } else {
                            HandoverMarkerStatus::MissingOrOther
                        };
                    }
                    "target_slot" => out.target_slot = Some(val),
                    "target_binary_path" => out.target_binary_path = Some(val),
                    "target_sha256" => out.target_sha256 = Some(val),
                    "boot_id" => out.boot_id = Some(val),
                    "key_id" => out.key_id = Some(val),
                    "signature_b64" => out.signature_b64 = Some(val),
                    _ => {}
                }
            }
            Some(b'-' | b'0'..=b'9') => {
                let start = scanner.pos();
                scanner.skip_number().map_err(|_| ())?;
                let end = scanner.pos();
                let slice = scanner.slice_bytes(start, end).ok_or(())?;
                let text = std::str::from_utf8(slice).map_err(|_| ())?;
                match key.as_str() {
                    "version" => out.version = text.parse::<u64>().ok(),
                    "created_mono_ms" => out.created_mono_ms = text.parse::<u64>().ok(),
                    "expires_mono_ms" => out.expires_mono_ms = text.parse::<u64>().ok(),
                    "issued_wall_unix_ms" => out.issued_wall_unix_ms = text.parse::<i64>().ok(),
                    "expires_wall_unix_ms" => out.expires_wall_unix_ms = text.parse::<i64>().ok(),
                    _ => {}
                }
            }
            Some(b't' | b'f' | b'n') => scanner.skip_keyword().map_err(|_| ())?,
            Some(b'{' | b'[') => skip_nested_value(scanner, 1)?,
            _ => return Err(()),
        }
        scanner.skip_ws();
        match scanner.next_byte() {
            Some(b',') => continue,
            Some(b'}') => return Ok(()),
            _ => return Err(()),
        }
    }
}

fn skip_nested_value(scanner: &mut JsonScanner<'_>, depth: usize) -> Result<(), ()> {
    if depth > MAX_HANDOVER_SKIP_DEPTH {
        return Err(());
    }
    scanner.skip_ws();
    match scanner.peek() {
        Some(b'"') => {
            let _ = scanner.read_string().map_err(|_| ())?;
            Ok(())
        }
        Some(b't' | b'f' | b'n') => scanner.skip_keyword().map_err(|_| ()),
        Some(b'-' | b'0'..=b'9') => scanner.skip_number().map_err(|_| ()),
        Some(b'{') => {
            let _ = scanner.next_byte();
            scanner.skip_ws();
            if scanner.peek() == Some(b'}') {
                scanner.advance(1);
                return Ok(());
            }
            loop {
                scanner.skip_ws();
                let _ = scanner.read_string().map_err(|_| ())?;
                scanner.skip_ws();
                if scanner.next_byte() != Some(b':') {
                    return Err(());
                }
                skip_nested_value(scanner, depth.saturating_add(1))?;
                scanner.skip_ws();
                match scanner.next_byte() {
                    Some(b',') => continue,
                    Some(b'}') => return Ok(()),
                    _ => return Err(()),
                }
            }
        }
        Some(b'[') => {
            let _ = scanner.next_byte();
            scanner.skip_ws();
            if scanner.peek() == Some(b']') {
                scanner.advance(1);
                return Ok(());
            }
            loop {
                skip_nested_value(scanner, depth.saturating_add(1))?;
                scanner.skip_ws();
                match scanner.next_byte() {
                    Some(b',') => continue,
                    Some(b']') => return Ok(()),
                    _ => return Err(()),
                }
            }
        }
        _ => Err(()),
    }
}
