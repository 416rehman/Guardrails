// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Launch-argument classification and the signed extension allow-list a browser native host
//! checks its caller against, before it opens a connection to the daemon.

use std::path::Path;

use grdr_wire::browser_allowlist::{
    BROWSER_ALLOWLIST_FILENAME, BrowserCallerIdentity, ExtensionAllowlist,
    parse_browser_caller_args,
};
use grdr_wire::limits::embedded_limits;

use crate::floor_fallback::{
    MAX_FLOOR_PUB_BYTES, read_trusted_bounded_file, validate_floor_dir_trust,
};
use crate::offline_spool::system_state_dir;

pub const CODE_HOOK_UNLISTED_EXTENSION: &str = "GRDR-HOOK-0010";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookLaunchMode {
    SingleShotHook,
    BrowserNativeHost { caller: BrowserCallerIdentity },
    RefusedBrowserCaller { detail: String },
}

/// A browser appends its extension origin (Chromium) or manifest path and extension ID (Firefox)
/// when it starts a native host; `--extension-origin` lets a launcher pass the same value.
#[must_use]
pub fn classify_launch_mode(
    protected: bool,
    parent_window: Option<&str>,
    extension_origin: Option<&str>,
    positional: &[String],
) -> HookLaunchMode {
    if protected && extension_origin.is_some() {
        return HookLaunchMode::RefusedBrowserCaller {
            detail: format!(
                "{CODE_HOOK_UNLISTED_EXTENSION}: a protected profile does not accept --extension-origin"
            ),
        };
    }
    if positional.is_empty() && parent_window.is_none() && extension_origin.is_none() {
        return HookLaunchMode::SingleShotHook;
    }
    match parse_browser_caller_args(positional, extension_origin) {
        Ok(caller) => HookLaunchMode::BrowserNativeHost { caller },
        Err(detail) => HookLaunchMode::RefusedBrowserCaller {
            detail: format!("{CODE_HOOK_UNLISTED_EXTENSION}: {detail}"),
        },
    }
}

/// Loads `browser-extensions.allowlist` from the state directory and checks its signature against
/// the trusted `floor.pub`; a list the daemon did not sign is refused.
pub fn load_verified_extension_allowlist(
    state_dir: &Path,
    protected: bool,
) -> Result<ExtensionAllowlist, String> {
    let refuse = |detail: &str| format!("{CODE_HOOK_UNLISTED_EXTENSION}: {detail}");
    if protected && state_dir != system_state_dir() {
        return Err(refuse(
            "a protected profile does not accept a custom state directory",
        ));
    }
    validate_floor_dir_trust(state_dir, protected)
        .map_err(|err| refuse(&format!("unsafe state directory: {err}")))?;
    let max_list_bytes = embedded_limits()
        .map_err(|err| refuse(&err.to_string()))?
        .max_frame_bytes;
    let list_bytes = read_trusted_bounded_file(
        &state_dir.join(BROWSER_ALLOWLIST_FILENAME),
        max_list_bytes,
        protected,
    )
    .map_err(|err| refuse(&format!("allow-list unreadable: {err}")))?;
    let key_bytes =
        read_trusted_bounded_file(&state_dir.join("floor.pub"), MAX_FLOOR_PUB_BYTES, protected)
            .map_err(|err| refuse(&format!("floor.pub unreadable: {err}")))?;
    let list_text =
        std::str::from_utf8(&list_bytes).map_err(|_| refuse("allow-list is not UTF-8"))?;
    let key_text = std::str::from_utf8(&key_bytes).map_err(|_| refuse("floor.pub is not UTF-8"))?;
    let (key_id, key_b64) = key_text
        .trim()
        .split_once(':')
        .ok_or_else(|| refuse("floor.pub must read `<key_id>:<key>`"))?;
    ExtensionAllowlist::verify_signed(list_text, key_id.trim(), key_b64.trim())
        .map_err(|err| refuse(&err.to_string()))
}

pub fn validate_caller_against_allowlist(
    allowlist: &ExtensionAllowlist,
    caller: &BrowserCallerIdentity,
) -> Result<(), String> {
    if allowlist.permits(caller) {
        return Ok(());
    }
    Err(format!(
        "{CODE_HOOK_UNLISTED_EXTENSION}: {} is not in the signed allow-list of extensions",
        caller.origin_string()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_hook_call_without_browser_arguments_stays_a_single_shot_hook() {
        assert_eq!(
            classify_launch_mode(false, None, None, &[]),
            HookLaunchMode::SingleShotHook
        );
    }

    #[test]
    fn a_chromium_origin_with_a_parent_window_starts_the_host() {
        let positional = args(&["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"]);
        let mode = classify_launch_mode(false, Some("1234"), None, &positional);
        assert!(matches!(mode, HookLaunchMode::BrowserNativeHost { .. }));
    }

    #[test]
    fn an_invalid_origin_is_refused_with_the_code() {
        let positional = args(&["https://example.test/"]);
        let mode = classify_launch_mode(false, None, None, &positional);
        let HookLaunchMode::RefusedBrowserCaller { detail } = mode else {
            panic!("expected a refusal, got {mode:?}");
        };
        assert!(detail.starts_with(CODE_HOOK_UNLISTED_EXTENSION), "{detail}");
    }

    #[test]
    fn a_parent_window_without_an_origin_is_refused() {
        let mode = classify_launch_mode(false, Some("1234"), None, &[]);
        assert!(matches!(mode, HookLaunchMode::RefusedBrowserCaller { .. }));
    }

    #[test]
    fn a_protected_profile_refuses_explicit_extension_origin() {
        let mode = classify_launch_mode(
            true,
            None,
            Some("chrome-extension://abcdefghijklmnopabcdefghijklmnop/"),
            &[],
        );
        let HookLaunchMode::RefusedBrowserCaller { detail } = mode else {
            panic!("expected a refusal, got {mode:?}");
        };
        assert!(detail.contains("--extension-origin"), "{detail}");
    }
}
