// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

pub mod brand;
pub mod ipc;
pub mod ipc_transport;
pub mod shell;
mod shell_os;
#[cfg(windows)]
mod tray_host;

use grdr_ui_model::{RenderTier, Screen};

use crate::ipc::TrayError;

#[derive(Debug, PartialEq, Eq)]
pub enum DeepLinkTarget {
    Screen(Screen),
    Approval(String),
}

#[must_use]
pub fn select_render_tier(force_web: bool, has_gpu: bool, headless_or_ssh: bool) -> RenderTier {
    if force_web || headless_or_ssh {
        RenderTier::Web
    } else if has_gpu {
        RenderTier::Full
    } else {
        RenderTier::Lite
    }
}

pub fn parse_deep_link(url: &str) -> Result<DeepLinkTarget, TrayError> {
    let trimmed = url.trim();
    if let Some(id) = trimmed.strip_prefix("grdr://approval/") {
        if id.is_empty()
            || id.len() > 128
            || id.starts_with('-')
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(TrayError::InvalidDeepLink(trimmed.to_owned()));
        }
        return Ok(DeepLinkTarget::Approval(id.to_owned()));
    }
    if let Some(route) = trimmed.strip_prefix("grdr://open/") {
        let route_root = route.split('/').next().unwrap_or("");
        let screen = match route_root {
            "home" | "" => Screen::Home,
            "first-run" => Screen::FirstRun,
            "activity" | "sessions" => Screen::MyActivity,
            "rules" => Screen::Rules,
            "privacy" => Screen::Privacy,
            "settings" => Screen::Settings,
            _ => return Err(TrayError::InvalidDeepLink(trimmed.to_owned())),
        };
        return Ok(DeepLinkTarget::Screen(screen));
    }
    Err(TrayError::InvalidDeepLink(trimmed.to_owned()))
}
