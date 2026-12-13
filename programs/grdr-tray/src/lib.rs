// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

pub mod brand;
pub mod ipc;
pub mod ipc_transport;
#[cfg(target_os = "linux")]
mod linux_menu;
#[cfg(target_os = "linux")]
mod linux_notifications;
#[cfg(target_os = "linux")]
mod linux_tray;
#[cfg(target_os = "macos")]
mod macos_tray;
pub mod shell;
mod shell_os;
#[cfg(windows)]
mod tray_host;
mod tray_menu;

use grdr_ui_model::{RenderTier, RouteId, Screen};

use crate::ipc::TrayError;

#[derive(Debug, PartialEq, Eq)]
pub enum DeepLinkTarget {
    /// A route-registry destination the desktop can show.
    Route(RouteId),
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
    if let Some(rest) = trimmed.strip_prefix("grdr://open/") {
        let id = rest.split('/').next().unwrap_or_default();
        let route = if id.is_empty() {
            Some(RouteId::Home)
        } else {
            RouteId::from_id(id)
        };
        return match route {
            Some(route) if Screen::for_route(route).is_some() => Ok(DeepLinkTarget::Route(route)),
            _ => Err(TrayError::InvalidDeepLink(trimmed.to_owned())),
        };
    }
    Err(TrayError::InvalidDeepLink(trimmed.to_owned()))
}
