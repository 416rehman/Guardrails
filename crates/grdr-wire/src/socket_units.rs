// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Service-manager socket units generated from the endpoint resolver.
//!
//! A template names each socket as `@socket:<service>@`; rendering swaps in the Protected path
//! that [`crate::endpoint::protected_unix_socket_path_in`] returns for the brand's socket folder,
//! so the launchd plist, the systemd `.socket` units and the clients never hold separate copies
//! of a path.

use std::fmt;

use grdr_schema::brand::BrandManifest;

use crate::endpoint::{PlatformKind, endpoint_service_from_slug, protected_unix_socket_path_in};

const TOKEN_OPEN: &str = "@socket:";
const TOKEN_CLOSE: char = '@';
const TOKEN_PRODUCT_NAME: &str = "@PRODUCT_NAME@";
const TOKEN_DAEMON_BIN: &str = "@DAEMON_BIN@";

/// The systemd user service template. The user-install script renders the same file with its own
/// layout, so it keeps the `@PRODUCT_NAME@` and `@DAEMON_BIN@` tokens.
pub const USER_SERVICE_UNIT_TEMPLATE: &str = "deploy/packaging/systemd/user/grdr-daemon.service.in";

/// Target install layout when rendering the systemd user unit template.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserServiceLayout {
    SystemPackage,
    UserInstall,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SocketTemplateError {
    UnknownService(String),
    NoUnixSocket(String),
    Unterminated,
    MissingToken(&'static str),
    BrandMetadata(String),
}

impl fmt::Display for SocketTemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownService(slug) => write!(f, "GRDR-WIRE-0040: unknown socket `{slug}`"),
            Self::NoUnixSocket(slug) => {
                write!(
                    f,
                    "GRDR-WIRE-0041: `{slug}` has no Unix socket on this platform"
                )
            }
            Self::Unterminated => write!(f, "GRDR-WIRE-0042: unterminated `@socket:` token"),
            Self::MissingToken(token) => write!(f, "unit template missing required token {token}"),
            Self::BrandMetadata(detail) => write!(f, "failed loading brand metadata: {detail}"),
        }
    }
}

impl std::error::Error for SocketTemplateError {}

/// Render the systemd user service unit template using explicit display name and binary path.
pub fn render_user_service_template_with(
    template: &str,
    product_name: &str,
    daemon_bin: &str,
) -> Result<String, SocketTemplateError> {
    if !template.contains(TOKEN_PRODUCT_NAME) {
        return Err(SocketTemplateError::MissingToken(TOKEN_PRODUCT_NAME));
    }
    if !template.contains(TOKEN_DAEMON_BIN) {
        return Err(SocketTemplateError::MissingToken(TOKEN_DAEMON_BIN));
    }
    Ok(template
        .replace(TOKEN_PRODUCT_NAME, product_name)
        .replace(TOKEN_DAEMON_BIN, daemon_bin))
}

/// Path to the daemon binary for `brand` and `layout`.
pub fn user_daemon_bin(brand: &BrandManifest, layout: UserServiceLayout) -> String {
    let ns = &brand.identity.namespace;
    match layout {
        UserServiceLayout::SystemPackage => format!("/usr/bin/{ns}-daemon"),
        UserServiceLayout::UserInstall => format!("%h/.local/share/{ns}/bin/{ns}-daemon"),
    }
}

/// Render the systemd user service unit template for `brand` and `layout`.
pub fn render_user_service_template(
    template: &str,
    brand: &BrandManifest,
    layout: UserServiceLayout,
) -> Result<String, SocketTemplateError> {
    let daemon_bin = user_daemon_bin(brand, layout);
    render_user_service_template_with(
        template,
        &brand.identity.product_name.replace('%', "%%"),
        &daemon_bin,
    )
}

/// Replace every `@socket:<service>@` token with the Protected socket path of `service` on
/// `platform` for the brand folder `runtime_dir`.
pub fn render_socket_template(
    runtime_dir: &str,
    template: &str,
    platform: PlatformKind,
) -> Result<String, SocketTemplateError> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find(TOKEN_OPEN) {
        let (before, token) = rest.split_at(start);
        out.push_str(before);
        let name_and_tail = token.get(TOKEN_OPEN.len()..).unwrap_or_default();
        let end = name_and_tail
            .find(TOKEN_CLOSE)
            .ok_or(SocketTemplateError::Unterminated)?;
        let (slug, tail) = name_and_tail.split_at(end);
        let service = endpoint_service_from_slug(slug)
            .ok_or_else(|| SocketTemplateError::UnknownService(slug.to_owned()))?;
        let path = protected_unix_socket_path_in(runtime_dir, service, platform)
            .ok_or_else(|| SocketTemplateError::NoUnixSocket(slug.to_owned()))?;
        // Unix separators even when the generator runs on a Windows host.
        out.push_str(
            &path
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/"),
        );
        rest = tail.get(TOKEN_CLOSE.len_utf8()..).unwrap_or_default();
    }
    out.push_str(rest);
    Ok(out)
}
