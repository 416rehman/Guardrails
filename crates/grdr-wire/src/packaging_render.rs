// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The packaging render step: every `*.in` file under the packaging roots (except release-time
//! templates populated later from `release-manifest.json`) is a template whose brand values
//! (`@brand:<table>.<key>[|filter...]@`) come from the brand manifest, whose sockets
//! (`@socket:<service>@`) come from the endpoint resolver, and whose package version (`@version@`)
//! comes from the caller. File names may carry `{<table>.<key>[~filter...]}` (using `~` because
//! `|` is invalid in Windows file names) for brand-named files such as launchd labels or ADMX
//! templates.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_schema::brand::{BrandManifest, is_safe_path_segment};

use crate::endpoint::PlatformKind;
use crate::socket_units::{
    SocketTemplateError, USER_SERVICE_UNIT_TEMPLATE, UserServiceLayout, render_socket_template,
    render_user_service_template,
};

/// Repository-relative folders whose `*.in` files are packaging templates.
pub const TEMPLATE_ROOTS: [&str; 2] = ["deploy/packaging", "deploy/helm"];

/// Release-time templates populated later from `release-manifest.json`, `dist.toml`, and brand.
pub const RELEASE_TEMPLATES: [&str; 2] = [
    "deploy/packaging/homebrew/grdr.rb.in",
    "deploy/packaging/user-install/install.sh.in",
];

const TEMPLATE_SUFFIX: &str = ".in";
const VERSION_TOKEN: &str = "@version@";
const NAME_OPEN: char = '{';
const NAME_CLOSE: char = '}';
const MACOS_FOLDERS: [&str; 2] = ["/launchd/", "/macos-pkg/"];

/// One rendered template: its repository-relative path without the `.in` suffix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedTemplate {
    pub path: String,
    pub content: String,
}

#[derive(Debug)]
pub enum PackagingRenderError {
    Io { path: String, detail: String },
    Template { path: String, detail: String },
}

impl fmt::Display for PackagingRenderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, detail } => write!(f, "GRDR-WIRE-0043: {path}: {detail}"),
            Self::Template { path, detail } => write!(f, "GRDR-WIRE-0044: {path}: {detail}"),
        }
    }
}

impl std::error::Error for PackagingRenderError {}

/// Render every packaging template under [`TEMPLATE_ROOTS`] of `repo_root` for `brand` and
/// `version`, sorted by source path.
pub fn render_templates(
    repo_root: &Path,
    brand: &BrandManifest,
    version: &str,
) -> Result<Vec<RenderedTemplate>, PackagingRenderError> {
    let mut files = Vec::new();
    for root in TEMPLATE_ROOTS {
        collect_files(repo_root, &repo_root.join(root), &mut files)?;
    }
    files.sort();
    let mut rendered = Vec::new();
    for relative in files {
        if !is_packaging_template(&relative) {
            continue;
        }
        let text = fs::read_to_string(repo_root.join(&relative)).map_err(|err| {
            PackagingRenderError::Io {
                path: relative.clone(),
                detail: err.to_string(),
            }
        })?;
        rendered.push(render_template_file(brand, version, &relative, &text)?);
    }
    Ok(rendered)
}

/// Write a complete rendered packaging and Helm tree into `out_dir`, rendering every packaging
/// template and copying non-template files and [`RELEASE_TEMPLATES`] verbatim.
pub fn render_packaging_tree(
    repo_root: &Path,
    brand: &BrandManifest,
    version: &str,
    out_dir: &Path,
) -> Result<Vec<String>, PackagingRenderError> {
    let mut files = Vec::new();
    for root in TEMPLATE_ROOTS {
        collect_files(repo_root, &repo_root.join(root), &mut files)?;
    }
    files.sort();
    let mut written = Vec::with_capacity(files.len());
    for relative in files {
        let src = repo_root.join(&relative);
        let (dest_rel, bytes) = if is_packaging_template(&relative) {
            let text = fs::read_to_string(&src).map_err(|err| PackagingRenderError::Io {
                path: relative.clone(),
                detail: err.to_string(),
            })?;
            let rendered = render_template_file(brand, version, &relative, &text)?;
            (rendered.path, rendered.content.into_bytes())
        } else {
            let bytes = fs::read(&src).map_err(|err| PackagingRenderError::Io {
                path: relative.clone(),
                detail: err.to_string(),
            })?;
            (relative.clone(), bytes)
        };
        let target = out_dir.join(&dest_rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|err| PackagingRenderError::Io {
                path: parent.display().to_string(),
                detail: err.to_string(),
            })?;
        }
        fs::write(&target, &bytes).map_err(|err| PackagingRenderError::Io {
            path: target.display().to_string(),
            detail: err.to_string(),
        })?;
        #[cfg(unix)]
        if let Ok(meta) = fs::metadata(&src) {
            let _ = fs::set_permissions(&target, meta.permissions());
        }
        written.push(dest_rel);
    }
    Ok(written)
}

/// Render one template file given its repository-relative path, text, and package version.
pub fn render_template_file(
    brand: &BrandManifest,
    version: &str,
    relative: &str,
    text: &str,
) -> Result<RenderedTemplate, PackagingRenderError> {
    let fail = |detail: String| PackagingRenderError::Template {
        path: relative.to_owned(),
        detail,
    };
    let stem = relative.strip_suffix(TEMPLATE_SUFFIX).unwrap_or(relative);
    let path = render_name(brand, stem).map_err(|err| fail(err.to_string()))?;
    let mut content = text.replace("\r\n", "\n");
    if relative == USER_SERVICE_UNIT_TEMPLATE {
        content = render_user_service_template(&content, brand, UserServiceLayout::SystemPackage)
            .map_err(|err| fail(err.to_string()))?;
    }
    content = render_socket_template(
        &brand.os_identity.linux_runtime_dir,
        &content,
        platform_of(relative),
    )
    .map_err(|err| fail(err.to_string()))?;
    content = content.replace(VERSION_TOKEN, version);
    let content = brand
        .render_template(&content)
        .map_err(|err| fail(err.to_string()))?;
    Ok(RenderedTemplate { path, content })
}

fn is_packaging_template(relative: &str) -> bool {
    relative.ends_with(TEMPLATE_SUFFIX) && !RELEASE_TEMPLATES.contains(&relative)
}

fn platform_of(relative: &str) -> PlatformKind {
    let slashed = format!("/{relative}");
    if MACOS_FOLDERS.iter().any(|folder| slashed.contains(folder)) {
        PlatformKind::MacOs
    } else {
        PlatformKind::Linux
    }
}

/// `{table.key[~filter...]}` in a file name becomes the validated manifest value.
fn render_name(brand: &BrandManifest, name: &str) -> Result<String, SocketTemplateError> {
    let mut out = String::with_capacity(name.len());
    let mut rest = name;
    while let Some(start) = rest.find(NAME_OPEN) {
        let (before, token) = rest.split_at(start);
        out.push_str(before);
        let body = token.get(NAME_OPEN.len_utf8()..).unwrap_or_default();
        let end = body
            .find(NAME_CLOSE)
            .ok_or(SocketTemplateError::Unterminated)?;
        let (raw_spec, tail) = body.split_at(end);
        let spec = raw_spec.replace('~', "|");
        let value = brand
            .render_template(&format!("@brand:{spec}@"))
            .map_err(|err| SocketTemplateError::BrandMetadata(err.to_string()))?;
        if !is_safe_path_segment(&value) {
            return Err(SocketTemplateError::BrandMetadata(format!(
                "rendered file name segment `{value}` from `{spec}` is not a safe path segment"
            )));
        }
        out.push_str(&value);
        rest = tail.get(NAME_CLOSE.len_utf8()..).unwrap_or_default();
    }
    out.push_str(rest);
    Ok(out)
}

fn collect_files(
    repo_root: &Path,
    dir: &Path,
    out: &mut Vec<String>,
) -> Result<(), PackagingRenderError> {
    if !dir.exists() {
        return Ok(());
    }
    let io = |err: std::io::Error| PackagingRenderError::Io {
        path: dir.display().to_string(),
        detail: err.to_string(),
    };
    for entry in fs::read_dir(dir).map_err(io)? {
        let path: PathBuf = entry.map_err(io)?.path();
        if path.is_dir() {
            collect_files(repo_root, &path, out)?;
        } else {
            let relative = path.strip_prefix(repo_root).unwrap_or(&path);
            out.push(relative.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}
