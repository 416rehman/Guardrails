// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The packaging render step: every `*.in` file under the packaging roots (except release-time
//! templates populated later from `release-manifest.json`) is a template whose brand values
//! (`@brand:<table>.<key>[|filter...]@`) come from the brand manifest, whose sockets
//! (`@socket:<service>@`) come from the endpoint resolver, and whose package version (`@version@`)
//! comes from the caller. All tokens are substituted in one pass so substituted values are never
//! re-scanned. File names may carry `{<table>.<key>[~filter...]}` (using `~` because `|` is
//! invalid in Windows file names) for brand-named files such as launchd labels or ADMX templates.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use grdr_schema::brand::{BrandManifest, is_safe_path_segment, is_valid_semver};

use crate::endpoint::{PlatformKind, endpoint_service_from_slug, protected_unix_socket_path_in};
use crate::socket_units::{USER_SERVICE_UNIT_TEMPLATE, UserServiceLayout, user_daemon_bin};

/// Repository-relative folders whose `*.in` files are packaging templates.
pub const TEMPLATE_ROOTS: [&str; 2] = ["deploy/packaging", "deploy/helm"];

/// Release-time templates populated later from `release-manifest.json`, `dist.toml`, and brand.
pub const RELEASE_TEMPLATES: [&str; 2] = [
    "deploy/packaging/homebrew/grdr.rb.in",
    "deploy/packaging/user-install/install.sh.in",
];

const TEMPLATE_SUFFIX: &str = ".in";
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
            Self::Io { path, detail } => write!(f, "GRDR-WIRE-0045: {path}: {detail}"),
            Self::Template { path, detail } => write!(f, "GRDR-WIRE-0046: {path}: {detail}"),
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
    check_semver(version)?;
    let mut files = Vec::new();
    for root in TEMPLATE_ROOTS {
        collect_files(repo_root, &repo_root.join(root), &mut files)?;
    }
    files.sort();
    let mut seen = BTreeSet::new();
    let mut rendered = Vec::new();
    for relative in files {
        if !is_packaging_template(&relative) {
            continue;
        }
        let text = read_regular_utf8(&repo_root.join(&relative), &relative)?;
        let item = render_template_file(brand, version, &relative, &text)?;
        register_unique_dest(&mut seen, &item.path)?;
        rendered.push(item);
    }
    Ok(rendered)
}

/// Write a complete rendered packaging and Helm tree into `out_dir`, rendering every packaging
/// template and copying non-template files and [`RELEASE_TEMPLATES`] verbatim. Symlinks in
/// `repo_root` or `out_dir`, duplicate rendered paths, and escaping paths fail closed.
pub fn render_packaging_tree(
    repo_root: &Path,
    brand: &BrandManifest,
    version: &str,
    out_dir: &Path,
) -> Result<Vec<String>, PackagingRenderError> {
    check_semver(version)?;
    refuse_symlink_path(out_dir)?;
    let mut files = Vec::new();
    for root in TEMPLATE_ROOTS {
        collect_files(repo_root, &repo_root.join(root), &mut files)?;
    }
    files.sort();
    let mut seen = BTreeSet::new();
    let mut written = Vec::with_capacity(files.len());
    for relative in files {
        let src = repo_root.join(&relative);
        let src_meta = fs::symlink_metadata(&src).map_err(|err| io_err(&relative, err))?;
        if src_meta.file_type().is_symlink() || !src_meta.file_type().is_file() {
            return Err(PackagingRenderError::Io {
                path: relative,
                detail: "refusing to read symlink or non-regular source".to_owned(),
            });
        }
        let (dest_rel, bytes) = if is_packaging_template(&relative) {
            let text = read_regular_utf8(&src, &relative)?;
            let rendered = render_template_file(brand, version, &relative, &text)?;
            (rendered.path, rendered.content.into_bytes())
        } else {
            let bytes = fs::read(&src).map_err(|err| io_err(&relative, err))?;
            (relative.clone(), bytes)
        };
        check_relative_dest(&dest_rel)?;
        register_unique_dest(&mut seen, &dest_rel)?;
        let target = join_confined(out_dir, &dest_rel)?;
        if let Some(parent) = target.parent() {
            create_dirs_no_symlink(out_dir, parent)?;
        }
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            src_meta.permissions().mode() & 0o755
        };
        write_no_symlink(
            &target,
            &dest_rel,
            &bytes,
            #[cfg(unix)]
            mode,
        )?;
        written.push(dest_rel);
    }
    Ok(written)
}

/// Render one template file given its repository-relative path, text, and SemVer version in a
/// single pass so substituted values are never re-scanned.
pub fn render_template_file(
    brand: &BrandManifest,
    version: &str,
    relative: &str,
    text: &str,
) -> Result<RenderedTemplate, PackagingRenderError> {
    check_semver(version)?;
    let fail = |detail: String| PackagingRenderError::Template {
        path: relative.to_owned(),
        detail,
    };
    let stem = relative.strip_suffix(TEMPLATE_SUFFIX).unwrap_or(relative);
    let path = render_name(brand, stem).map_err(fail)?;
    check_relative_dest(&path)?;
    let is_user_service = relative == USER_SERVICE_UNIT_TEMPLATE;
    let platform = platform_of(relative);
    let normalized = text.replace("\r\n", "\n");
    let content =
        render_single_pass(brand, version, &normalized, platform, is_user_service).map_err(fail)?;
    Ok(RenderedTemplate { path, content })
}

fn check_semver(version: &str) -> Result<(), PackagingRenderError> {
    if is_valid_semver(version) {
        Ok(())
    } else {
        Err(PackagingRenderError::Template {
            path: "--pkg-version".to_owned(),
            detail: format!("`{version}` is not a strict SemVer version"),
        })
    }
}

fn render_single_pass(
    brand: &BrandManifest,
    version: &str,
    input: &str,
    platform: PlatformKind,
    is_user_service: bool,
) -> Result<String, String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut saw_product_name = false;
    let mut saw_daemon_bin = false;
    while let Some(at) = rest.find('@') {
        let (before, after_before) = rest.split_at(at);
        out.push_str(before);
        if let Some(tail) = after_before.strip_prefix("@brand:") {
            let end = tail
                .find('@')
                .ok_or_else(|| "unterminated `@brand:` token".to_owned())?;
            let (spec, next) = tail.split_at(end);
            out.push_str(
                &brand
                    .resolve_template_spec(spec)
                    .map_err(|err| err.to_string())?,
            );
            rest = next.get(1..).unwrap_or_default();
        } else if let Some(tail) = after_before.strip_prefix("@socket:") {
            let end = tail
                .find('@')
                .ok_or_else(|| "unterminated `@socket:` token".to_owned())?;
            let (slug, next) = tail.split_at(end);
            let service = endpoint_service_from_slug(slug)
                .ok_or_else(|| format!("GRDR-WIRE-0040: unknown socket `{slug}`"))?;
            let path = protected_unix_socket_path_in(
                &brand.os_identity.linux_runtime_dir,
                service,
                platform,
            )
            .ok_or_else(|| {
                format!("GRDR-WIRE-0041: `{slug}` has no Unix socket on this platform")
            })?;
            out.push_str(
                &path
                    .to_string_lossy()
                    .replace(std::path::MAIN_SEPARATOR, "/"),
            );
            rest = next.get(1..).unwrap_or_default();
        } else if let Some(next) = after_before.strip_prefix("@version@") {
            out.push_str(version);
            rest = next;
        } else if is_user_service && let Some(next) = after_before.strip_prefix("@PRODUCT_NAME@") {
            saw_product_name = true;
            out.push_str(
                &brand
                    .resolve_template_spec("identity.product_name|systemd")
                    .map_err(|err| err.to_string())?,
            );
            rest = next;
        } else if is_user_service && let Some(next) = after_before.strip_prefix("@DAEMON_BIN@") {
            saw_daemon_bin = true;
            out.push_str(&user_daemon_bin(brand, UserServiceLayout::SystemPackage));
            rest = next;
        } else {
            out.push('@');
            rest = after_before.get(1..).unwrap_or_default();
        }
    }
    out.push_str(rest);
    if is_user_service {
        if !saw_product_name {
            return Err("unit template missing required token @PRODUCT_NAME@".to_owned());
        }
        if !saw_daemon_bin {
            return Err("unit template missing required token @DAEMON_BIN@".to_owned());
        }
    }
    Ok(out)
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
fn render_name(brand: &BrandManifest, name: &str) -> Result<String, String> {
    let mut out = String::with_capacity(name.len());
    let mut rest = name;
    while let Some(start) = rest.find(NAME_OPEN) {
        let (before, token) = rest.split_at(start);
        out.push_str(before);
        let body = token.get(NAME_OPEN.len_utf8()..).unwrap_or_default();
        let end = body
            .find(NAME_CLOSE)
            .ok_or_else(|| "unterminated `{...}` file name token".to_owned())?;
        let (raw_spec, tail) = body.split_at(end);
        let spec = raw_spec.replace('~', "|");
        let value = brand
            .resolve_template_spec(&spec)
            .map_err(|err| err.to_string())?;
        if !is_safe_path_segment(&value) {
            return Err(format!(
                "rendered file name segment `{value}` from `{spec}` is not a safe path segment"
            ));
        }
        out.push_str(&value);
        rest = tail.get(NAME_CLOSE.len_utf8()..).unwrap_or_default();
    }
    out.push_str(rest);
    Ok(out)
}

fn check_relative_dest(dest_rel: &str) -> Result<(), PackagingRenderError> {
    let rel = Path::new(dest_rel);
    if dest_rel.is_empty()
        || !rel
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(PackagingRenderError::Template {
            path: dest_rel.to_owned(),
            detail: "rendered output path must contain only normal relative components".to_owned(),
        });
    }
    Ok(())
}

fn register_unique_dest(
    seen: &mut BTreeSet<String>,
    dest_rel: &str,
) -> Result<(), PackagingRenderError> {
    let key = dest_rel.to_ascii_lowercase();
    if !seen.insert(key) {
        return Err(PackagingRenderError::Template {
            path: dest_rel.to_owned(),
            detail: "multiple templates render to the same output path".to_owned(),
        });
    }
    Ok(())
}

fn join_confined(out_dir: &Path, dest_rel: &str) -> Result<PathBuf, PackagingRenderError> {
    check_relative_dest(dest_rel)?;
    let mut joined = out_dir.to_path_buf();
    for component in Path::new(dest_rel).components() {
        if let Component::Normal(part) = component {
            joined.push(part);
        }
    }
    Ok(joined)
}

fn create_dirs_no_symlink(out_dir: &Path, dir: &Path) -> Result<(), PackagingRenderError> {
    refuse_symlink_path(out_dir)?;
    if !out_dir.exists() {
        fs::create_dir_all(out_dir).map_err(|err| io_err(&out_dir.display().to_string(), err))?;
    }
    refuse_symlink_path(out_dir)?;
    let rel = dir.strip_prefix(out_dir).unwrap_or(dir);
    let mut cur = out_dir.to_path_buf();
    for part in rel.components() {
        if let Component::Normal(seg) = part {
            cur.push(seg);
            refuse_symlink_path(&cur)?;
            if !cur.exists() {
                fs::create_dir(&cur).map_err(|err| io_err(&cur.display().to_string(), err))?;
            }
        }
    }
    Ok(())
}

fn write_no_symlink(
    target: &Path,
    dest_rel: &str,
    bytes: &[u8],
    #[cfg(unix)] mode: u32,
) -> Result<(), PackagingRenderError> {
    use std::io::Write;
    match fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(PackagingRenderError::Io {
                path: dest_rel.to_owned(),
                detail: "refusing to traverse or overwrite symlink".to_owned(),
            });
        }
        Ok(meta) if meta.file_type().is_file() => {
            fs::remove_file(target).map_err(|err| io_err(dest_rel, err))?;
        }
        Ok(_) => {
            return Err(PackagingRenderError::Io {
                path: dest_rel.to_owned(),
                detail: "existing target is not a regular file".to_owned(),
            });
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(io_err(dest_rel, err)),
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let mut file = opts.open(target).map_err(|err| io_err(dest_rel, err))?;
    file.write_all(bytes).map_err(|err| io_err(dest_rel, err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|err| io_err(dest_rel, err))?;
    }
    Ok(())
}

fn refuse_symlink_path(path: &Path) -> Result<(), PackagingRenderError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(PackagingRenderError::Io {
            path: path.display().to_string(),
            detail: "refusing to traverse or overwrite symlink".to_owned(),
        }),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_err(&path.display().to_string(), err)),
    }
}

fn read_regular_utf8(path: &Path, relative: &str) -> Result<String, PackagingRenderError> {
    let meta = fs::symlink_metadata(path).map_err(|err| io_err(relative, err))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(PackagingRenderError::Io {
            path: relative.to_owned(),
            detail: "expected a regular non-symlink file".to_owned(),
        });
    }
    fs::read_to_string(path).map_err(|err| io_err(relative, err))
}

fn io_err(path: &str, err: std::io::Error) -> PackagingRenderError {
    PackagingRenderError::Io {
        path: path.to_owned(),
        detail: err.to_string(),
    }
}

fn collect_files(
    repo_root: &Path,
    dir: &Path,
    out: &mut Vec<String>,
) -> Result<(), PackagingRenderError> {
    let dir_meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(io_err(&dir.display().to_string(), err)),
    };
    if dir_meta.file_type().is_symlink() {
        return Err(PackagingRenderError::Io {
            path: dir.display().to_string(),
            detail: "refusing to traverse symlink directory".to_owned(),
        });
    }
    for entry in fs::read_dir(dir).map_err(|err| io_err(&dir.display().to_string(), err))? {
        let entry = entry.map_err(|err| io_err(&dir.display().to_string(), err))?;
        let file_type = entry
            .file_type()
            .map_err(|err| io_err(&entry.path().display().to_string(), err))?;
        let path: PathBuf = entry.path();
        if file_type.is_symlink() {
            return Err(PackagingRenderError::Io {
                path: path.display().to_string(),
                detail: "refusing to follow symlink under packaging root".to_owned(),
            });
        }
        if file_type.is_dir() {
            collect_files(repo_root, &path, out)?;
        } else {
            let relative = path.strip_prefix(repo_root).unwrap_or(&path);
            out.push(relative.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}
