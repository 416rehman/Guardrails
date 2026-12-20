// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Canonical per-OS install, libexec, and slot binary layout table (`docs/design/24`, `11`).

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::endpoint::PlatformKind;
use crate::install_descriptor::{DescriptorState, read_descriptor_beside};

#[cfg(windows)]
pub(crate) const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
pub(crate) const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

pub(crate) enum BoundedReadError {
    NotFound,
    Invalid,
}

const WINDOWS_PROGRAM_FILES: &str = r"C:\Program Files";
const WINDOWS_PROGRAM_DATA: &str = r"C:\ProgramData";
pub(crate) const MAX_INSTALL_META_BYTES: u64 = 64 * 1024;
const MAX_SLOT_POINTER_BYTES: u64 = 256;

/// Brand directory segments read from `brand.toml` for install and binary layout resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrandInstallNames {
    pub namespace: String,
    pub windows_program_dir: String,
    pub windows_data_dir: String,
}

/// Update authority configured on the endpoint (`docs/design/24` section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum UpdateAuthorityKind {
    #[default]
    Managed,
    SelfManaged,
    Image,
}

/// Canonical per-OS binary, libexec, A/B slot, and install configuration paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallLayout {
    pub platform: PlatformKind,
    pub namespace: String,
    pub system_bin_dirs: Vec<PathBuf>,
    pub libexec_dir: PathBuf,
    pub slots_dir: PathBuf,
    pub install_config_paths: Vec<PathBuf>,
}

impl UpdateAuthorityKind {
    /// Stable lowercase token used in `install.toml` and `grdr-updater --authority`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Managed => "managed",
            Self::SelfManaged => "self",
            Self::Image => "image",
        }
    }

    /// Parse a normalized `update_authority` string from config or install metadata.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "managed" => Some(Self::Managed),
            "self" | "self_managed" | "self-managed" => Some(Self::SelfManaged),
            "image" => Some(Self::Image),
            _ => None,
        }
    }

    /// Return the platform default update authority when `install.toml` does not override it.
    pub const fn default_for(platform: PlatformKind) -> Self {
        match platform {
            PlatformKind::Linux => Self::Managed,
            PlatformKind::MacOs | PlatformKind::Windows => Self::SelfManaged,
        }
    }
}

impl InstallLayout {
    /// Whether `exe_dir` matches a canonical OS install binary dir or sits under `slots_dir`.
    pub fn is_system_or_slot_exe_dir(&self, exe_dir: &Path) -> bool {
        self.system_bin_dirs.iter().any(|dir| dir == exe_dir)
            || exe_dir.starts_with(&self.slots_dir)
    }

    /// Whether `exe_dir` follows a `<prefix>/bin` install layout or canonical system/slot dir.
    pub fn is_installed_exe_dir(&self, exe_dir: &Path) -> bool {
        self.is_system_or_slot_exe_dir(exe_dir) || is_prefix_bin_dir(self.platform, exe_dir)
    }
}

fn is_prefix_bin_dir(platform: PlatformKind, exe_dir: &Path) -> bool {
    exe_dir.parent().is_some()
        && exe_dir
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name == "bin"
                    || (platform == PlatformKind::Windows && name.eq_ignore_ascii_case("bin"))
            })
}

/// Load brand directory segments from the embedded `brand.toml`.
pub fn load_brand_install_names() -> Option<BrandInstallNames> {
    let brand = grdr_schema::brand::embedded().ok()?;
    Some(BrandInstallNames {
        namespace: brand.identity.namespace.clone(),
        windows_program_dir: brand.os_identity.windows_program_dir.clone(),
        windows_data_dir: brand.os_identity.windows_data_dir.clone(),
    })
}

/// Return the canonical install layout for `platform` from `names`.
pub fn install_layout_for(platform: PlatformKind, names: &BrandInstallNames) -> InstallLayout {
    let ns = &names.namespace;
    match platform {
        PlatformKind::Linux => InstallLayout {
            platform,
            namespace: ns.clone(),
            system_bin_dirs: vec![
                PathBuf::from("/usr/bin"),
                PathBuf::from("/usr/local/bin"),
                PathBuf::from("/opt").join(ns).join("bin"),
            ],
            libexec_dir: PathBuf::from("/usr/libexec").join(ns),
            slots_dir: PathBuf::from("/opt").join(ns).join("slots"),
            install_config_paths: vec![PathBuf::from("/etc").join(ns).join("install.toml")],
        },
        PlatformKind::MacOs => {
            let support_root = PathBuf::from("/Library/Application Support").join(ns);
            InstallLayout {
                platform,
                namespace: ns.clone(),
                system_bin_dirs: vec![support_root.join("bin")],
                libexec_dir: support_root.join("libexec"),
                slots_dir: support_root.join("slots"),
                install_config_paths: vec![support_root.join("install.toml")],
            }
        }
        PlatformKind::Windows => {
            let program_dir = PathBuf::from(WINDOWS_PROGRAM_FILES).join(&names.windows_program_dir);
            InstallLayout {
                platform,
                namespace: ns.clone(),
                system_bin_dirs: vec![program_dir.clone(), program_dir.join("bin")],
                libexec_dir: program_dir.clone(),
                slots_dir: program_dir.join("slots"),
                install_config_paths: vec![
                    PathBuf::from(WINDOWS_PROGRAM_DATA)
                        .join(&names.windows_data_dir)
                        .join("install.toml"),
                ],
            }
        }
    }
}

/// Format a worker executable filename for `platform` (appending `.exe` on Windows).
pub fn worker_binary_filename(base_name: &str, platform: PlatformKind) -> String {
    if platform == PlatformKind::Windows && !base_name.to_ascii_lowercase().ends_with(".exe") {
        format!("{base_name}.exe")
    } else {
        base_name.to_owned()
    }
}

/// Compute ordered worker search directories for a daemon running at `exe_path`.
///
/// Always searches the executable's own directory and any prefix-relative `<prefix>/libexec`
/// directory when launched from a `.../bin/<exe>` layout. Canonical system `libexec` and
/// `self`-authority slot directories are added only when `exe_path` itself sits in a
/// canonical system install or slot directory, keeping non-system test prefixes isolated.
pub fn worker_search_dirs(
    exe_path: &Path,
    layout: &InstallLayout,
    authority: UpdateAuthorityKind,
    active_slot: Option<&str>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let Some(exe_dir) = exe_path.parent() else {
        return dirs;
    };
    push_unique_dir(&mut dirs, exe_dir.to_path_buf());

    let is_system = layout.is_system_or_slot_exe_dir(exe_dir);
    if is_system
        && authority == UpdateAuthorityKind::SelfManaged
        && let Some(slot) = active_slot
    {
        for slot_dir in active_slot_search_dirs(layout, slot) {
            push_unique_dir(&mut dirs, slot_dir);
        }
    }

    if is_prefix_bin_dir(layout.platform, exe_dir)
        && let Some(prefix) = exe_dir.parent()
    {
        match layout.platform {
            PlatformKind::Linux | PlatformKind::Windows => {
                push_unique_dir(&mut dirs, prefix.join("libexec").join(&layout.namespace));
            }
            PlatformKind::MacOs => {
                push_unique_dir(&mut dirs, prefix.join("libexec"));
                push_unique_dir(&mut dirs, prefix.join("libexec").join(&layout.namespace));
            }
        }
    }

    if is_system {
        push_unique_dir(&mut dirs, layout.libexec_dir.clone());
    }

    dirs
}

/// Read `update_authority` from the first present `install.toml` path, else platform default.
pub fn resolve_update_authority(
    layout: &InstallLayout,
    state_dir: Option<&Path>,
) -> UpdateAuthorityKind {
    resolve_update_authority_for(layout, None, None, state_dir)
}

/// Read `update_authority` across state directory, optional user data directory, canonical install
/// config paths, and package prefix `etc`/`share` metadata adjacent to `exe_path`. A trusted
/// package descriptor outranks every setting; an unreadable descriptor fails closed to `managed`.
pub fn resolve_update_authority_for(
    layout: &InstallLayout,
    user_data_dir: Option<&Path>,
    exe_path: Option<&Path>,
    state_dir: Option<&Path>,
) -> UpdateAuthorityKind {
    let descriptor = exe_path.map_or(DescriptorState::Absent, read_descriptor_beside);
    resolve_update_authority_with_descriptor(
        layout,
        user_data_dir,
        exe_path,
        state_dir,
        descriptor,
        false,
    )
}

/// Like [`resolve_update_authority_for`], reusing a descriptor read once by the caller and only
/// letting a present descriptor override config paths when `trust_descriptor` is true.
pub fn resolve_update_authority_with_descriptor(
    layout: &InstallLayout,
    user_data_dir: Option<&Path>,
    exe_path: Option<&Path>,
    state_dir: Option<&Path>,
    descriptor: DescriptorState,
    trust_descriptor: bool,
) -> UpdateAuthorityKind {
    if descriptor == DescriptorState::Invalid {
        return UpdateAuthorityKind::Managed;
    }
    if trust_descriptor && let Some(declared) = descriptor.descriptor() {
        return declared.update_authority;
    }
    let mut candidates = Vec::new();
    if let Some(dir) = state_dir {
        push_unique_dir(&mut candidates, dir.join("install.toml"));
    }
    if let Some(dir) = user_data_dir {
        push_unique_dir(&mut candidates, dir.join("install.toml"));
    }
    for path in &layout.install_config_paths {
        push_unique_dir(&mut candidates, path.clone());
    }
    if let Some(exe) = exe_path {
        for path in prefix_install_config_paths(exe, &layout.namespace) {
            push_unique_dir(&mut candidates, path);
        }
    }

    for path in candidates {
        if let Some(raw) = read_bounded_regular_file(&path, MAX_INSTALL_META_BYTES)
            && let Some(authority) = parse_update_authority_toml(&raw)
        {
            return authority;
        }
    }
    UpdateAuthorityKind::default_for(layout.platform)
}

/// Return prefix-relative `install.toml` candidates (`etc/<ns>/install.toml`, `share/<ns>/install.toml`)
/// for an executable living under `<prefix>/bin/`.
pub fn prefix_install_config_paths(exe_path: &Path, namespace: &str) -> Vec<PathBuf> {
    #[cfg(unix)]
    let roots = {
        let mut list = vec![exe_path.to_path_buf()];
        if let Ok(resolved) = fs::canonicalize(exe_path)
            && resolved != exe_path
        {
            list.push(resolved);
        }
        list
    };
    #[cfg(not(unix))]
    let roots = [exe_path.to_path_buf()];
    let mut out = Vec::new();
    for root_exe in roots {
        let Some(exe_dir) = root_exe.parent() else {
            continue;
        };
        if exe_dir.file_name() == Some(OsStr::new("bin"))
            && let Some(prefix) = exe_dir.parent()
        {
            push_unique_dir(
                &mut out,
                prefix.join("etc").join(namespace).join("install.toml"),
            );
            push_unique_dir(
                &mut out,
                prefix.join("share").join(namespace).join("install.toml"),
            );
        }
    }
    out
}

/// Resolve the active slot token (`a`/`slot_a` or `b`/`slot_b`) under `slots_dir`.
pub fn resolve_active_slot(slots_dir: &Path) -> Option<String> {
    let current_path = slots_dir.join("current");
    if let Ok(meta) = fs::symlink_metadata(&current_path) {
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(&current_path)
                && is_confined_slot_target(&target, slots_dir)
                && let Some(name) = target.file_name().and_then(|s| s.to_str())
                && let Some((short_name, _)) = normalize_slot_pair(name)
            {
                return Some(short_name.to_owned());
            }
            return None;
        }
        if meta.is_file()
            && meta.len() <= MAX_SLOT_POINTER_BYTES
            && let Some(raw) = read_bounded_regular_file(&current_path, MAX_SLOT_POINTER_BYTES)
            && let Some((short_name, _)) = normalize_slot_pair(&raw)
        {
            return Some(short_name.to_owned());
        }
        return None;
    }

    let journal_path = slots_dir.join("slots.journal.json");
    let raw = read_bounded_regular_file(&journal_path, MAX_INSTALL_META_BYTES)?;
    parse_active_slot_from_journal_json(&raw)
}

/// Parse `update_authority` from an `install.toml` document.
pub fn parse_update_authority_toml(raw: &str) -> Option<UpdateAuthorityKind> {
    let mut section = "";
    for raw_line in raw.lines() {
        let trimmed = strip_toml_comment(raw_line).trim();
        if let Some(name) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = name.trim();
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };
        if matches!(section, "" | "install" | "updates")
            && matches!(key.trim(), "update_authority" | "authority")
        {
            let scalar = unquote_toml_scalar(value);
            if let Some(auth) = UpdateAuthorityKind::parse(&scalar) {
                return Some(auth);
            }
        }
    }
    None
}

/// Normalize a slot identifier into `(short, long)` static directory names.
pub fn normalize_slot_pair(raw: &str) -> Option<(&'static str, &'static str)> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "a" | "slot_a" | "slota" => Some(("a", "slot_a")),
        "b" | "slot_b" | "slotb" => Some(("b", "slot_b")),
        _ => None,
    }
}

fn active_slot_search_dirs(layout: &InstallLayout, raw_slot: &str) -> Vec<PathBuf> {
    let Some((short_name, long_name)) = normalize_slot_pair(raw_slot) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for slot_name in [long_name, short_name] {
        let base = layout.slots_dir.join(slot_name);
        out.push(base.join("bin"));
        if layout.platform == PlatformKind::MacOs {
            out.push(base.join("libexec"));
        }
        out.push(base.join("libexec").join(&layout.namespace));
        out.push(base);
    }
    out
}

fn push_unique_dir(dirs: &mut Vec<PathBuf>, dir: PathBuf) {
    if !dirs.contains(&dir) {
        dirs.push(dir);
    }
}

fn is_confined_slot_target(target: &Path, slots_dir: &Path) -> bool {
    if target
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    if target.is_absolute() {
        return target.parent() == Some(slots_dir);
    }
    target.components().count() == 1
}

pub(crate) fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

pub(crate) fn open_nofollow_read(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

pub(crate) fn read_bounded_regular_file_checked(
    path: &Path,
    max_bytes: u64,
) -> Result<String, BoundedReadError> {
    let file = match open_nofollow_read(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(BoundedReadError::NotFound);
        }
        Err(_) => return Err(BoundedReadError::Invalid),
    };
    let meta = file.metadata().map_err(|_| BoundedReadError::Invalid)?;
    if is_reparse_or_symlink(&meta) || !meta.is_file() || meta.len() > max_bytes {
        return Err(BoundedReadError::Invalid);
    }
    let limit = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|_| BoundedReadError::Invalid)?;
    if u64::try_from(buf.len()).map_or(true, |len| len > max_bytes) {
        return Err(BoundedReadError::Invalid);
    }
    String::from_utf8(buf).map_err(|_| BoundedReadError::Invalid)
}

pub(crate) fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Option<String> {
    read_bounded_regular_file_checked(path, max_bytes).ok()
}

fn parse_active_slot_from_journal_json(raw: &str) -> Option<String> {
    let tail = raw.split("\"active\"").nth(1).unwrap_or(raw);
    let after_key = tail.split("\"slot\"").nth(1)?;
    let after_colon = after_key.trim_start().strip_prefix(':')?;
    let after_quote = after_colon.trim_start().strip_prefix('"')?;
    let (slot_raw, _) = after_quote.split_once('"')?;
    normalize_slot_pair(slot_raw).map(|(short_name, _)| short_name.to_owned())
}

pub(crate) fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut quote_char = '\0';
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' && quote_char == '"' {
                escaped = true;
                continue;
            }
            if ch == quote_char {
                in_quotes = false;
            }
        } else if ch == '"' || ch == '\'' {
            in_quotes = true;
            quote_char = ch;
        } else if ch == '#' {
            return line.get(..idx).unwrap_or("");
        }
    }
    line
}

pub(crate) fn unquote_toml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.to_owned();
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return inner.to_owned();
    }
    trimmed.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_names() -> BrandInstallNames {
        BrandInstallNames {
            namespace: "grdr".to_owned(),
            windows_program_dir: "Guardrails ADR".to_owned(),
            windows_data_dir: "Guardrails".to_owned(),
        }
    }

    #[test]
    fn embedded_brand_names_resolve_canonical_linux_layout() {
        let names = load_brand_install_names().expect("embedded brand names");
        let layout = install_layout_for(PlatformKind::Linux, &names);
        assert_eq!(
            layout.libexec_dir,
            PathBuf::from("/usr/libexec").join("grdr")
        );
        assert!(layout.system_bin_dirs.contains(&PathBuf::from("/usr/bin")));
        assert_eq!(
            layout.slots_dir,
            PathBuf::from("/opt").join("grdr").join("slots")
        );
    }

    #[test]
    fn linux_prefix_layout_adds_prefix_libexec_without_host_leakage() {
        let names = test_names();
        let layout = install_layout_for(PlatformKind::Linux, &names);
        let prefix = PathBuf::from("/tmp/stage-prefix");
        let bin_dir = prefix.join("bin");
        let exe = bin_dir.join("grdr-daemon");
        let dirs = worker_search_dirs(&exe, &layout, UpdateAuthorityKind::Managed, None);
        assert_eq!(dirs, vec![bin_dir, prefix.join("libexec").join("grdr")]);
    }

    #[test]
    fn linux_system_bin_includes_canonical_libexec() {
        let names = test_names();
        let layout = install_layout_for(PlatformKind::Linux, &names);
        let opt_bin = PathBuf::from("/opt").join("grdr").join("bin");
        for bin_dir in [
            PathBuf::from("/usr/bin"),
            PathBuf::from("/usr/local/bin"),
            opt_bin,
        ] {
            let exe = bin_dir.join("grdr-daemon");
            let dirs =
                worker_search_dirs(&exe, &layout, UpdateAuthorityKind::Managed, Some("slot_a"));
            assert_eq!(
                dirs.last(),
                Some(&PathBuf::from("/usr/libexec").join("grdr")),
                "{exe:?}"
            );
            let slots_prefix = PathBuf::from("/opt").join("grdr").join("slots");
            assert!(!dirs.iter().any(|d| d.starts_with(&slots_prefix)));
        }
    }

    #[test]
    fn self_authority_prefers_active_slot_over_system_libexec() {
        let names = test_names();
        let layout = install_layout_for(PlatformKind::Linux, &names);
        let exe = PathBuf::from("/usr/bin").join("grdr-daemon");
        let dirs = worker_search_dirs(
            &exe,
            &layout,
            UpdateAuthorityKind::SelfManaged,
            Some("slot_b"),
        );
        let expected_slot_libexec = PathBuf::from("/opt")
            .join("grdr")
            .join("slots")
            .join("slot_b")
            .join("libexec")
            .join("grdr");
        let slot_idx = dirs
            .iter()
            .position(|d| d == &expected_slot_libexec)
            .expect("active slot libexec");
        let sys_libexec_idx = dirs
            .iter()
            .position(|d| d == &PathBuf::from("/usr/libexec").join("grdr"))
            .expect("system libexec");
        assert!(slot_idx < sys_libexec_idx);
    }

    #[test]
    fn macos_and_windows_layouts_cover_libexec_and_slots() {
        let names = test_names();
        let mac = install_layout_for(PlatformKind::MacOs, &names);
        assert_eq!(
            mac.libexec_dir,
            PathBuf::from("/Library/Application Support")
                .join("grdr")
                .join("libexec")
        );
        assert_eq!(
            mac.slots_dir,
            PathBuf::from("/Library/Application Support")
                .join("grdr")
                .join("slots")
        );

        let win = install_layout_for(PlatformKind::Windows, &names);
        let expected_win_dir = PathBuf::from(r"C:\Program Files").join("Guardrails ADR");
        assert_eq!(win.libexec_dir, expected_win_dir);
        assert_eq!(win.slots_dir, expected_win_dir.join("slots"));
        #[cfg(windows)]
        {
            assert_eq!(
                win.libexec_dir,
                Path::new(r"C:\Program Files\Guardrails ADR")
            );
            assert_eq!(
                win.slots_dir,
                Path::new(r"C:\Program Files\Guardrails ADR\slots")
            );
        }
        assert_eq!(
            worker_binary_filename("grdr-engine", PlatformKind::Windows),
            "grdr-engine.exe"
        );
        assert_eq!(
            worker_binary_filename("grdr-engine", PlatformKind::Linux),
            "grdr-engine"
        );
    }

    #[test]
    fn traversal_slot_names_produce_no_slot_search_dirs() {
        let names = test_names();
        let layout = install_layout_for(PlatformKind::Linux, &names);
        let dirs = worker_search_dirs(
            Path::new("/usr/bin/grdr-daemon"),
            &layout,
            UpdateAuthorityKind::SelfManaged,
            Some("../evil"),
        );
        assert!(!dirs.iter().any(|d| d.to_string_lossy().contains("evil")));
        assert!(!dirs.iter().any(|d| d.starts_with("/opt/grdr/slots")));
    }

    #[test]
    fn parse_authority_and_slot_journal_metadata() {
        let toml = "[install]\nprofile = \"protected\"\nupdate_authority = \"self\" # comment\n";
        assert_eq!(
            parse_update_authority_toml(toml),
            Some(UpdateAuthorityKind::SelfManaged)
        );
        let json = r#"{"schema":1,"active":{"slot":"slot_b","generation":4}}"#;
        assert_eq!(
            parse_active_slot_from_journal_json(json).as_deref(),
            Some("b")
        );
    }

    #[test]
    fn resolve_update_authority_for_honors_prefix_and_user_data_override() {
        let base = std::env::temp_dir().join(format!("grdr-layout-auth-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let prefix = base.join("opt").join("grdr");
        let bin_dir = prefix.join("bin");
        let share_dir = prefix.join("share").join("grdr");
        let user_data = base
            .join("Library")
            .join("Application Support")
            .join("grdr");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        fs::create_dir_all(&share_dir).expect("share dir");
        fs::create_dir_all(&user_data).expect("user data dir");

        let exe = bin_dir.join("grdr-daemon");
        fs::write(&exe, b"bin").expect("exe");
        fs::write(
            share_dir.join("install.toml"),
            "profile = \"user\"\nupdate_authority = \"managed\"\n",
        )
        .expect("share install.toml");

        let layout = InstallLayout {
            platform: PlatformKind::MacOs,
            namespace: "grdr".to_owned(),
            system_bin_dirs: Vec::new(),
            libexec_dir: base.join("missing-libexec"),
            slots_dir: base.join("missing-slots"),
            install_config_paths: Vec::new(),
        };
        assert_eq!(
            resolve_update_authority_for(&layout, Some(&user_data), Some(&exe), None),
            UpdateAuthorityKind::Managed
        );

        fs::write(
            user_data.join("install.toml"),
            "update_authority = \"image\"\n",
        )
        .expect("user install.toml");
        assert_eq!(
            resolve_update_authority_for(&layout, Some(&user_data), Some(&exe), None),
            UpdateAuthorityKind::Image
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn unix_exe_dirs_distinguish_install_and_build_layouts() {
        let linux = install_layout_for(PlatformKind::Linux, &test_names());
        assert!(linux.is_installed_exe_dir(Path::new("/usr/bin")));
        assert!(linux.is_installed_exe_dir(Path::new("/opt/grdr/slots/slot_a")));
        assert!(linux.is_installed_exe_dir(Path::new("/home/ada/.local/share/grdr/bin")));
        assert!(linux.is_installed_exe_dir(Path::new("/tmp/prefix/bin")));
        assert!(!linux.is_installed_exe_dir(Path::new("/repo/target/debug")));
        assert!(!linux.is_installed_exe_dir(Path::new("/repo/target/release")));
        assert!(!linux.is_installed_exe_dir(Path::new("/repo/target/debug/deps")));
    }

    #[cfg(unix)]
    #[test]
    fn fifo_descriptor_and_host_refusal_fail_closed_without_blocking() {
        use crate::host_refusal::{HOST_REFUSAL_FILENAME, read_host_refusal};
        use crate::install_descriptor::DESCRIPTOR_FILENAME;

        let dir = std::env::temp_dir().join(format!("grdr-layout-fifo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("fifo scratch dir");

        let descriptor_fifo = dir.join(DESCRIPTOR_FILENAME);
        let refusal_fifo = dir.join(HOST_REFUSAL_FILENAME);
        let created = std::process::Command::new("mkfifo")
            .arg(&descriptor_fifo)
            .arg(&refusal_fifo)
            .status()
            .is_ok_and(|s| s.success());
        if created {
            assert_eq!(
                read_descriptor_beside(&dir.join("grdr-daemon")),
                DescriptorState::Invalid
            );
            assert_eq!(read_host_refusal(&dir), None);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_exe_dirs_distinguish_install_and_build_layouts() {
        let win = install_layout_for(PlatformKind::Windows, &test_names());
        assert!(win.is_installed_exe_dir(Path::new(r"C:\Program Files\Guardrails ADR")));
        assert!(win.is_installed_exe_dir(Path::new(r"C:\Users\ada\AppData\Local\grdr\bin")));
        assert!(!win.is_installed_exe_dir(Path::new(r"E:\guardrails-build\debug")));
    }
}
