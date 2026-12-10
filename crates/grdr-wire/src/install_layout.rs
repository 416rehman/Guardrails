// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Canonical per-OS install, libexec, and slot binary layout table (`docs/design/24`, `11`).

use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use grdr_schema::{brand_data_dirs, load_embedded_brand_display};

use crate::endpoint::PlatformKind;

const WINDOWS_PROGRAM_FILES: &str = r"C:\Program Files";
const WINDOWS_PROGRAM_DATA: &str = r"C:\ProgramData";
const MAX_INSTALL_META_BYTES: u64 = 64 * 1024;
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
        self.is_system_or_slot_exe_dir(exe_dir) || is_prefix_bin_dir(exe_dir)
    }
}

fn is_prefix_bin_dir(exe_dir: &Path) -> bool {
    exe_dir.file_name() == Some(OsStr::new("bin")) && exe_dir.parent().is_some()
}

/// Load brand directory segments from the embedded `brand.toml`.
pub fn load_brand_install_names() -> Option<BrandInstallNames> {
    let display = load_embedded_brand_display().ok()?;
    let data = brand_data_dirs()?;
    Some(BrandInstallNames {
        namespace: data.namespace,
        windows_program_dir: display.windows_program_dir,
        windows_data_dir: data.windows_data_dir,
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

    if is_prefix_bin_dir(exe_dir)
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
    let mut candidates = Vec::new();
    if let Some(dir) = state_dir {
        candidates.push(dir.join("install.toml"));
    }
    candidates.extend(layout.install_config_paths.iter().cloned());

    for path in candidates {
        if let Some(raw) = read_bounded_regular_file(&path, MAX_INSTALL_META_BYTES)
            && let Some(authority) = parse_update_authority_toml(&raw)
        {
            return authority;
        }
    }
    UpdateAuthorityKind::default_for(layout.platform)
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

fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let limit = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf).ok()?;
    let cap = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    if buf.len() > cap {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn parse_active_slot_from_journal_json(raw: &str) -> Option<String> {
    let tail = raw.split("\"active\"").nth(1).unwrap_or(raw);
    let after_key = tail.split("\"slot\"").nth(1)?;
    let after_colon = after_key.trim_start().strip_prefix(':')?;
    let after_quote = after_colon.trim_start().strip_prefix('"')?;
    let (slot_raw, _) = after_quote.split_once('"')?;
    normalize_slot_pair(slot_raw).map(|(short_name, _)| short_name.to_owned())
}

fn strip_toml_comment(line: &str) -> &str {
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

fn unquote_toml_scalar(raw: &str) -> String {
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

    #[cfg(windows)]
    #[test]
    fn windows_exe_dirs_distinguish_install_and_build_layouts() {
        let win = install_layout_for(PlatformKind::Windows, &test_names());
        assert!(win.is_installed_exe_dir(Path::new(r"C:\Program Files\Guardrails ADR")));
        assert!(win.is_installed_exe_dir(Path::new(r"C:\Users\ada\AppData\Local\grdr\bin")));
        assert!(!win.is_installed_exe_dir(Path::new(r"E:\guardrails-build\debug")));
    }
}
