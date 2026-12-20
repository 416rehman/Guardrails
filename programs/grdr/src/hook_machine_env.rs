// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::{ErrorKind, Read as _};
use std::path::{Component, Path, PathBuf};

use grdr_agents::ManagedHookOs;
use grdr_agents::catalogue::AgentManifest;
#[cfg(any(windows, target_os = "macos"))]
use grdr_agents::catalogue::ManagedHookFormat;
use grdr_core::policy::essentials_pack;
use grdr_model::{KillSwitchState, PolicyPack};
use grdr_peer_os::PeerError;
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
    verify_open_dir_trust, verify_open_file_trust,
};
use grdr_store_local::{PersistedDaemonSnapshot, SNAPSHOT_SCHEMA_VERSION};

const MAX_SNAPSHOT_BYTES: u64 = 16 * 1024 * 1024;
#[cfg(target_os = "macos")]
const MAX_PLIST_BYTES: u64 = 1024 * 1024;
const SNAPSHOT_STORE_DIR: &str = "snapshot-store";
const SNAPSHOT_FILE_NAME: &str = "state.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManagedDirKind {
    PrivateState,
    SharedManagedConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeviceManagementOwnership {
    NotManaged,
    #[cfg(any(windows, target_os = "macos"))]
    ManagedWithHook,
    #[cfg(any(windows, target_os = "macos", test))]
    AwaitingOwner,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DirPrepareError {
    UntrustedAncestor { path: PathBuf, detail: String },
    Failed(String),
}

pub(crate) fn admin_path_for_os(manifest: &AgentManifest, os: ManagedHookOs) -> Option<&str> {
    let paths = &manifest.routes.admin_config_paths;
    match os {
        ManagedHookOs::Linux => paths.linux.as_deref(),
        ManagedHookOs::Macos => paths.macos.as_deref(),
        ManagedHookOs::Windows => paths.windows.as_deref(),
    }
}

pub(crate) fn load_active_machine_policy(
    primary_data_dir: &Path,
    fallback_data_dir: Option<&Path>,
    protected: bool,
) -> Result<(Vec<PolicyPack>, KillSwitchState), String> {
    let candidates: Vec<&Path> = std::iter::once(primary_data_dir)
        .chain(fallback_data_dir)
        .collect();
    for data_dir in candidates {
        let store_dir = data_dir.join(SNAPSHOT_STORE_DIR);
        let state_file = store_dir.join(SNAPSHOT_FILE_NAME);
        match std::fs::symlink_metadata(&state_file) {
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(format!(
                    "GRDR-CLI-0005: cannot inspect daemon policy snapshot: {err}"
                ));
            }
            Ok(_) => {
                return read_verified_snapshot(&store_dir, &state_file, protected);
            }
        }
    }
    Ok((vec![essentials_pack()], KillSwitchState::Inactive))
}

fn cli_err(err: impl std::fmt::Display) -> String {
    format!("GRDR-CLI-0005: {err}")
}

fn read_verified_snapshot(
    store_dir: &Path,
    state_file: &Path,
    protected: bool,
) -> Result<(Vec<PolicyPack>, KillSwitchState), String> {
    check_no_ancestor_symlinks(state_file).map_err(cli_err)?;
    let dir_handle = open_nofollow_dir(store_dir).map_err(cli_err)?;
    verify_open_dir_trust(&dir_handle, store_dir, protected)
        .map_err(|err| format!("GRDR-CLI-0005: untrusted policy snapshot directory: {err}"))?;
    let file_handle =
        open_nofollow_file(state_file, OpenNofollowAccess::ReadOnly, 0o600).map_err(cli_err)?;
    verify_open_file_trust(&file_handle, protected)
        .map_err(|err| format!("GRDR-CLI-0005: untrusted policy snapshot file: {err}"))?;

    let mut raw = Vec::new();
    let cap = MAX_SNAPSHOT_BYTES.saturating_add(1);
    file_handle
        .take(cap)
        .read_to_end(&mut raw)
        .map_err(|err| format!("GRDR-CLI-0005: cannot read daemon policy snapshot: {err}"))?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_SNAPSHOT_BYTES {
        return Err("GRDR-CLI-0005: daemon policy snapshot exceeds maximum size".to_owned());
    }
    let snapshot: PersistedDaemonSnapshot = serde_json::from_slice(&raw)
        .map_err(|err| format!("GRDR-CLI-0005: corrupt daemon policy snapshot: {err}"))?;
    if snapshot.schema_version == 0 || snapshot.schema_version > SNAPSHOT_SCHEMA_VERSION {
        return Err(format!(
            "GRDR-CLI-0005: unsupported daemon policy snapshot schema version {}",
            snapshot.schema_version
        ));
    }
    let packs = if snapshot.packs.is_empty() {
        vec![essentials_pack()]
    } else {
        snapshot.packs
    };
    Ok((packs, snapshot.kill_switch))
}

pub(crate) fn probe_device_management(
    manifest: &AgentManifest,
    executable: &str,
) -> Result<DeviceManagementOwnership, String> {
    #[cfg(windows)]
    {
        probe_windows_mdm(manifest, executable)
    }
    #[cfg(target_os = "macos")]
    {
        probe_macos_mdm(manifest, executable)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (manifest, executable);
        Ok(DeviceManagementOwnership::NotManaged)
    }
}

#[cfg(windows)]
fn probe_windows_mdm(
    manifest: &AgentManifest,
    executable: &str,
) -> Result<DeviceManagementOwnership, String> {
    let value_name = match manifest.hook.managed_format {
        Some(ManagedHookFormat::PolicyJson) => "Settings",
        Some(ManagedHookFormat::PolicyDropIn) => "Policy",
        _ => return Ok(DeviceManagementOwnership::NotManaged),
    };
    let Some(subkey) = manifest.hook.mdm_ids.registry_subkey.as_deref() else {
        return Ok(DeviceManagementOwnership::NotManaged);
    };
    let Some(raw) =
        grdr_peer_os::read_windows_machine_policy_value(subkey, value_name).map_err(cli_err)?
    else {
        return Ok(DeviceManagementOwnership::NotManaged);
    };
    Ok(if policy_text_contains_hook(&raw, executable) {
        DeviceManagementOwnership::ManagedWithHook
    } else {
        DeviceManagementOwnership::AwaitingOwner
    })
}

#[cfg(target_os = "macos")]
fn probe_macos_mdm(
    manifest: &AgentManifest,
    executable: &str,
) -> Result<DeviceManagementOwnership, String> {
    if !matches!(
        manifest.hook.managed_format,
        Some(ManagedHookFormat::PolicyJson | ManagedHookFormat::RequirementsToml)
    ) {
        return Ok(DeviceManagementOwnership::NotManaged);
    }
    let Some(domain) = manifest.hook.mdm_ids.plist_domain.as_deref() else {
        return Ok(DeviceManagementOwnership::NotManaged);
    };
    let path = Path::new("/Library/Managed Preferences").join(format!("{domain}.plist"));
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok(DeviceManagementOwnership::NotManaged);
        }
        Err(error) => return Err(cli_err(format!("cannot check device management: {error}"))),
        Ok(_) => {}
    }
    check_no_ancestor_symlinks(&path).map_err(cli_err)?;
    let file = open_nofollow_file(&path, OpenNofollowAccess::ReadOnly, 0o644).map_err(cli_err)?;
    verify_open_file_trust(&file, true).map_err(cli_err)?;
    let mut raw = Vec::new();
    file.take(MAX_PLIST_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(cli_err)?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_PLIST_BYTES {
        return Err(cli_err("managed preferences file exceeds maximum size"));
    }
    Ok(
        if !raw.is_empty() && plist_bytes_contain_hook(&raw, executable) {
            DeviceManagementOwnership::ManagedWithHook
        } else {
            DeviceManagementOwnership::AwaitingOwner
        },
    )
}

#[cfg(any(windows, target_os = "macos"))]
fn policy_text_contains_hook(raw: &str, executable: &str) -> bool {
    raw.contains(executable)
        || raw.contains(&executable.replace('\\', "\\\\"))
        || raw.contains("grdr-hook")
}

#[cfg(target_os = "macos")]
fn plist_bytes_contain_hook(raw: &[u8], executable: &str) -> bool {
    if let Ok(text) = std::str::from_utf8(raw) {
        if policy_text_contains_hook(text, executable) {
            return true;
        }
        if let Some(decoded) = extract_base64_requirements_toml(text)
            && policy_text_contains_hook(&decoded, executable)
        {
            return true;
        }
    }
    let needle = b"grdr-hook";
    let exe_bytes = executable.as_bytes();
    let has_needle = raw.windows(needle.len()).any(|w| w == needle);
    let has_exe = !exe_bytes.is_empty() && raw.windows(exe_bytes.len()).any(|w| w == exe_bytes);
    has_needle || has_exe
}

#[cfg(target_os = "macos")]
fn extract_base64_requirements_toml(xml: &str) -> Option<String> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    let key_marker = "<key>requirements_toml_base64</key>";
    let after_key = xml.split_once(key_marker)?.1;
    let after_open = after_key.split_once("<string>")?.1;
    let b64 = after_open.split_once("</string>")?.0.trim();
    let decoded = STANDARD.decode(b64).ok()?;
    String::from_utf8(decoded).ok()
}

pub(crate) fn prepare_directory(
    path: &Path,
    kind: ManagedDirKind,
    protected: bool,
    scoped_root: Option<&Path>,
) -> Result<(), DirPrepareError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(DirPrepareError::Failed(
            "GRDR-CLI-0005: invalid absolute managed directory".into(),
        ));
    }
    let mut ancestors: Vec<_> = path.ancestors().collect();
    ancestors.reverse();
    #[cfg(windows)]
    let program_data = if scoped_root.is_none() {
        Some(windows_machine_folder("ProgramData").map_err(DirPrepareError::Failed)?)
    } else {
        None
    };

    for directory in ancestors.into_iter().filter(|dir| dir.parent().is_some()) {
        if let Some(root) = scoped_root
            && !directory.starts_with(root)
        {
            continue;
        }
        #[cfg(windows)]
        if program_data.as_deref() == Some(directory) {
            let handle =
                open_nofollow_dir(directory).map_err(|err| classify_dir_error(directory, err))?;
            grdr_peer_os::fs_open::verify_windows_program_data_dir(&handle)
                .map_err(|err| classify_dir_error(directory, err))?;
            continue;
        }
        let step_kind = if kind == ManagedDirKind::PrivateState
            && (directory == path || scoped_root.is_none())
        {
            ManagedDirKind::PrivateState
        } else {
            ManagedDirKind::SharedManagedConfig
        };
        let created = create_managed_dir_step(directory, step_kind, protected)?;
        let handle =
            open_nofollow_dir(directory).map_err(|err| classify_dir_error(directory, err))?;
        #[cfg(unix)]
        if created {
            let mode = match step_kind {
                ManagedDirKind::PrivateState => 0o700,
                ManagedDirKind::SharedManagedConfig => 0o755,
            };
            grdr_peer_os::fs_open::restrict_dir_mode_value(&handle, mode)
                .map_err(|err| DirPrepareError::Failed(cli_err(err)))?;
        }
        #[cfg(not(unix))]
        let _ = created;
        verify_open_dir_trust(&handle, directory, protected)
            .map_err(|err| classify_dir_error(directory, err))?;
    }
    Ok(())
}

fn create_managed_dir_step(
    directory: &Path,
    kind: ManagedDirKind,
    protected: bool,
) -> Result<bool, DirPrepareError> {
    #[cfg(windows)]
    let create = grdr_peer_os::fs_open::create_windows_managed_directory(
        directory,
        match kind {
            ManagedDirKind::PrivateState => {
                grdr_peer_os::fs_open::WindowsManagedDirAccess::PrivateState
            }
            ManagedDirKind::SharedManagedConfig => {
                grdr_peer_os::fs_open::WindowsManagedDirAccess::SharedReadOnly
            }
        },
        protected,
    );
    #[cfg(not(windows))]
    let create = {
        let _ = (kind, protected);
        std::fs::create_dir(directory)
    };
    match create {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(DirPrepareError::Failed(format!(
            "GRDR-CLI-0005: cannot create managed directory: {error}"
        ))),
    }
}

fn classify_dir_error(path: &Path, err: PeerError) -> DirPrepareError {
    match err {
        PeerError::PathForeign | PeerError::PathUnsafe(_) => DirPrepareError::UntrustedAncestor {
            path: path.to_path_buf(),
            detail: err.to_string(),
        },
        other => DirPrepareError::Failed(cli_err(other)),
    }
}

#[cfg(unix)]
pub(crate) fn is_elevated() -> bool {
    grdr_peer_os::unix_peer::current_effective_ids().is_some_and(|(uid, _)| uid == 0)
}

#[cfg(windows)]
pub(crate) fn is_elevated() -> bool {
    grdr_peer_os::windows_pid_is_elevated_admin(std::process::id()).unwrap_or(false)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn is_elevated() -> bool {
    false
}

#[cfg(windows)]
pub(crate) fn windows_machine_folder(name: &str) -> Result<PathBuf, String> {
    let system = grdr_peer_os::windows_system_directory().map_err(|err| err.to_string())?;
    let root = Path::new(&system)
        .ancestors()
        .find(|dir| dir.parent().is_none())
        .ok_or("GRDR-CLI-0001: cannot determine the Windows system volume")?;
    Ok(root.join(name))
}

pub(crate) fn resolve_managed_path(
    catalogued: &str,
    os: ManagedHookOs,
    scoped_root: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(root) = scoped_root {
        return map_catalogued_path_under_root(catalogued, os, root);
    }
    #[cfg(windows)]
    {
        let _ = os;
        let (folder, relative) = catalogued
            .split_once('\\')
            .ok_or("GRDR-CLI-0001: invalid managed settings path")?;
        let folder = match folder {
            "%ProgramFiles%" => "Program Files",
            "%ProgramData%" => "ProgramData",
            _ => return Err("GRDR-CLI-0001: invalid managed settings root".into()),
        };
        let relative = Path::new(relative);
        if relative
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
        {
            return Err("GRDR-CLI-0001: invalid managed settings path".into());
        }
        Ok(windows_machine_folder(folder)?.join(relative))
    }
    #[cfg(not(windows))]
    {
        let _ = os;
        let path = Path::new(catalogued);
        if !path.is_absolute() {
            return Err("GRDR-CLI-0001: invalid managed settings path".into());
        }
        if cfg!(target_os = "macos") && path.starts_with("/etc") {
            return Ok(
                Path::new("/private").join(path.strip_prefix("/").map_err(|e| e.to_string())?)
            );
        }
        Ok(path.to_path_buf())
    }
}

fn map_catalogued_path_under_root(
    catalogued: &str,
    os: ManagedHookOs,
    root: &Path,
) -> Result<PathBuf, String> {
    let mut out = root.to_path_buf();
    match os {
        ManagedHookOs::Windows => {
            let (folder, relative) = catalogued
                .split_once('\\')
                .ok_or("GRDR-CLI-0001: invalid managed settings path")?;
            let mapped = match folder {
                "%ProgramFiles%" => "ProgramFiles",
                "%ProgramData%" => "ProgramData",
                _ => return Err("GRDR-CLI-0001: invalid managed settings root".into()),
            };
            out.push(mapped);
            for segment in relative.split('\\') {
                if segment.is_empty() || matches!(segment, "." | "..") {
                    return Err("GRDR-CLI-0001: invalid managed settings path".into());
                }
                out.push(segment);
            }
        }
        ManagedHookOs::Linux | ManagedHookOs::Macos => {
            let Some(rest) = catalogued.strip_prefix('/') else {
                return Err("GRDR-CLI-0001: invalid managed settings path".into());
            };
            for segment in rest.split('/') {
                if segment.is_empty() || matches!(segment, "." | "..") {
                    return Err("GRDR-CLI-0001: invalid managed settings path".into());
                }
                out.push(segment);
            }
        }
    }
    Ok(out)
}

pub(crate) fn packaged_data_and_journal_dirs() -> Result<(PathBuf, Option<PathBuf>, PathBuf), String>
{
    let paths = crate::brand::brand_paths()?;
    #[cfg(target_os = "linux")]
    {
        let primary_data = PathBuf::from(format!("/var/lib/{}", paths.namespace));
        let legacy_data = paths
            .linux_protected_dirs
            .as_slice()
            .last()
            .and_then(|state| state.parent().map(Path::to_path_buf))
            .filter(|dir| dir != &primary_data);
        let journal = primary_data.join("state").join("managed-hooks");
        Ok((primary_data, legacy_data, journal))
    }
    #[cfg(target_os = "macos")]
    {
        let primary_data = paths
            .macos_protected_dirs
            .as_slice()
            .first()
            .cloned()
            .ok_or("GRDR-CLI-0001: cannot locate the protected state directory")?;
        let journal = primary_data.join("state").join("managed-hooks");
        Ok((primary_data, None, journal))
    }
    #[cfg(windows)]
    {
        let root = windows_machine_folder("ProgramData")?.join(paths.windows_data_dir);
        let primary_data = root.join("data");
        let journal = primary_data.join("state").join("managed-hooks");
        Ok((primary_data, Some(root), journal))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = paths;
        Err("GRDR-CLI-0005: machine hook installation is unavailable on this platform".into())
    }
}
