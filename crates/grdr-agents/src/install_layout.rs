// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Installer for agents that load a hook from a script instead of a JSON hooks file: one
//! executable per event, or one plugin module (`hook.install_layout` in the catalogue entry).
//! Guardrails only ever replaces a file it wrote itself; any other file in the way is refused.

use std::path::{Path, PathBuf};

use grdr_ports::{LocalFsPort, RegularEntryKind};

use crate::canary::HookHealthState;
use crate::catalogue::{AgentManifest, HookInstallLayout, embedded_hook_script};
use crate::install::{HookDryRunDiff, HookInstallReport, HookTargetKind, InstallOutcome};
use crate::install_entries::{
    MAX_CONFIG_BYTES, format_hook_command, hook_command_argv, safe_join_home, validate_hook_command,
};
use crate::install_journal::{PriorFile, read_journal_hook_command, write_journal_if_absent};

const COMMAND_PLACEHOLDER: &str = "{command}";
const ARGV_JSON_PLACEHOLDER: &str = "{argv_json}";
#[cfg(unix)]
const EXECUTABLE_MODE: u32 = 0o755;

/// How a file on disk compares with what the installer would write now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileState {
    Current,
    Missing,
    /// Written by Guardrails with another hook command or event binding.
    Stale,
    /// Not written by Guardrails.
    Foreign,
}

struct OwnedFile {
    path: PathBuf,
    content: String,
    executable: bool,
    /// Text that only a file written for this hook command holds.
    needle: String,
    state: FileState,
    existing: String,
}

/// Whether a script says where the hook command goes, so the catalogue refuses one that cannot.
pub(crate) fn script_places_command(text: &str) -> bool {
    text.contains(COMMAND_PLACEHOLDER) || text.contains(ARGV_JSON_PLACEHOLDER)
}

pub(crate) fn status_installed(
    manifest: &AgentManifest,
    home_dir: &Path,
    hook_command: &str,
    fs: &dyn LocalFsPort,
) -> Result<bool, String> {
    let files = plan_files(manifest, home_dir, hook_command, fs)?;
    Ok(!files.is_empty()
        && files
            .iter()
            .all(|file| matches!(file.state, FileState::Current | FileState::Stale)))
}

pub(crate) fn dry_run_diff(
    manifest: &AgentManifest,
    home_dir: &Path,
    hook_command: &str,
    fs: &dyn LocalFsPort,
) -> Result<HookDryRunDiff, String> {
    let files = refuse_foreign(plan_files(manifest, home_dir, hook_command, fs)?)?;
    let added_events = manifest
        .hook
        .events
        .iter()
        .zip(&files)
        .filter(|(_, file)| file.state != FileState::Current)
        .map(|(event, _)| event.clone())
        .collect::<Vec<_>>();
    Ok(HookDryRunDiff {
        agent: manifest.id.clone(),
        config_path: safe_join_home(home_dir, &manifest.hook.config_rel)?,
        before_content: render_files(&files, |file| file.existing.as_str()),
        after_content: render_files(&files, |file| file.content.as_str()),
        added_events,
        changed: files.iter().any(|file| file.state != FileState::Current),
        timeout_rounding: None,
    })
}

pub(crate) fn install(
    manifest: &AgentManifest,
    home_dir: &Path,
    state_dir: &Path,
    hook_command: &str,
    dry_run: bool,
    fs: &dyn LocalFsPort,
) -> Result<HookInstallReport, String> {
    validate_hook_command(hook_command)?;
    let files = refuse_foreign(plan_files(manifest, home_dir, hook_command, fs)?)?;
    let config_path = safe_join_home(home_dir, &manifest.hook.config_rel)?;
    let journal_path = HookTargetKind::from_manifest(manifest).journal_path(state_dir);
    let preview = render_files(&files, |file| file.content.as_str());
    let changed = files.iter().any(|file| file.state != FileState::Current);
    let outcome = match (changed, dry_run) {
        (false, _) => InstallOutcome::AlreadyInstalled,
        (true, true) => InstallOutcome::DryRunPreview,
        (true, false) => {
            write_files(&files, &journal_path, hook_command, fs)?;
            InstallOutcome::Applied
        }
    };
    let health = match outcome {
        InstallOutcome::Applied | InstallOutcome::AlreadyInstalled => HookHealthState::Configured,
        InstallOutcome::DryRunPreview | InstallOutcome::Unchanged => HookHealthState::NotConfigured,
    };
    Ok(HookInstallReport {
        agent: manifest.id.clone(),
        config_path,
        journal_path,
        outcome,
        health,
        preview_json: preview,
        timeout_rounding: None,
    })
}

pub(crate) fn uninstall(
    manifest: &AgentManifest,
    home_dir: &Path,
    state_dir: &Path,
    hook_command: Option<&str>,
    fs: &dyn LocalFsPort,
) -> Result<HookInstallReport, String> {
    let config_path = safe_join_home(home_dir, &manifest.hook.config_rel)?;
    let journal_path = HookTargetKind::from_manifest(manifest).journal_path(state_dir);
    let recorded = read_journal_hook_command(&journal_path, fs)?;
    let command = hook_command
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(recorded)
        .ok_or_else(|| {
            "GRDR-AGENTS-0001: uninstall requires hook_command when no backup journal records the installed command"
                .to_string()
        })?;
    validate_hook_command(&command)?;
    let mut removed = false;
    for file in plan_files(manifest, home_dir, &command, fs)? {
        if matches!(file.state, FileState::Current | FileState::Stale) {
            fs.remove_regular_file_nofollow(&file.path)?;
            removed = true;
        }
    }
    if fs.inspect_nofollow(&journal_path)? == RegularEntryKind::File {
        fs.remove_regular_file_nofollow(&journal_path)?;
    }
    Ok(HookInstallReport {
        agent: manifest.id.clone(),
        config_path,
        journal_path,
        outcome: if removed {
            InstallOutcome::Applied
        } else {
            InstallOutcome::Unchanged
        },
        health: HookHealthState::NotConfigured,
        preview_json: String::new(),
        timeout_rounding: None,
    })
}

fn plan_files(
    manifest: &AgentManifest,
    home_dir: &Path,
    hook_command: &str,
    fs: &dyn LocalFsPort,
) -> Result<Vec<OwnedFile>, String> {
    let location = safe_join_home(home_dir, &manifest.hook.config_rel)?;
    let script = manifest
        .hook
        .script
        .as_deref()
        .and_then(embedded_hook_script)
        .ok_or_else(|| {
            format!(
                "GRDR-AGENTS-0004: agent `{}` has no embedded hook script",
                manifest.id
            )
        })?;
    let mut files = Vec::new();
    match manifest.hook.install_layout {
        HookInstallLayout::PerEventExecutable => {
            for event in &manifest.hook.events {
                let command = format_hook_command(manifest, hook_command, event);
                files.push(blank(
                    location.join(event),
                    script.replace(COMMAND_PLACEHOLDER, &command),
                    true,
                    hook_command.to_owned(),
                ));
            }
        }
        HookInstallLayout::PluginModule => {
            let event =
                manifest.hook.events.first().ok_or_else(|| {
                    format!("GRDR-AGENTS-0001: `{}` registers no event", manifest.id)
                })?;
            let argv = hook_command_argv(manifest, hook_command, event);
            let argv_json = serde_json::to_string(&argv)
                .map_err(|e| format!("failed encoding hook command: {e}"))?;
            files.push(blank(
                location,
                script.replace(ARGV_JSON_PLACEHOLDER, &argv_json),
                false,
                json_string_body(hook_command)?,
            ));
        }
        HookInstallLayout::JsonFile => {
            return Err(format!(
                "GRDR-AGENTS-0001: `{}` installs a JSON hooks file, not a script",
                manifest.id
            ));
        }
    }
    for file in &mut files {
        (file.state, file.existing) = inspect(file, fs)?;
    }
    Ok(files)
}

fn blank(path: PathBuf, content: String, executable: bool, needle: String) -> OwnedFile {
    OwnedFile {
        path,
        content,
        executable,
        needle,
        state: FileState::Missing,
        existing: String::new(),
    }
}

fn inspect(file: &OwnedFile, fs: &dyn LocalFsPort) -> Result<(FileState, String), String> {
    match fs.inspect_nofollow(&file.path)? {
        RegularEntryKind::Missing => {
            fs.check_no_ancestor_symlinks(&file.path)?;
            Ok((FileState::Missing, String::new()))
        }
        RegularEntryKind::File => {
            let existing = fs.read_bounded_regular_string(&file.path, MAX_CONFIG_BYTES)?;
            let state = if existing == file.content {
                FileState::Current
            } else if existing.contains(&file.needle) {
                FileState::Stale
            } else {
                FileState::Foreign
            };
            Ok((state, existing))
        }
        RegularEntryKind::Dir | RegularEntryKind::UnsafeOrOther => Err(format!(
            "GRDR-AGENTS-0002: refusing symlink or non-regular file at {}",
            file.path.display()
        )),
    }
}

fn refuse_foreign(files: Vec<OwnedFile>) -> Result<Vec<OwnedFile>, String> {
    match files.iter().find(|file| file.state == FileState::Foreign) {
        Some(file) => Err(format!(
            "GRDR-AGENTS-0002: refusing to replace {}: it is not a hook this installer wrote for this command; remove it or uninstall the existing hook first",
            file.path.display()
        )),
        None => Ok(files),
    }
}

fn write_files(
    files: &[OwnedFile],
    journal_path: &Path,
    hook_command: &str,
    fs: &dyn LocalFsPort,
) -> Result<(), String> {
    let first = files.first().map_or("", |file| file.content.as_str());
    let created_journal = write_journal_if_absent(
        journal_path,
        PriorFile::Absent,
        first.as_bytes(),
        hook_command,
        fs,
    )?;
    let written = files
        .iter()
        .filter(|file| file.state != FileState::Current)
        .try_for_each(|file| write_file(file, fs));
    if written.is_err() && created_journal {
        let _ = fs.remove_regular_file_nofollow(journal_path);
    }
    written
}

fn write_file(file: &OwnedFile, fs: &dyn LocalFsPort) -> Result<(), String> {
    fs.atomic_write_nofollow(&file.path, file.content.as_bytes(), false)?;
    if file.executable {
        make_executable(&file.path, fs)?;
    }
    Ok(())
}

/// The port writes plain files, so the executable bit is set on the file just written. The path
/// was checked with no symlink in it a moment earlier by the port's own write.
#[cfg(unix)]
fn make_executable(path: &Path, fs: &dyn LocalFsPort) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    if fs.inspect_nofollow(path)? != RegularEntryKind::File {
        return Err(format!(
            "GRDR-AGENTS-0002: refusing symlink or non-regular file at {}",
            path.display()
        ));
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(EXECUTABLE_MODE)).map_err(|e| {
        format!(
            "GRDR-AGENTS-0002: cannot mark {} executable: {e}",
            path.display()
        )
    })
}

#[cfg(not(unix))]
fn make_executable(_path: &Path, _fs: &dyn LocalFsPort) -> Result<(), String> {
    Ok(())
}

fn render_files(files: &[OwnedFile], text: impl Fn(&OwnedFile) -> &str) -> String {
    files
        .iter()
        .map(|file| format!("# {}\n{}", file.path.display(), text(file)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `raw` as it appears between the quotes of a JSON string.
fn json_string_body(raw: &str) -> Result<String, String> {
    let quoted =
        serde_json::to_string(raw).map_err(|e| format!("failed encoding hook command: {e}"))?;
    quoted
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .map(str::to_owned)
        .ok_or_else(|| "GRDR-AGENTS-0001: hook command did not encode as a JSON string".to_owned())
}
