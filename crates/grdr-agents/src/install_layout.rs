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
    MAX_CONFIG_BYTES, hook_command_argv, posix_shell_quote, safe_join_home, validate_hook_command,
};
use crate::install_journal::{
    HookBackupJournal, LayoutFileRecord, PriorFile, content_sha256_hex, read_layout_journal,
    write_layout_journal,
};

const ARGV_SHELL_PLACEHOLDER: &str = "{argv_shell}";
const ARGV_JSON_PLACEHOLDER: &str = "{argv_json}";
const EVENT_JSON_PLACEHOLDER: &str = "{event_json}";
const TIMEOUT_MS_PLACEHOLDER: &str = "{timeout_ms}";
const MANAGED_MARKER_SH: &str = "# grdr-managed-hook";
const MANAGED_MARKER_JS: &str = "// grdr-managed-hook";
/// Defensive ceiling above `grdr-hook`'s 2 s `shim_hang_max` (`docs/design/07` section 4).
const DEFENSIVE_PLUGIN_TIMEOUT_MS: u32 = 5_000;

/// How a file on disk compares with what the installer would write now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileState {
    Current,
    Missing,
    /// Written by Guardrails with another hook command, event binding, or mode.
    Stale,
    /// Not written by Guardrails, or modified since the journal recorded it.
    Foreign,
}

struct OwnedFile {
    path: PathBuf,
    content: String,
    executable: bool,
    /// Quoted hook command text that only a file written for this command holds.
    needle: String,
    state: FileState,
    existing: String,
    is_executable: bool,
}

/// Whether a script carries the ownership marker and every placeholder its layout requires.
pub(crate) fn script_valid_for_layout(layout: HookInstallLayout, text: &str) -> bool {
    if !has_managed_marker(text) {
        return false;
    }
    match layout {
        HookInstallLayout::PerEventExecutable => {
            text.contains(ARGV_SHELL_PLACEHOLDER) && !text.contains("{command}")
        }
        HookInstallLayout::PluginModule => {
            text.contains(ARGV_JSON_PLACEHOLDER)
                && text.contains(EVENT_JSON_PLACEHOLDER)
                && text.contains(TIMEOUT_MS_PLACEHOLDER)
        }
        HookInstallLayout::JsonFile => false,
    }
}

fn has_managed_marker(text: &str) -> bool {
    text.lines()
        .any(|line| matches!(line.trim(), MANAGED_MARKER_SH | MANAGED_MARKER_JS))
}

pub(crate) fn status_installed(
    manifest: &AgentManifest,
    home_dir: &Path,
    hook_command: &str,
    fs: &dyn LocalFsPort,
) -> Result<bool, String> {
    let files = plan_files(manifest, home_dir, hook_command, None, fs)?;
    Ok(!files.is_empty()
        && files.iter().all(|file| {
            matches!(file.state, FileState::Current | FileState::Stale)
                && (!file.executable || file.is_executable)
        }))
}

pub(crate) fn dry_run_diff(
    manifest: &AgentManifest,
    home_dir: &Path,
    hook_command: &str,
    fs: &dyn LocalFsPort,
) -> Result<HookDryRunDiff, String> {
    let files = refuse_foreign(plan_files(manifest, home_dir, hook_command, None, fs)?)?;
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
    let config_path = safe_join_home(home_dir, &manifest.hook.config_rel)?;
    let journal_path = HookTargetKind::from_manifest(manifest).journal_path(state_dir);
    let journal = read_layout_journal(&journal_path, fs)?;
    let files = refuse_foreign(plan_files(
        manifest,
        home_dir,
        hook_command,
        journal.as_ref(),
        fs,
    )?)?;
    let preview = render_files(&files, |file| file.content.as_str());
    let changed = files.iter().any(|file| file.state != FileState::Current);
    let outcome = match (changed, dry_run) {
        (false, _) => InstallOutcome::AlreadyInstalled,
        (true, true) => InstallOutcome::DryRunPreview,
        (true, false) => {
            write_files(&files, &journal_path, journal.as_ref(), hook_command, fs)?;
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
    let journal = read_layout_journal(&journal_path, fs)?;
    let recorded = journal
        .as_ref()
        .and_then(|j| j.hook_command.clone())
        .filter(|s| !s.trim().is_empty());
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
    let files = plan_files(manifest, home_dir, &command, journal.as_ref(), fs)?;
    let mut removed = false;
    let mut skipped_unverified = false;
    let mut handled_paths = Vec::with_capacity(files.len());
    for file in files {
        handled_paths.push(file.path.clone());
        if file.state == FileState::Missing {
            continue;
        }
        let rec = journal
            .as_ref()
            .and_then(|j| j.files.iter().find(|r| r.path == file.path));
        if let Some(rec) = rec {
            if content_sha256_hex(file.existing.as_bytes()) != rec.post_install_sha256 {
                skipped_unverified = true;
                continue;
            }
            match &rec.prior {
                PriorFile::Absent => fs.remove_regular_file_nofollow(&file.path)?,
                PriorFile::Present(original) => {
                    write_bytes(&file.path, original.as_bytes(), rec.prior_executable, fs)?;
                }
            }
            removed = true;
        } else if matches!(file.state, FileState::Current | FileState::Stale) {
            fs.remove_regular_file_nofollow(&file.path)?;
            removed = true;
        }
    }
    if let Some(j) = &journal {
        for rec in &j.files {
            if !handled_paths.contains(&rec.path)
                && fs.inspect_nofollow(&rec.path)? != RegularEntryKind::Missing
            {
                skipped_unverified = true;
            }
        }
    }
    if !skipped_unverified && fs.inspect_nofollow(&journal_path)? == RegularEntryKind::File {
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
    journal: Option<&HookBackupJournal>,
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
            let needle = posix_shell_quote(hook_command);
            for event in &manifest.hook.events {
                let argv_shell = hook_command_argv(manifest, hook_command, event)
                    .into_iter()
                    .map(|arg| posix_shell_quote(&arg))
                    .collect::<Vec<_>>()
                    .join(" ");
                files.push(blank(
                    location.join(event),
                    script.replace(ARGV_SHELL_PLACEHOLDER, &argv_shell),
                    true,
                    needle.clone(),
                ));
            }
        }
        HookInstallLayout::PluginModule => {
            let [event] = manifest.hook.events.as_slice() else {
                return Err(format!(
                    "GRDR-AGENTS-0001: plugin-module `{}` must register exactly one event, found {}",
                    manifest.id,
                    manifest.hook.events.len()
                ));
            };
            let argv = hook_command_argv(manifest, hook_command, event);
            let argv_json = serde_json::to_string(&argv)
                .map_err(|e| format!("failed encoding hook command: {e}"))?;
            let event_json = serde_json::to_string(event)
                .map_err(|e| format!("failed encoding hook event: {e}"))?;
            let timeout_ms = manifest.hook.timeout_ms.max(DEFENSIVE_PLUGIN_TIMEOUT_MS);
            let content = script
                .replace(ARGV_JSON_PLACEHOLDER, &argv_json)
                .replace(EVENT_JSON_PLACEHOLDER, &event_json)
                .replace(TIMEOUT_MS_PLACEHOLDER, &timeout_ms.to_string());
            files.push(blank(
                location,
                content,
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
        let record = journal.and_then(|j| j.files.iter().find(|r| r.path == file.path));
        (file.state, file.existing, file.is_executable) = inspect(file, record, fs)?;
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
        is_executable: false,
    }
}

fn inspect(
    file: &OwnedFile,
    record: Option<&LayoutFileRecord>,
    fs: &dyn LocalFsPort,
) -> Result<(FileState, String, bool), String> {
    match fs.inspect_nofollow(&file.path)? {
        RegularEntryKind::Missing => {
            fs.check_no_ancestor_symlinks(&file.path)?;
            Ok((FileState::Missing, String::new(), false))
        }
        RegularEntryKind::File => {
            let existing = fs.read_bounded_regular_string(&file.path, MAX_CONFIG_BYTES)?;
            let is_exec = if file.executable {
                fs.is_executable_nofollow(&file.path)?
            } else {
                true
            };
            let state = if existing == file.content && is_exec {
                FileState::Current
            } else if existing == file.content {
                FileState::Stale
            } else if let Some(rec) = record {
                if content_sha256_hex(existing.as_bytes()) == rec.post_install_sha256 {
                    FileState::Stale
                } else {
                    FileState::Foreign
                }
            } else if has_managed_marker(&existing) && existing.contains(&file.needle) {
                FileState::Stale
            } else {
                FileState::Foreign
            };
            Ok((state, existing, is_exec))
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
    existing_journal: Option<&HookBackupJournal>,
    hook_command: &str,
    fs: &dyn LocalFsPort,
) -> Result<(), String> {
    let mut records = existing_journal.map_or_else(Vec::new, |j| j.files.clone());
    let pending: Vec<&OwnedFile> = files
        .iter()
        .filter(|file| file.state != FileState::Current)
        .collect();
    for file in &pending {
        let new_sha = content_sha256_hex(file.content.as_bytes());
        if let Some(rec) = records.iter_mut().find(|r| r.path == file.path) {
            rec.post_install_sha256 = new_sha;
        } else {
            let prior = if file.state == FileState::Missing {
                PriorFile::Absent
            } else {
                PriorFile::Present(file.existing.clone())
            };
            records.push(LayoutFileRecord {
                path: file.path.clone(),
                prior,
                prior_executable: file.is_executable,
                post_install_sha256: new_sha,
            });
        }
    }

    let mut applied: Vec<&OwnedFile> = Vec::with_capacity(pending.len());
    for file in pending {
        if let Err(err) = write_bytes(&file.path, file.content.as_bytes(), file.executable, fs) {
            rollback_written(&applied, fs);
            return Err(err);
        }
        applied.push(file);
    }
    if let Err(err) = write_layout_journal(journal_path, records, hook_command, fs) {
        rollback_written(&applied, fs);
        return Err(err);
    }
    Ok(())
}

fn rollback_written(applied: &[&OwnedFile], fs: &dyn LocalFsPort) {
    for file in applied.iter().rev() {
        let _ = if file.state == FileState::Missing {
            fs.remove_regular_file_nofollow(&file.path)
        } else {
            write_bytes(&file.path, file.existing.as_bytes(), file.is_executable, fs)
        };
    }
}

fn write_bytes(
    path: &Path,
    bytes: &[u8],
    executable: bool,
    fs: &dyn LocalFsPort,
) -> Result<(), String> {
    if executable {
        fs.atomic_write_executable_nofollow(path, bytes)
    } else {
        fs.atomic_write_nofollow(path, bytes, false)
    }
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
