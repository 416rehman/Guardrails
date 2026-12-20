// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Dynamic P14 multi-harness hook installer with dry-run diff and journal rollback (`docs/design/07`).

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use grdr_model::{AssuranceLevel, TamperGrade};
use serde_json::Value;

use grdr_ports::{LocalFsPort, RegularEntryKind};

use crate::canary::HookHealthState;
use crate::catalogue::{AgentCatalogue, HookInstallLayout};
use crate::hook_dialects::HookFormatState;
use crate::install_entries::{
    MAX_CONFIG_BYTES, MergeOutcome, compute_hook_preview, read_existing_regular_config,
    remove_grdr_entries, resolve_hook_manifest, timeout_rounding, validate_hook_command,
};
use crate::install_journal::{
    PriorFile, detect_state_dir, read_journal_hook_command, restore_from_journal,
    write_journal_if_absent,
};
use crate::install_layout;
pub use crate::install_types::{
    HookDryRunDiff, HookInstallReport, HookInstallState, HookStatusReport, HookTargetKind,
    InstallOutcome,
};
use crate::parse::{json_contains_hook_command, read_json};
use crate::user_hook_paths::{UserHookEnvOverrides, UserHookPaths};

static EMBEDDED_HOOK_CATALOGUE: OnceLock<Option<AgentCatalogue>> = OnceLock::new();

pub fn recorded_hook_command(
    target: &HookTargetKind,
    state_dir: &Path,
    fs: &dyn LocalFsPort,
) -> Result<Option<String>, String> {
    read_journal_hook_command(&target.journal_path(state_dir), fs)
}

pub fn recorded_hook_command_with_overrides(
    target: &HookTargetKind,
    state_dir: &Path,
    _overrides: &UserHookEnvOverrides,
    fs: &dyn LocalFsPort,
) -> Result<Option<String>, String> {
    recorded_hook_command(target, state_dir, fs)
}

pub fn hook_status(
    target: HookTargetKind,
    home_dir: &Path,
    hook_command: &str,
    fs: &dyn LocalFsPort,
) -> Result<HookStatusReport, String> {
    let cat = embedded_catalogue()?;
    hook_status_with_catalogue(&target, home_dir, hook_command, cat, fs)
}

pub fn hook_status_with_catalogue(
    target: &HookTargetKind,
    home_dir: &Path,
    hook_command: &str,
    catalogue: &AgentCatalogue,
    fs: &dyn LocalFsPort,
) -> Result<HookStatusReport, String> {
    hook_status_with_overrides(
        target,
        home_dir,
        hook_command,
        &UserHookEnvOverrides::none(),
        catalogue,
        fs,
    )
}

pub fn hook_status_with_overrides(
    target: &HookTargetKind,
    home_dir: &Path,
    hook_command: &str,
    overrides: &UserHookEnvOverrides,
    catalogue: &AgentCatalogue,
    fs: &dyn LocalFsPort,
) -> Result<HookStatusReport, String> {
    validate_hook_command(hook_command)?;
    let manifest = resolve_hook_manifest(target.as_str(), catalogue)?;
    let paths = UserHookPaths::resolve(manifest, overrides)?;
    let config_path = paths.config(home_dir)?;
    let installed = match manifest.hook.install_layout {
        HookInstallLayout::JsonFile => json_config_installed(
            manifest,
            &paths.status_candidates(home_dir)?,
            hook_command,
            fs,
        )?,
        HookInstallLayout::PerEventExecutable | HookInstallLayout::PluginModule => {
            install_layout::status_installed(manifest, home_dir, hook_command, fs)?
        }
    };

    let (state, health) = match (HookFormatState::of(manifest), installed) {
        (HookFormatState::Declared { .. }, true) => {
            (HookInstallState::Effective, HookHealthState::Configured)
        }
        (HookFormatState::Declared { .. }, false) => (
            HookInstallState::NotConfigured,
            HookHealthState::NotConfigured,
        ),
        (HookFormatState::NoHookFormat | HookFormatState::NoNativeHook, _) => (
            HookInstallState::NoHookFormat,
            HookHealthState::NoHookFormat,
        ),
    };

    Ok(HookStatusReport {
        agent: manifest.id.clone(),
        state,
        health,
        installed,
        config_path,
        assurance_level: if installed {
            AssuranceLevel::Al1Observed
        } else {
            AssuranceLevel::Al0Inventoried
        },
        tamper: TamperGrade::User,
    })
}

fn json_config_installed(
    manifest: &crate::catalogue::AgentManifest,
    candidates: &[PathBuf],
    hook_command: &str,
    fs: &dyn LocalFsPort,
) -> Result<bool, String> {
    for path in candidates {
        match fs.inspect_nofollow(path)? {
            RegularEntryKind::Missing => continue,
            RegularEntryKind::File => {
                let val = read_json(path, fs).map_err(|e| format!("GRDR-AGENTS-0002: {e}"))?;
                if json_contains_hook_command(&val, &manifest.hook.root_key, hook_command) {
                    return Ok(true);
                }
            }
            RegularEntryKind::Dir | RegularEntryKind::UnsafeOrOther => {
                return Err(format!(
                    "GRDR-AGENTS-0002: refusing symlink or non-regular hook config at {}",
                    path.display()
                ));
            }
        }
    }
    Ok(false)
}

pub fn hook_status_with_canary(
    target: &HookTargetKind,
    home_dir: &Path,
    hook_command: &str,
    canary_verified: Option<bool>,
    catalogue: &AgentCatalogue,
    fs: &dyn LocalFsPort,
) -> Result<HookStatusReport, String> {
    let mut report = hook_status_with_catalogue(target, home_dir, hook_command, catalogue, fs)?;
    if report.state == HookInstallState::NoHookFormat {
        return Ok(report);
    }
    if report.installed {
        report.health = match canary_verified {
            Some(true) => HookHealthState::Effective,
            Some(false) => HookHealthState::ConfiguredNotEffective,
            None => HookHealthState::Configured,
        };
    } else {
        report.health = HookHealthState::NotConfigured;
    }
    Ok(report)
}

pub fn dry_run_hook_diff(
    target: &HookTargetKind,
    home_dir: &Path,
    hook_command: &str,
    catalogue: &AgentCatalogue,
    fs: &dyn LocalFsPort,
) -> Result<HookDryRunDiff, String> {
    validate_hook_command(hook_command)?;
    let manifest = resolve_hook_manifest(target.as_str(), catalogue)?;
    HookFormatState::require(manifest)?;
    if manifest.hook.install_layout != HookInstallLayout::JsonFile {
        return install_layout::dry_run_diff(manifest, home_dir, hook_command, fs);
    }
    let config_path =
        UserHookPaths::resolve(manifest, &UserHookEnvOverrides::none())?.config(home_dir)?;
    let before_content = read_existing_regular_config(&config_path, fs)?;

    let (merge, after_content, added_events) = compute_hook_preview(
        manifest,
        if before_content.trim().is_empty() {
            None
        } else {
            Some(before_content.as_str())
        },
        &config_path,
        hook_command,
    )?;

    Ok(HookDryRunDiff {
        agent: manifest.id.clone(),
        config_path,
        before_content,
        after_content,
        added_events,
        changed: merge == MergeOutcome::Added,
        timeout_rounding: timeout_rounding(manifest),
    })
}

pub fn install_hook(
    target: HookTargetKind,
    home_dir: &Path,
    hook_command: &str,
    dry_run: bool,
    fs: &dyn LocalFsPort,
) -> Result<HookInstallReport, String> {
    let state_dir = detect_state_dir(home_dir);
    install_hook_in_state_dir(target, home_dir, &state_dir, hook_command, dry_run, fs)
}

pub fn install_hook_in_state_dir(
    target: HookTargetKind,
    home_dir: &Path,
    state_dir: &Path,
    hook_command: &str,
    dry_run: bool,
    fs: &dyn LocalFsPort,
) -> Result<HookInstallReport, String> {
    let cat = embedded_catalogue()?;
    install_hook_with_catalogue(&target, home_dir, state_dir, hook_command, dry_run, cat, fs)
}

pub fn install_hook_with_catalogue(
    target: &HookTargetKind,
    home_dir: &Path,
    state_dir: &Path,
    hook_command: &str,
    dry_run: bool,
    catalogue: &AgentCatalogue,
    fs: &dyn LocalFsPort,
) -> Result<HookInstallReport, String> {
    install_hook_with_overrides(
        target,
        home_dir,
        state_dir,
        hook_command,
        dry_run,
        &UserHookEnvOverrides::none(),
        catalogue,
        fs,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn install_hook_with_overrides(
    target: &HookTargetKind,
    home_dir: &Path,
    state_dir: &Path,
    hook_command: &str,
    dry_run: bool,
    overrides: &UserHookEnvOverrides,
    catalogue: &AgentCatalogue,
    fs: &dyn LocalFsPort,
) -> Result<HookInstallReport, String> {
    validate_hook_command(hook_command)?;
    let manifest = resolve_hook_manifest(target.as_str(), catalogue)?;
    HookFormatState::require(manifest)?;
    if manifest.hook.install_layout != HookInstallLayout::JsonFile {
        return install_layout::install(manifest, home_dir, state_dir, hook_command, dry_run, fs);
    }
    let paths = UserHookPaths::resolve(manifest, overrides)?;
    let config_path = paths.config(home_dir)?;
    let journal_path = paths.journal(state_dir);

    let prior = match fs.inspect_nofollow(&config_path)? {
        RegularEntryKind::Missing => {
            fs.check_no_ancestor_symlinks(&config_path)?;
            PriorFile::Absent
        }
        RegularEntryKind::File => {
            PriorFile::Present(fs.read_bounded_regular_string(&config_path, MAX_CONFIG_BYTES)?)
        }
        RegularEntryKind::Dir | RegularEntryKind::UnsafeOrOther => {
            return Err(format!(
                "GRDR-AGENTS-0002: refusing symlink or non-regular file at {}",
                config_path.display()
            ));
        }
    };

    let existing_opt = match &prior {
        PriorFile::Present(raw) if !raw.trim().is_empty() => Some(raw.as_str()),
        _ => None,
    };
    let (merge, preview_json, _) =
        compute_hook_preview(manifest, existing_opt, &config_path, hook_command)?;

    let outcome = match (merge, dry_run) {
        (MergeOutcome::AlreadyPresent, _) => InstallOutcome::AlreadyInstalled,
        (MergeOutcome::Added, true) => InstallOutcome::DryRunPreview,
        (MergeOutcome::Added, false) => {
            let created_journal = write_journal_if_absent(
                &journal_path,
                prior,
                preview_json.as_bytes(),
                hook_command,
                fs,
            )?;
            if let Err(err) = fs.atomic_write_nofollow(&config_path, preview_json.as_bytes(), false)
            {
                if created_journal {
                    let _ = fs.remove_regular_file_nofollow(&journal_path);
                }
                return Err(err);
            }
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
        preview_json,
        timeout_rounding: timeout_rounding(manifest),
    })
}

pub fn uninstall_hook(
    target: HookTargetKind,
    home_dir: &Path,
    hook_command: Option<&str>,
    fs: &dyn LocalFsPort,
) -> Result<HookInstallReport, String> {
    let state_dir = detect_state_dir(home_dir);
    uninstall_hook_in_state_dir(target, home_dir, &state_dir, hook_command, fs)
}

pub fn uninstall_hook_in_state_dir(
    target: HookTargetKind,
    home_dir: &Path,
    state_dir: &Path,
    hook_command: Option<&str>,
    fs: &dyn LocalFsPort,
) -> Result<HookInstallReport, String> {
    let cat = embedded_catalogue()?;
    uninstall_hook_with_catalogue(&target, home_dir, state_dir, hook_command, cat, fs)
}

pub fn uninstall_hook_with_catalogue(
    target: &HookTargetKind,
    home_dir: &Path,
    state_dir: &Path,
    hook_command: Option<&str>,
    catalogue: &AgentCatalogue,
    fs: &dyn LocalFsPort,
) -> Result<HookInstallReport, String> {
    uninstall_hook_with_overrides(
        target,
        home_dir,
        state_dir,
        hook_command,
        &UserHookEnvOverrides::none(),
        catalogue,
        fs,
    )
}

pub fn uninstall_hook_with_overrides(
    target: &HookTargetKind,
    home_dir: &Path,
    state_dir: &Path,
    hook_command: Option<&str>,
    overrides: &UserHookEnvOverrides,
    catalogue: &AgentCatalogue,
    fs: &dyn LocalFsPort,
) -> Result<HookInstallReport, String> {
    let manifest = resolve_hook_manifest(target.as_str(), catalogue)?;
    if manifest.hook.install_layout != HookInstallLayout::JsonFile {
        return install_layout::uninstall(manifest, home_dir, state_dir, hook_command, fs);
    }
    let paths = UserHookPaths::resolve(manifest, overrides)?;
    let config_path = paths.config(home_dir)?;
    let journal_path = paths.journal(state_dir);

    let restore = restore_from_journal(&journal_path, &config_path, fs)?;
    if let Some(preview_json) = restore.restored_content {
        return Ok(HookInstallReport {
            agent: manifest.id.clone(),
            config_path,
            journal_path,
            outcome: InstallOutcome::Applied,
            health: HookHealthState::NotConfigured,
            preview_json,
            timeout_rounding: None,
        });
    }

    if fs.inspect_nofollow(&config_path)? == RegularEntryKind::Missing {
        return Ok(HookInstallReport {
            agent: manifest.id.clone(),
            config_path,
            journal_path,
            outcome: InstallOutcome::Unchanged,
            health: HookHealthState::NotConfigured,
            preview_json: String::new(),
            timeout_rounding: None,
        });
    }

    let cmd_to_strip = hook_command
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(restore.recorded_hook_command.as_deref())
        .ok_or_else(|| {
            "GRDR-AGENTS-0001: uninstall requires hook_command when no backup journal records the installed command"
                .to_string()
        })?;
    validate_hook_command(cmd_to_strip)?;

    let raw = read_existing_regular_config(&config_path, fs)?;
    let mut root: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", config_path.display()))?;
    let changed = remove_grdr_entries(&mut root, manifest, cmd_to_strip);
    let preview_json = serde_json::to_string_pretty(&root)
        .map_err(|e| format!("failed serializing config: {e}"))?;
    if changed {
        fs.atomic_write_nofollow(&config_path, preview_json.as_bytes(), false)?;
    }

    Ok(HookInstallReport {
        agent: manifest.id.clone(),
        config_path,
        journal_path,
        outcome: if changed {
            InstallOutcome::Applied
        } else {
            InstallOutcome::Unchanged
        },
        health: HookHealthState::NotConfigured,
        preview_json,
        timeout_rounding: None,
    })
}

pub(crate) fn embedded_catalogue() -> Result<&'static AgentCatalogue, String> {
    EMBEDDED_HOOK_CATALOGUE
        .get_or_init(|| AgentCatalogue::embedded().ok())
        .as_ref()
        .ok_or_else(|| "GRDR-AGENTS-0004: embedded agent catalogue failed to parse".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fs::TestLocalFs;
    use std::fs;

    #[test]
    fn install_merges_without_clobbering_and_uninstall_restores_byte_for_byte() {
        let home = std::env::temp_dir().join(format!("grdr-inst-{}", uuid::Uuid::now_v7()));
        let state_dir = home.join(".local").join("state").join("grdr");
        let claude_dir = home.join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();

        let original_raw = "{\n  \"hooks\": {\n    \"PreToolUse\": [\n      {\n        \"matcher\": \"Bash\",\n        \"hooks\": [\n          {\n            \"type\": \"command\",\n            \"command\": \"/opt/other-vendor/bin/check-tool --mode safe\",\n            \"timeout\": 10\n          }\n        ]\n      }\n    ]\n  },\n  \"model\": \"example-model\"\n}\n";
        let settings_path = claude_dir.join("settings.json");
        fs::write(&settings_path, original_raw).unwrap();

        let before_status =
            hook_status(HookTargetKind::ClaudeCode, &home, "grdr-hook", &TestLocalFs).unwrap();
        assert_eq!(before_status.state, HookInstallState::NotConfigured);
        assert!(!before_status.installed);

        let dry = install_hook_in_state_dir(
            HookTargetKind::ClaudeCode,
            &home,
            &state_dir,
            "grdr-hook",
            true,
            &TestLocalFs,
        )
        .unwrap();
        assert_eq!(dry.outcome, InstallOutcome::DryRunPreview);
        assert_eq!(fs::read_to_string(&settings_path).unwrap(), original_raw);
        assert!(!dry.journal_path.exists());

        let applied = install_hook_in_state_dir(
            HookTargetKind::ClaudeCode,
            &home,
            &state_dir,
            "grdr-hook",
            false,
            &TestLocalFs,
        )
        .unwrap();
        assert_eq!(applied.outcome, InstallOutcome::Applied);
        let merged = fs::read_to_string(&settings_path).unwrap();
        assert!(merged.contains("check-tool"));
        assert!(merged.contains("grdr-hook"));
        assert!(merged.contains("example-model"));
        assert!(applied.journal_path.starts_with(&state_dir));
        assert!(applied.journal_path.is_file());

        let after_status =
            hook_status(HookTargetKind::ClaudeCode, &home, "grdr-hook", &TestLocalFs).unwrap();
        assert_eq!(after_status.state, HookInstallState::Effective);
        assert!(after_status.installed);

        let again = install_hook_in_state_dir(
            HookTargetKind::ClaudeCode,
            &home,
            &state_dir,
            "grdr-hook",
            false,
            &TestLocalFs,
        )
        .unwrap();
        assert_eq!(again.outcome, InstallOutcome::AlreadyInstalled);

        let removed = uninstall_hook_in_state_dir(
            HookTargetKind::ClaudeCode,
            &home,
            &state_dir,
            None,
            &TestLocalFs,
        )
        .unwrap();
        assert_eq!(removed.outcome, InstallOutcome::Applied);
        assert_eq!(fs::read_to_string(&settings_path).unwrap(), original_raw);
        assert!(!applied.journal_path.exists());

        let final_status =
            hook_status(HookTargetKind::ClaudeCode, &home, "grdr-hook", &TestLocalFs).unwrap();
        assert_eq!(final_status.state, HookInstallState::NotConfigured);
        assert!(!final_status.installed);

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn cursor_install_creates_new_file_and_uninstall_cleans_up() {
        let home = std::env::temp_dir().join(format!("grdr-inst-cur-{}", uuid::Uuid::now_v7()));
        let state_dir = home.join(".local").join("state").join("grdr");
        let installed = install_hook_in_state_dir(
            HookTargetKind::Cursor,
            &home,
            &state_dir,
            "grdr-hook",
            false,
            &TestLocalFs,
        )
        .unwrap();
        assert_eq!(installed.outcome, InstallOutcome::Applied);
        assert!(installed.config_path.is_file());
        assert!(installed.journal_path.starts_with(&state_dir));

        let removed = uninstall_hook_in_state_dir(
            HookTargetKind::Cursor,
            &home,
            &state_dir,
            None,
            &TestLocalFs,
        )
        .unwrap();
        assert_eq!(removed.outcome, InstallOutcome::Applied);
        assert!(!installed.config_path.exists());
        assert!(!installed.journal_path.exists());

        let _ = fs::remove_dir_all(&home);
    }
}
