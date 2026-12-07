// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Puts back every agent settings file Guardrails changed, from the install journals, for one
//! person or for everyone on the machine (docs/design/07, docs/design/24 section 3).

use std::path::{Path, PathBuf};

use grdr_agents::{
    AgentCatalogue, HookTargetKind, InstallOutcome, state_dir_for_home, uninstall_hook_in_state_dir,
};
use grdr_ports::{LocalFsPort, RegularEntryKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RestoredFile {
    pub(crate) agent: String,
    pub(crate) path: PathBuf,
}

#[derive(Debug, Default)]
pub(crate) struct RestoreOutcome {
    pub(crate) restored: Vec<RestoredFile>,
    pub(crate) failures: Vec<String>,
    /// The per-person state directories whose journals were read, for removal with the data.
    pub(crate) state_dirs: Vec<PathBuf>,
}

/// Restores the settings of `current` (a home and its state directory) and of every home under
/// `home_roots`.
pub(crate) fn restore_all(
    current: Option<(PathBuf, PathBuf)>,
    home_roots: &[PathBuf],
    fs: &dyn LocalFsPort,
) -> RestoreOutcome {
    let mut outcome = RestoreOutcome::default();
    let catalogue = match AgentCatalogue::embedded() {
        Ok(catalogue) => catalogue,
        Err(err) => {
            outcome.failures.push(err.to_string());
            return outcome;
        }
    };
    let targets: Vec<HookTargetKind> = catalogue
        .hook_targets()
        .into_iter()
        .map(HookTargetKind::from_manifest)
        .collect();
    for (home, state_dir) in person_dirs(current, home_roots, fs) {
        restore_person(&home, &state_dir, &targets, fs, &mut outcome);
        outcome.state_dirs.push(state_dir);
    }
    outcome
}

fn person_dirs(
    current: Option<(PathBuf, PathBuf)>,
    home_roots: &[PathBuf],
    fs: &dyn LocalFsPort,
) -> Vec<(PathBuf, PathBuf)> {
    let mut people: Vec<(PathBuf, PathBuf)> = current.into_iter().collect();
    for root in home_roots {
        for home in fs.read_dir_entries(root).unwrap_or_default() {
            let is_dir = matches!(fs.inspect_nofollow(&home), Ok(RegularEntryKind::Dir));
            if is_dir && !people.iter().any(|(known, _)| known == &home) {
                let state = state_dir_for_home(&home);
                people.push((home, state));
            }
        }
    }
    people
}

fn restore_person(
    home: &Path,
    state_dir: &Path,
    targets: &[HookTargetKind],
    fs: &dyn LocalFsPort,
    outcome: &mut RestoreOutcome,
) {
    for target in targets {
        let journal = target.journal_path(state_dir);
        match fs.inspect_nofollow(&journal) {
            Ok(RegularEntryKind::Missing) => continue,
            Ok(RegularEntryKind::File) => {}
            Ok(RegularEntryKind::Dir | RegularEntryKind::UnsafeOrOther) => {
                outcome.failures.push(format!(
                    "{} in {}: refusing symlink or non-regular backup journal at {}",
                    target.as_str(),
                    home.display(),
                    journal.display()
                ));
                continue;
            }
            Err(err) => {
                outcome
                    .failures
                    .push(format!("{} in {}: {err}", target.as_str(), home.display()));
                break;
            }
        }
        match uninstall_hook_in_state_dir(target.clone(), home, state_dir, None, fs) {
            Ok(report) => {
                if report.outcome == InstallOutcome::Applied {
                    if let Err(err) = hand_back_to_owner(home, &report.config_path) {
                        outcome.failures.push(format!(
                            "{} in {}: {err}",
                            target.as_str(),
                            home.display()
                        ));
                        continue;
                    }
                    outcome.restored.push(RestoredFile {
                        agent: report.agent,
                        path: report.config_path,
                    });
                }
            }
            Err(err) => {
                outcome
                    .failures
                    .push(format!("{} in {}: {err}", target.as_str(), home.display()))
            }
        }
    }
}

/// A restore run as an administrator must leave the file owned by the person it belongs to.
#[cfg(unix)]
pub(crate) fn hand_back_to_owner(home: &Path, file: &Path) -> Result<(), String> {
    grdr_peer_os::unix_local_fs::hand_back_to_owner(home, file)
}

#[cfg(not(unix))]
pub(crate) fn hand_back_to_owner(_home: &Path, _file: &Path) -> Result<(), String> {
    Ok(())
}
