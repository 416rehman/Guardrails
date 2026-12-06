// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The ordered steps that remove Guardrails from one system, built from
//! `deploy/packaging/uninstall.toml` and the brand data directories.

use std::path::PathBuf;

use grdr_wire::endpoint::PlatformKind;
use serde::Deserialize;

const MANIFEST: &str = include_str!("../../../deploy/packaging/uninstall.toml");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    schema: String,
    linux: Linux,
    macos: Macos,
    windows: Windows,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Linux {
    units: Vec<String>,
    state_dirs: Vec<PathBuf>,
    users: Vec<String>,
    groups: Vec<String>,
    home_roots: Vec<PathBuf>,
    package: Vec<LinuxPackage>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinuxPackage {
    query: Vec<String>,
    remove: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Macos {
    launch_daemons: Vec<String>,
    plists: Vec<PathBuf>,
    binary_dirs: Vec<PathBuf>,
    state_dirs: Vec<PathBuf>,
    users: Vec<String>,
    groups: Vec<String>,
    home_roots: Vec<PathBuf>,
    package_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Windows {
    services: Vec<String>,
    home_roots: Vec<PathBuf>,
    product_code_key: String,
    product_code_value: String,
}

/// One action of a removal. Only `Command` can fail without stopping the rest when `tolerate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Step {
    Command {
        program: String,
        args: Vec<String>,
        tolerate: bool,
    },
    RemoveTree(PathBuf),
    RemoveFile(PathBuf),
    /// Run the first `remove` whose `query` succeeds.
    RemovePackage(Vec<(Vec<String>, Vec<String>)>),
    /// Look the product code up in the registry and run `msiexec /x` on it.
    RemoveMsi {
        key: String,
        value: String,
        passthrough: Vec<String>,
    },
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PlanOptions {
    /// Keep state, keys and accounts so a reinstall finds the same device.
    pub(crate) keep_data: bool,
    /// Removal is already running inside the OS package manager, which removes the package.
    pub(crate) package_removal: bool,
    /// The authorisation file to hand on to the package manager, when one was given.
    pub(crate) authorisation: Option<PathBuf>,
    /// Data directories the brand manifest names for this machine.
    pub(crate) data_dirs: Vec<PathBuf>,
}

pub(crate) fn manifest() -> Result<Manifest, String> {
    parse_manifest(MANIFEST)
}

pub(crate) fn parse_manifest(text: &str) -> Result<Manifest, String> {
    let parsed: Manifest = toml::from_str(text)
        .map_err(|err| format!("GRDR-UNINSTALL-0005: the removal manifest is invalid: {err}"))?;
    if parsed.schema != "grdr.uninstall.v1alpha1" {
        return Err("GRDR-UNINSTALL-0005: the removal manifest has an unknown schema".to_owned());
    }
    Ok(parsed)
}

impl Manifest {
    /// Where other people's home directories live on this system.
    pub(crate) fn home_roots(&self, platform: PlatformKind) -> &[PathBuf] {
        match platform {
            PlatformKind::Linux => &self.linux.home_roots,
            PlatformKind::MacOs => &self.macos.home_roots,
            PlatformKind::Windows => &self.windows.home_roots,
        }
    }

    pub(crate) fn plan(&self, platform: PlatformKind, opts: &PlanOptions) -> Vec<Step> {
        match platform {
            PlatformKind::Linux => self.linux_plan(opts),
            PlatformKind::MacOs => self.macos_plan(opts),
            PlatformKind::Windows => self.windows_plan(opts),
        }
    }

    fn linux_plan(&self, opts: &PlanOptions) -> Vec<Step> {
        let l = &self.linux;
        let mut steps = vec![tolerated(
            "systemctl",
            ["disable", "--now"]
                .into_iter()
                .map(str::to_owned)
                .chain(l.units.iter().cloned())
                .collect(),
        )];
        if !opts.keep_data {
            steps.extend(trees(l.state_dirs.iter().chain(&opts.data_dirs)));
            steps.extend(
                l.users
                    .iter()
                    .map(|u| tolerated("userdel", vec![u.clone()])),
            );
            steps.extend(
                l.groups
                    .iter()
                    .map(|g| tolerated("groupdel", vec![g.clone()])),
            );
        }
        if !opts.package_removal {
            steps.push(Step::RemovePackage(
                l.package
                    .iter()
                    .map(|p| (p.query.clone(), p.remove.clone()))
                    .collect(),
            ));
        }
        steps
    }

    fn macos_plan(&self, opts: &PlanOptions) -> Vec<Step> {
        let m = &self.macos;
        let mut steps: Vec<Step> = m
            .launch_daemons
            .iter()
            .map(|label| {
                tolerated(
                    "launchctl",
                    vec!["bootout".into(), format!("system/{label}")],
                )
            })
            .collect();
        steps.extend(m.plists.iter().cloned().map(Step::RemoveFile));
        steps.extend(trees(m.binary_dirs.iter()));
        if !opts.keep_data {
            steps.extend(trees(m.state_dirs.iter().chain(&opts.data_dirs)));
            steps.extend(m.users.iter().map(|u| {
                tolerated(
                    "dscl",
                    vec![".".into(), "-delete".into(), format!("/Users/{u}")],
                )
            }));
            steps.extend(m.groups.iter().map(|g| {
                tolerated(
                    "dscl",
                    vec![".".into(), "-delete".into(), format!("/Groups/{g}")],
                )
            }));
        }
        steps.extend(
            m.package_ids
                .iter()
                .map(|id| tolerated("pkgutil", vec!["--forget".into(), id.clone()])),
        );
        steps
    }

    fn windows_plan(&self, opts: &PlanOptions) -> Vec<Step> {
        let w = &self.windows;
        let mut steps: Vec<Step> = w
            .services
            .iter()
            .map(|name| tolerated("sc.exe", vec!["stop".into(), name.clone()]))
            .collect();
        if !opts.keep_data {
            steps.extend(trees(opts.data_dirs.iter()));
        }
        if !opts.package_removal {
            let mut passthrough = Vec::new();
            if opts.keep_data {
                passthrough.push("GRDR_KEEP_DATA=1".to_owned());
            }
            if let Some(file) = &opts.authorisation {
                passthrough.push(format!("GRDR_UNINSTALL_AUTHORISATION={}", file.display()));
            }
            steps.push(Step::RemoveMsi {
                key: w.product_code_key.clone(),
                value: w.product_code_value.clone(),
                passthrough,
            });
        }
        steps
    }
}

fn tolerated(program: &str, args: Vec<String>) -> Step {
    Step::Command {
        program: program.to_owned(),
        args,
        tolerate: true,
    }
}

fn trees<'a>(paths: impl Iterator<Item = &'a PathBuf>) -> Vec<Step> {
    let mut seen = Vec::new();
    for path in paths {
        if !seen.contains(path) {
            seen.push(path.clone());
        }
    }
    seen.into_iter().map(Step::RemoveTree).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(keep_data: bool, package_removal: bool) -> PlanOptions {
        PlanOptions {
            keep_data,
            package_removal,
            authorisation: Some(PathBuf::from("/tmp/auth.json")),
            data_dirs: vec![PathBuf::from("/var/lib/grdr")],
        }
    }

    #[test]
    fn the_shipped_manifest_parses() {
        assert!(manifest().is_ok());
    }

    #[test]
    fn linux_full_removal_stops_units_before_state_accounts_and_the_package() {
        let steps = manifest()
            .expect("manifest")
            .plan(PlatformKind::Linux, &opts(false, false));
        assert!(matches!(&steps[0], Step::Command { program, .. } if program == "systemctl"));
        let trees: Vec<_> = steps
            .iter()
            .filter_map(|s| {
                if let Step::RemoveTree(p) = s {
                    Some(p)
                } else {
                    None
                }
            })
            .collect();
        assert!(trees.contains(&&PathBuf::from("/etc/grdr")));
        assert_eq!(
            trees
                .iter()
                .filter(|p| p.as_path() == std::path::Path::new("/var/lib/grdr"))
                .count(),
            1
        );
        assert!(
            steps
                .iter()
                .any(|s| matches!(s, Step::Command { program, .. } if program == "userdel"))
        );
        assert!(matches!(steps.last(), Some(Step::RemovePackage(_))));
    }

    #[test]
    fn keeping_data_keeps_state_and_accounts_so_a_reinstall_finds_the_device() {
        for platform in [
            PlatformKind::Linux,
            PlatformKind::MacOs,
            PlatformKind::Windows,
        ] {
            let steps = manifest()
                .expect("manifest")
                .plan(platform, &opts(true, false));
            assert!(
                !steps.iter().any(|s| matches!(s, Step::RemoveTree(p) if p.ends_with("grdr") || p.ends_with("grdr-engine"))),
                "{platform:?}"
            );
            assert!(!steps.iter().any(
                |s| matches!(s, Step::Command { program, .. } if program == "userdel" || program == "dscl")
            ));
        }
    }

    #[test]
    fn package_removal_never_calls_the_package_manager_again() {
        for platform in [PlatformKind::Linux, PlatformKind::Windows] {
            let steps = manifest()
                .expect("manifest")
                .plan(platform, &opts(false, true));
            assert!(
                !steps
                    .iter()
                    .any(|s| matches!(s, Step::RemovePackage(_) | Step::RemoveMsi { .. }))
            );
        }
    }

    #[test]
    fn windows_hands_keep_data_and_the_authorisation_to_the_installer() {
        let steps = manifest()
            .expect("manifest")
            .plan(PlatformKind::Windows, &opts(true, false));
        let passthrough = steps
            .iter()
            .find_map(|s| match s {
                Step::RemoveMsi { passthrough, .. } => Some(passthrough),
                _ => None,
            })
            .expect("installer step");
        assert_eq!(passthrough.len(), 2);
        assert!(passthrough.contains(&"GRDR_KEEP_DATA=1".to_owned()));
    }

    #[test]
    fn debian_postrm_purge_removes_exactly_what_the_manifest_lists() {
        let postrm = include_str!("../../../deploy/packaging/deb/scripts/postrm.sh");
        let m = manifest().expect("manifest");
        for dir in &m.linux.state_dirs {
            assert!(
                postrm.contains(&dir.display().to_string()),
                "{}",
                dir.display()
            );
        }
        for name in m.linux.users.iter().chain(&m.linux.groups) {
            assert!(postrm.contains(name.as_str()), "{name}");
        }
    }
}
