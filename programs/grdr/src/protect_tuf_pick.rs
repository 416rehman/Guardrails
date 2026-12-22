// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Host architecture matching and TUF binary descriptor selection for `grdr protect`.

use std::collections::BTreeMap;

use grdr_update::{PackKind, SignerClass, TargetDescriptor, TargetsMetadata, TufRole};

use crate::enrol::EnrolCliError;
use crate::protect_source::{HostPackagePlatform, expected_extensions_label, verify_err};

const PACKAGE_ARCH_TOML: &str = include_str!("../../../contracts/package-arch.toml");

#[derive(serde::Deserialize)]
struct PackageArchTable {
    family: Vec<PackageArchFamily>,
}

#[derive(serde::Deserialize)]
struct PackageArchFamily {
    name: String,
    aliases: Vec<String>,
}

fn package_arch_table() -> Result<&'static PackageArchTable, EnrolCliError> {
    static TABLE: std::sync::OnceLock<Result<PackageArchTable, String>> =
        std::sync::OnceLock::new();
    TABLE
        .get_or_init(|| toml::from_str(PACKAGE_ARCH_TOML).map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| {
            verify_err(format!(
                "embedded package architecture table is invalid: {e}"
            ))
        })
}

fn arch_family<'a>(table: &'a PackageArchTable, token: &str) -> Option<&'a str> {
    table
        .family
        .iter()
        .find(|f| f.name == token || f.aliases.iter().any(|a| a == token))
        .map(|f| f.name.as_str())
}

/// Whether the file name declares exactly the host architecture. A name that declares none is
/// refused, so a package built for one architecture is never offered on another.
fn name_declares_host_arch(table: &PackageArchTable, rel: &str, host_arch: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    let declared: Vec<&str> = name
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter_map(|part| {
            arch_family(table, part).or_else(|| part.split('_').find_map(|p| arch_family(table, p)))
        })
        .collect();
    let host = arch_family(table, host_arch).unwrap_or(host_arch);
    !declared.is_empty() && declared.iter().all(|family| *family == host)
}

fn is_authorized_binary_descriptor(desc: &TargetDescriptor, wanted_version: &str) -> bool {
    desc.pack_kind == PackKind::Binary
        && desc.signer_class == SignerClass::ProjectBinaries
        && desc.role == TufRole::Binaries
        && desc.version.trim_start_matches('v') == wanted_version
}

/// Picks the system package to install. Only the binaries role may authorise a binary
/// (D-37, design 22 section 6.5), so a mirror without one offers no package.
pub(crate) fn pick_tuf_package_descriptor(
    binaries: Option<&BTreeMap<String, TargetDescriptor>>,
) -> Result<(String, TargetDescriptor), EnrolCliError> {
    pick_tuf_package_for(
        binaries,
        HostPackagePlatform::current_candidates(),
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH,
    )
}

/// Verifies that an explicit `--package` digest is backed by an authorised `Binaries` descriptor
/// matching this release, package platform, and host architecture (D-37, design 22 section 6.5).
pub(crate) fn validate_binary_target_descriptor(
    targets_meta: &TargetsMetadata,
    package_sha256: &str,
    expected_platform: HostPackagePlatform,
) -> Result<(String, TargetDescriptor), EnrolCliError> {
    validate_binary_target_for(
        targets_meta,
        package_sha256,
        expected_platform,
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH,
    )
}

fn validate_binary_target_for(
    targets_meta: &TargetsMetadata,
    package_sha256: &str,
    expected_platform: HostPackagePlatform,
    version: &str,
    host_arch: &str,
) -> Result<(String, TargetDescriptor), EnrolCliError> {
    if targets_meta.role != TufRole::Binaries {
        return Err(verify_err(format!(
            "TUF metadata role `{:?}` cannot authorise a system package; expected `Binaries`",
            targets_meta.role
        )));
    }
    let wanted_version = version.trim_start_matches('v');
    let table = package_arch_table()?;
    let mut matches = targets_meta
        .targets
        .iter()
        .filter(|(_, desc)| desc.sha256 == package_sha256)
        .filter(|(_, desc)| is_authorized_binary_descriptor(desc, wanted_version))
        .filter(|(rel, _)| {
            HostPackagePlatform::from_filename(rel) == Some(expected_platform)
                && name_declares_host_arch(table, rel, host_arch)
        });
    match (matches.next(), matches.next()) {
        (Some((rel, desc)), None) => Ok((rel.clone(), desc.clone())),
        (Some(_), Some(_)) => Err(verify_err(format!(
            "TUF binaries hold multiple matching entries for sha256:{package_sha256} on release {wanted_version}; refusing ambiguous target"
        ))),
        (None, _) => Err(verify_err(format!(
            "TUF binaries descriptor for sha256:{package_sha256} is not an authorised binary package for release {wanted_version} ({}) on {host_arch}",
            expected_platform.extension()
        ))),
    }
}

fn pick_tuf_package_for(
    binaries: Option<&BTreeMap<String, TargetDescriptor>>,
    candidates: &[HostPackagePlatform],
    version: &str,
    host_arch: &str,
) -> Result<(String, TargetDescriptor), EnrolCliError> {
    let wanted_version = version.trim_start_matches('v');
    let table = package_arch_table()?;
    let eligible: Vec<(HostPackagePlatform, &String, &TargetDescriptor)> = binaries
        .into_iter()
        .flatten()
        .filter(|(_, desc)| is_authorized_binary_descriptor(desc, wanted_version))
        .filter(|(rel, _)| name_declares_host_arch(table, rel, host_arch))
        .filter_map(|(rel, desc)| {
            let plat = HostPackagePlatform::from_filename(rel)?;
            candidates.contains(&plat).then_some((plat, rel, desc))
        })
        .collect();
    for wanted in candidates {
        let mut matches = eligible.iter().filter(|(plat, _, _)| plat == wanted);
        match (matches.next(), matches.next()) {
            (Some((_, rel, desc)), None) => return Ok(((*rel).clone(), (*desc).clone())),
            (Some(_), Some(_)) => {
                return Err(verify_err(format!(
                    "TUF binaries hold several `{}` packages for release {wanted_version} on this architecture; refusing to guess",
                    wanted.extension()
                )));
            }
            _ => {}
        }
    }
    Err(verify_err(format!(
        "TUF binaries do not contain a Protected system package for release {wanted_version} on this operating system and architecture ({})",
        expected_extensions_label(candidates)
    )))
}

#[cfg(test)]
mod pick_tests {
    use super::*;

    const VERSION: &str = "0.3.0";

    fn desc(kind: PackKind, version: &str) -> TargetDescriptor {
        TargetDescriptor {
            role: TufRole::Binaries,
            pack_kind: kind,
            signer_class: SignerClass::ProjectBinaries,
            version: version.to_owned(),
            generation: 1,
            sha256: "0".repeat(64),
            length: 1,
        }
    }

    fn map(entries: &[(&str, PackKind, &str)]) -> BTreeMap<String, TargetDescriptor> {
        entries
            .iter()
            .map(|(rel, kind, ver)| ((*rel).to_owned(), desc(*kind, ver)))
            .collect()
    }

    fn pick(
        binaries: &BTreeMap<String, TargetDescriptor>,
        candidates: &[HostPackagePlatform],
        arch: &str,
    ) -> Result<String, EnrolCliError> {
        pick_tuf_package_for(Some(binaries), candidates, VERSION, arch).map(|(rel, _)| rel)
    }

    #[test]
    fn picks_matching_release_over_older_one_that_sorts_first() {
        let t = map(&[
            ("a/grdr-0.2.0-x64.msi", PackKind::Binary, "0.2.0"),
            ("b/grdr-0.3.0-x64.msi", PackKind::Binary, "0.3.0"),
        ]);
        assert_eq!(
            pick(&t, &[HostPackagePlatform::Windows], "x86_64").unwrap(),
            "b/grdr-0.3.0-x64.msi"
        );
    }

    #[test]
    fn a_mirror_without_a_binaries_role_offers_no_package() {
        let result = pick_tuf_package_for(None, &[HostPackagePlatform::Windows], VERSION, "x86_64");
        assert!(result.is_err());
    }

    #[test]
    fn only_binary_packs_signed_by_the_binaries_role_are_offered() {
        let c = [HostPackagePlatform::Windows];
        let wrong_kind = map(&[("a/grdr-x64.msi", PackKind::SchemaPolicy, VERSION)]);
        assert!(pick(&wrong_kind, &c, "x86_64").is_err());

        let mut wrong_role = map(&[("a/grdr-x64.msi", PackKind::Binary, VERSION)]);
        for d in wrong_role.values_mut() {
            d.role = TufRole::Targets;
        }
        assert!(pick(&wrong_role, &c, "x86_64").is_err());

        let mut wrong_signer = map(&[("a/grdr-x64.msi", PackKind::Binary, VERSION)]);
        for d in wrong_signer.values_mut() {
            d.signer_class = SignerClass::ProjectContent;
        }
        assert!(pick(&wrong_signer, &c, "x86_64").is_err());

        let right = map(&[("a/grdr-x64.msi", PackKind::Binary, VERSION)]);
        assert_eq!(pick(&right, &c, "x86_64").unwrap(), "a/grdr-x64.msi");
    }

    #[test]
    fn validate_binary_target_rejects_wrong_role_kind_signer_version_and_arch() {
        let sha = "0".repeat(64);
        let mk_meta = |role: TufRole, rel: &str, d: TargetDescriptor| TargetsMetadata {
            role,
            version: 1,
            expires: jiff::Timestamp::now(),
            targets: BTreeMap::from([(rel.to_owned(), d)]),
        };
        let valid_meta = mk_meta(
            TufRole::Binaries,
            "packages/grdr-0.3.0-x64.msi",
            desc(PackKind::Binary, VERSION),
        );
        assert!(
            validate_binary_target_for(
                &valid_meta,
                &sha,
                HostPackagePlatform::Windows,
                VERSION,
                "x86_64"
            )
            .is_ok()
        );
        let wrong_meta_role = mk_meta(
            TufRole::Targets,
            "packages/grdr-0.3.0-x64.msi",
            desc(PackKind::Binary, VERSION),
        );
        assert!(
            validate_binary_target_for(
                &wrong_meta_role,
                &sha,
                HostPackagePlatform::Windows,
                VERSION,
                "x86_64"
            )
            .is_err()
        );
        let mut wrong_desc_role = desc(PackKind::Binary, VERSION);
        wrong_desc_role.role = TufRole::Targets;
        assert!(
            validate_binary_target_for(
                &mk_meta(
                    TufRole::Binaries,
                    "packages/grdr-0.3.0-x64.msi",
                    wrong_desc_role
                ),
                &sha,
                HostPackagePlatform::Windows,
                VERSION,
                "x86_64"
            )
            .is_err()
        );
        assert!(
            validate_binary_target_for(
                &mk_meta(
                    TufRole::Binaries,
                    "packages/grdr-0.3.0-x64.msi",
                    desc(PackKind::SchemaPolicy, VERSION)
                ),
                &sha,
                HostPackagePlatform::Windows,
                VERSION,
                "x86_64"
            )
            .is_err()
        );
        let mut wrong_signer = desc(PackKind::Binary, VERSION);
        wrong_signer.signer_class = SignerClass::ProjectContent;
        assert!(
            validate_binary_target_for(
                &mk_meta(
                    TufRole::Binaries,
                    "packages/grdr-0.3.0-x64.msi",
                    wrong_signer
                ),
                &sha,
                HostPackagePlatform::Windows,
                VERSION,
                "x86_64"
            )
            .is_err()
        );
        assert!(
            validate_binary_target_for(
                &mk_meta(
                    TufRole::Binaries,
                    "packages/grdr-0.2.0-x64.msi",
                    desc(PackKind::Binary, "0.2.0")
                ),
                &sha,
                HostPackagePlatform::Windows,
                VERSION,
                "x86_64"
            )
            .is_err()
        );
        assert!(
            validate_binary_target_for(
                &mk_meta(
                    TufRole::Binaries,
                    "packages/grdr-0.3.0-arm64.msi",
                    desc(PackKind::Binary, VERSION)
                ),
                &sha,
                HostPackagePlatform::Windows,
                VERSION,
                "x86_64"
            )
            .is_err()
        );
        assert!(
            validate_binary_target_for(
                &mk_meta(
                    TufRole::Binaries,
                    "packages/grdr.msi",
                    desc(PackKind::Binary, VERSION)
                ),
                &sha,
                HostPackagePlatform::Windows,
                VERSION,
                "x86_64"
            )
            .is_err()
        );
    }

    #[test]
    fn skips_other_architectures() {
        let t = map(&[
            ("grdr-arm64.msi", PackKind::Binary, VERSION),
            ("grdr-x64.msi", PackKind::Binary, VERSION),
        ]);
        assert_eq!(
            pick(&t, &[HostPackagePlatform::Windows], "x86_64").unwrap(),
            "grdr-x64.msi"
        );
        assert_eq!(
            pick(&t, &[HostPackagePlatform::Windows], "aarch64").unwrap(),
            "grdr-arm64.msi"
        );
    }

    #[test]
    fn refuses_a_package_that_declares_no_architecture() {
        let t = map(&[("grdr.msi", PackKind::Binary, VERSION)]);
        assert!(pick(&t, &[HostPackagePlatform::Windows], "x86_64").is_err());
        assert!(pick(&t, &[HostPackagePlatform::Windows], "aarch64").is_err());
    }

    #[test]
    fn follows_candidate_order_so_rpm_hosts_never_get_deb() {
        let t = map(&[
            ("grdr_0.3.0_amd64.deb", PackKind::Binary, VERSION),
            ("grdr-0.3.0.x86_64.rpm", PackKind::Binary, VERSION),
        ]);
        let rpm_first = [HostPackagePlatform::LinuxRpm, HostPackagePlatform::LinuxDeb];
        assert_eq!(
            pick(&t, &rpm_first, "x86_64").unwrap(),
            "grdr-0.3.0.x86_64.rpm"
        );
        let deb_first = [HostPackagePlatform::LinuxDeb, HostPackagePlatform::LinuxRpm];
        assert_eq!(
            pick(&t, &deb_first, "x86_64").unwrap(),
            "grdr_0.3.0_amd64.deb"
        );
    }

    #[test]
    fn refuses_ambiguous_packages_of_the_same_kind() {
        let t = map(&[
            ("one/grdr-x64.msi", PackKind::Binary, VERSION),
            ("two/grdr-x64.msi", PackKind::Binary, VERSION),
        ]);
        assert!(pick(&t, &[HostPackagePlatform::Windows], "x86_64").is_err());
    }

    #[test]
    fn embedded_arch_table_parses() {
        assert!(package_arch_table().is_ok());
    }
}
