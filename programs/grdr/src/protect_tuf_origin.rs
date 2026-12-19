// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Unified `TufOriginReader` adapters for local TUF mirror directories and pinned remote origins.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_crypto::constant_time_eq;
use grdr_update::mirror::consistent_target_path;
use grdr_update::tuf_client::TufOriginReader;
use grdr_update::{
    PackKind, RootMetadata, SignedMetadata, SignerClass, TargetDescriptor, TufRole, UpdateError,
    canonical_sha256,
};

use crate::airgap_limits::airgap_limits;
use crate::enrol::EnrolCliError;
use crate::fs_safe::{read_bounded_regular, reject_symlinks_on_existing_prefixes};
use crate::protect_http::PinnedRemoteOrigin;
use crate::protect_source::{HostPackagePlatform, expected_extensions_label, verify_err};
use crate::tar_archive::validate_archive_rel_path;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SnapshotLayoutPolicy {
    #[default]
    AutoDetect,
    StrictConsistent,
    Unprefixed,
}

pub(crate) trait ProtectTufOrigin: TufOriginReader {
    fn set_snapshot_policy(&self, policy: SnapshotLayoutPolicy);
    fn origin_label(&self) -> &'static str;
    fn origin_display(&self) -> &str;
    fn read_root_json_opt(&self, max_bytes: usize) -> Result<Option<Vec<u8>>, EnrolCliError>;
    fn read_target_candidates(
        &self,
        candidates: &[String],
        expected_sha256: &str,
        expected_len: u64,
        max_bytes: u64,
    ) -> Result<Vec<u8>, EnrolCliError>;
    fn take_captured_timestamp(&self) -> Option<Vec<u8>>;
    fn take_latest_rotated_root(&self) -> Option<Vec<u8>>;
    fn take_last_error(&self) -> Option<EnrolCliError>;
}

pub(crate) struct LocalTufOrigin {
    root_dir: PathBuf,
    display: String,
    snapshot_policy: Cell<SnapshotLayoutPolicy>,
    captured_timestamp: RefCell<Option<Vec<u8>>>,
    captured_root: RefCell<Option<Vec<u8>>>,
    last_error: RefCell<Option<EnrolCliError>>,
}

pub(crate) struct RemoteTufOrigin {
    remote: PinnedRemoteOrigin,
    display: String,
    snapshot_policy: Cell<SnapshotLayoutPolicy>,
    captured_timestamp: RefCell<Option<Vec<u8>>>,
    captured_root: RefCell<Option<Vec<u8>>>,
    last_error: RefCell<Option<EnrolCliError>>,
}

impl LocalTufOrigin {
    pub(crate) fn new(root_dir: &Path) -> Self {
        Self {
            root_dir: root_dir.to_path_buf(),
            display: root_dir.display().to_string(),
            snapshot_policy: Cell::new(SnapshotLayoutPolicy::AutoDetect),
            captured_timestamp: RefCell::new(None),
            captured_root: RefCell::new(None),
            last_error: RefCell::new(None),
        }
    }

    fn read_rel_opt(&self, rel: &str, max_bytes: u64) -> Result<Option<Vec<u8>>, EnrolCliError> {
        let clean = rel.trim_start_matches('/');
        validate_archive_rel_path(clean).map_err(verify_err)?;
        let candidate = self.root_dir.join(clean);
        reject_symlinks_on_existing_prefixes(&candidate).map_err(verify_err)?;
        match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(verify_err(format!(
                        "TUF mirror entry `{}` must be a regular non-symlink file",
                        candidate.display()
                    )));
                }
                let bytes = read_bounded_regular(&candidate, max_bytes).map_err(verify_err)?;
                Ok(Some(bytes))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(verify_err(format!(
                "read TUF mirror entry `{}`: {err}",
                candidate.display()
            ))),
        }
    }
}

impl TufOriginReader for LocalTufOrigin {
    fn read_metadata(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, UpdateError> {
        *self.last_error.borrow_mut() = None;
        let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        let found = capture_origin_err(
            &self.last_error,
            read_metadata_with_fallbacks(
                rel_path,
                self.snapshot_policy.get(),
                |probe| self.read_rel_opt(probe, max_u64),
                || self.read_root_json_opt(max_bytes),
            ),
        )?;
        record_captured_metadata(
            rel_path,
            &found,
            &self.captured_timestamp,
            &self.captured_root,
        );
        Ok(found)
    }

    fn read_target(
        &self,
        rel_path: &str,
        expected_sha256: &str,
        expected_len: u64,
    ) -> Result<Vec<u8>, UpdateError> {
        *self.last_error.borrow_mut() = None;
        let max_u64 = airgap_limits()
            .map(|l| l.max_artefact_bytes)
            .unwrap_or(expected_len);
        let candidates =
            build_target_candidates(rel_path, expected_sha256, self.snapshot_policy.get())?;
        capture_origin_err(
            &self.last_error,
            self.read_target_candidates(&candidates, expected_sha256, expected_len, max_u64),
        )
    }
}

impl ProtectTufOrigin for LocalTufOrigin {
    fn set_snapshot_policy(&self, policy: SnapshotLayoutPolicy) {
        self.snapshot_policy.set(policy);
    }

    fn origin_label(&self) -> &'static str {
        "TUF mirror"
    }

    fn origin_display(&self) -> &str {
        &self.display
    }

    fn read_root_json_opt(&self, max_bytes: usize) -> Result<Option<Vec<u8>>, EnrolCliError> {
        let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        for probe in ["tuf/root.json", "root.json"] {
            if let Some(bytes) = self.read_rel_opt(probe, max_u64)? {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    fn read_target_candidates(
        &self,
        candidates: &[String],
        expected_sha256: &str,
        expected_len: u64,
        max_bytes: u64,
    ) -> Result<Vec<u8>, EnrolCliError> {
        if expected_len > max_bytes {
            return Err(verify_err(format!(
                "target length {expected_len} exceeds {max_bytes}-byte limit"
            )));
        }
        for rel in candidates {
            if let Some(bytes) = self.read_rel_opt(rel, expected_len)? {
                verify_descriptor_digest_len(rel, expected_sha256, expected_len, &bytes)?;
                return Ok(bytes);
            }
        }
        Err(EnrolCliError::ProtectSourceUnavailable(format!(
            "TUF mirror `{}` is missing expected target `{}`",
            self.display,
            candidates.last().map_or("package", String::as_str)
        )))
    }

    fn take_captured_timestamp(&self) -> Option<Vec<u8>> {
        self.captured_timestamp.borrow_mut().take()
    }

    fn take_latest_rotated_root(&self) -> Option<Vec<u8>> {
        self.captured_root.borrow_mut().take()
    }

    fn take_last_error(&self) -> Option<EnrolCliError> {
        self.last_error.borrow_mut().take()
    }
}

impl RemoteTufOrigin {
    pub(crate) fn new(remote: PinnedRemoteOrigin, origin_url: &str) -> Self {
        Self {
            remote,
            display: origin_url.to_owned(),
            snapshot_policy: Cell::new(SnapshotLayoutPolicy::AutoDetect),
            captured_timestamp: RefCell::new(None),
            captured_root: RefCell::new(None),
            last_error: RefCell::new(None),
        }
    }
}

impl TufOriginReader for RemoteTufOrigin {
    fn read_metadata(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, UpdateError> {
        *self.last_error.borrow_mut() = None;
        let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        let found = capture_origin_err(
            &self.last_error,
            read_metadata_with_fallbacks(
                rel_path,
                self.snapshot_policy.get(),
                |probe| {
                    let candidate = probe.trim_start_matches('/');
                    self.remote.fetch_optional_bounded(candidate, max_u64)
                },
                || self.read_root_json_opt(max_bytes),
            ),
        )?;
        record_captured_metadata(
            rel_path,
            &found,
            &self.captured_timestamp,
            &self.captured_root,
        );
        Ok(found)
    }

    fn read_target(
        &self,
        rel_path: &str,
        expected_sha256: &str,
        expected_len: u64,
    ) -> Result<Vec<u8>, UpdateError> {
        *self.last_error.borrow_mut() = None;
        let max_u64 = airgap_limits()
            .map(|l| l.max_artefact_bytes)
            .unwrap_or(expected_len);
        let candidates =
            build_target_candidates(rel_path, expected_sha256, self.snapshot_policy.get())?;
        capture_origin_err(
            &self.last_error,
            self.read_target_candidates(&candidates, expected_sha256, expected_len, max_u64),
        )
    }
}

impl ProtectTufOrigin for RemoteTufOrigin {
    fn set_snapshot_policy(&self, policy: SnapshotLayoutPolicy) {
        self.snapshot_policy.set(policy);
    }

    fn origin_label(&self) -> &'static str {
        "TUF origin"
    }

    fn origin_display(&self) -> &str {
        &self.display
    }

    fn read_root_json_opt(&self, max_bytes: usize) -> Result<Option<Vec<u8>>, EnrolCliError> {
        let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        for probe in ["tuf/root.json", "root.json"] {
            if let Some(bytes) = self.remote.fetch_optional_bounded(probe, max_u64)? {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    fn read_target_candidates(
        &self,
        candidates: &[String],
        expected_sha256: &str,
        expected_len: u64,
        max_bytes: u64,
    ) -> Result<Vec<u8>, EnrolCliError> {
        self.remote
            .read_target_verified(candidates, expected_sha256, expected_len, max_bytes)
    }

    fn take_captured_timestamp(&self) -> Option<Vec<u8>> {
        self.captured_timestamp.borrow_mut().take()
    }

    fn take_latest_rotated_root(&self) -> Option<Vec<u8>> {
        self.captured_root.borrow_mut().take()
    }

    fn take_last_error(&self) -> Option<EnrolCliError> {
        self.last_error.borrow_mut().take()
    }
}

pub(crate) fn capture_origin_err<T>(
    slot: &RefCell<Option<EnrolCliError>>,
    res: Result<T, EnrolCliError>,
) -> Result<T, UpdateError> {
    res.map_err(|err| {
        let msg = err.to_string();
        *slot.borrow_mut() = Some(err);
        UpdateError::MalformedMetadata(msg)
    })
}

pub(crate) fn record_captured_metadata(
    rel_path: &str,
    found: &Option<Vec<u8>>,
    captured_timestamp: &RefCell<Option<Vec<u8>>>,
    captured_root: &RefCell<Option<Vec<u8>>>,
) {
    if let Some(bytes) = found {
        if is_timestamp_rel(rel_path) {
            *captured_timestamp.borrow_mut() = Some(bytes.clone());
        } else if parse_versioned_root_rel(rel_path.trim_start_matches('/')).is_some() {
            *captured_root.borrow_mut() = Some(bytes.clone());
        }
    }
}

pub(crate) fn read_metadata_with_fallbacks<F, R>(
    rel_path: &str,
    policy: SnapshotLayoutPolicy,
    probe: F,
    read_root_json: R,
) -> Result<Option<Vec<u8>>, EnrolCliError>
where
    F: Fn(&str) -> Result<Option<Vec<u8>>, EnrolCliError>,
    R: Fn() -> Result<Option<Vec<u8>>, EnrolCliError>,
{
    let clean = rel_path.trim_start_matches('/');
    for candidate in metadata_probe_paths(clean, policy) {
        if let Some(bytes) = probe(&candidate)? {
            return Ok(Some(bytes));
        }
    }
    if let Some(wanted_ver) = parse_versioned_root_rel(clean)
        && let Some(root_bytes) = read_root_json()?
        && let Ok(parsed) = serde_json::from_slice::<SignedMetadata<RootMetadata>>(&root_bytes)
        && parsed.signed.version == wanted_ver
    {
        return Ok(Some(root_bytes));
    }
    Ok(None)
}

pub(crate) fn is_timestamp_rel(rel: &str) -> bool {
    rel.trim_start_matches('/') == "timestamp.json"
}

pub(crate) fn build_target_candidates(
    rel: &str,
    sha256: &str,
    policy: SnapshotLayoutPolicy,
) -> Result<Vec<String>, UpdateError> {
    match policy {
        SnapshotLayoutPolicy::StrictConsistent => {
            let consistent = consistent_target_path(rel, sha256)?;
            Ok(vec![format!("targets/{consistent}"), consistent])
        }
        SnapshotLayoutPolicy::Unprefixed => Ok(vec![format!("targets/{rel}"), rel.to_owned()]),
        SnapshotLayoutPolicy::AutoDetect => {
            let consistent = consistent_target_path(rel, sha256)?;
            Ok(vec![
                format!("targets/{consistent}"),
                consistent,
                format!("targets/{rel}"),
                rel.to_owned(),
            ])
        }
    }
}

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
        .filter(|(_, desc)| {
            desc.pack_kind == PackKind::Binary
                && desc.signer_class == SignerClass::ProjectBinaries
                && desc.role == TufRole::Binaries
                && desc.version.trim_start_matches('v') == wanted_version
        })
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

pub(crate) fn verify_descriptor_digest_len(
    rel: &str,
    expected_sha256: &str,
    expected_len: u64,
    bytes: &[u8],
) -> Result<(), EnrolCliError> {
    let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let actual_sha = canonical_sha256(bytes);
    if actual_len != expected_len
        || !constant_time_eq(actual_sha.as_bytes(), expected_sha256.as_bytes())
    {
        return Err(verify_err(format!(
            "TUF digest/length mismatch for `{rel}`"
        )));
    }
    Ok(())
}

fn metadata_probe_paths(rel: &str, policy: SnapshotLayoutPolicy) -> Vec<String> {
    let mut out = vec![format!("tuf/{rel}"), rel.to_owned()];
    if policy == SnapshotLayoutPolicy::AutoDetect
        && let Some(unprefixed) = strip_consistent_sha256_prefix(rel)
    {
        out.push(format!("tuf/{unprefixed}"));
        out.push(unprefixed.to_owned());
    }
    out
}

fn strip_consistent_sha256_prefix(rel: &str) -> Option<&str> {
    let (prefix, rest) = rel.split_once('.')?;
    if prefix.len() == 64 && prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(rest)
    } else {
        None
    }
}

pub(crate) fn parse_versioned_root_rel(rel: &str) -> Option<u64> {
    rel.strip_suffix(".root.json")?.parse::<u64>().ok()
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
