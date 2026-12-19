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
    PackKind, RootMetadata, SignedMetadata, TargetDescriptor, UpdateError, canonical_sha256,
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

pub(crate) fn pick_tuf_package_descriptor(
    binaries: Option<&BTreeMap<String, TargetDescriptor>>,
    targets: &BTreeMap<String, TargetDescriptor>,
) -> Result<(String, TargetDescriptor), EnrolCliError> {
    pick_tuf_package_for(
        binaries,
        targets,
        HostPackagePlatform::current_candidates(),
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH,
    )
}

fn arch_family(token: &str) -> Option<&'static str> {
    match token {
        "x86_64" | "amd64" | "x64" => Some("x86_64"),
        "aarch64" | "arm64" => Some("aarch64"),
        "i686" | "i386" | "x86" => Some("x86"),
        "armv7" | "armhf" | "armv7l" => Some("arm"),
        "riscv64" => Some("riscv64"),
        _ => None,
    }
}

fn name_matches_host_arch(rel: &str, host_arch: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    let mut declared = name
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter_map(|part| arch_family(part).or_else(|| part.split('_').find_map(arch_family)))
        .peekable();
    if declared.peek().is_none() {
        return true;
    }
    let host = arch_family(host_arch).unwrap_or(host_arch);
    declared.any(|family| family == host)
}

fn pick_tuf_package_for(
    binaries: Option<&BTreeMap<String, TargetDescriptor>>,
    targets: &BTreeMap<String, TargetDescriptor>,
    candidates: &[HostPackagePlatform],
    version: &str,
    host_arch: &str,
) -> Result<(String, TargetDescriptor), EnrolCliError> {
    let wanted_version = version.trim_start_matches('v');
    for (map, binaries_role) in [(binaries, true), (Some(targets), false)]
        .into_iter()
        .filter_map(|(map, binaries_role)| map.map(|m| (m, binaries_role)))
    {
        let eligible: Vec<(HostPackagePlatform, &String, &TargetDescriptor)> = map
            .iter()
            .filter(|(_, desc)| {
                // Root separation lets only the binaries role carry `Binary` descriptors, so a
                // package listed there must say it is one; the plain targets role is the
                // fallback for mirrors that publish no binaries role.
                (!binaries_role || desc.pack_kind == PackKind::Binary)
                    && desc.version.trim_start_matches('v') == wanted_version
            })
            .filter(|(rel, _)| name_matches_host_arch(rel, host_arch))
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
                        "TUF targets hold several `{}` packages for release {wanted_version} on this architecture; refusing to guess",
                        wanted.extension()
                    )));
                }
                _ => {}
            }
        }
    }
    Err(verify_err(format!(
        "TUF targets do not contain a Protected system package for release {wanted_version} on this operating system and architecture ({})",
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
    use grdr_update::{SignerClass, TufRole};

    const VERSION: &str = "0.3.0";

    fn desc(kind: PackKind, version: &str) -> TargetDescriptor {
        TargetDescriptor {
            role: TufRole::Targets,
            pack_kind: kind,
            signer_class: SignerClass::ProjectContent,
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
        targets: &BTreeMap<String, TargetDescriptor>,
        candidates: &[HostPackagePlatform],
        arch: &str,
    ) -> Result<String, EnrolCliError> {
        pick_tuf_package_for(None, targets, candidates, VERSION, arch).map(|(rel, _)| rel)
    }

    fn pick_binaries(
        binaries: &BTreeMap<String, TargetDescriptor>,
        candidates: &[HostPackagePlatform],
    ) -> Result<String, EnrolCliError> {
        pick_tuf_package_for(
            Some(binaries),
            &BTreeMap::new(),
            candidates,
            VERSION,
            "x86_64",
        )
        .map(|(rel, _)| rel)
    }

    #[test]
    fn picks_matching_release_over_older_one_that_sorts_first() {
        let t = map(&[
            ("a/grdr-0.2.0.msi", PackKind::SchemaPolicy, "0.2.0"),
            ("b/grdr-0.3.0.msi", PackKind::SchemaPolicy, "0.3.0"),
        ]);
        assert_eq!(
            pick(&t, &[HostPackagePlatform::Windows], "x86_64").unwrap(),
            "b/grdr-0.3.0.msi"
        );
    }

    #[test]
    fn binaries_role_entries_must_declare_the_binary_pack_kind() {
        let wrong = map(&[("a/grdr.msi", PackKind::SchemaPolicy, VERSION)]);
        assert!(pick_binaries(&wrong, &[HostPackagePlatform::Windows]).is_err());
        let right = map(&[("a/grdr.msi", PackKind::Binary, VERSION)]);
        assert_eq!(
            pick_binaries(&right, &[HostPackagePlatform::Windows]).unwrap(),
            "a/grdr.msi"
        );
    }

    #[test]
    fn skips_other_architectures() {
        let t = map(&[
            ("grdr-arm64.msi", PackKind::SchemaPolicy, VERSION),
            ("grdr-x64.msi", PackKind::SchemaPolicy, VERSION),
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
    fn follows_candidate_order_so_rpm_hosts_never_get_deb() {
        let t = map(&[
            ("grdr_0.3.0_amd64.deb", PackKind::SchemaPolicy, VERSION),
            ("grdr-0.3.0.x86_64.rpm", PackKind::SchemaPolicy, VERSION),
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
            ("one/grdr.msi", PackKind::SchemaPolicy, VERSION),
            ("two/grdr.msi", PackKind::SchemaPolicy, VERSION),
        ]);
        assert!(pick(&t, &[HostPackagePlatform::Windows], "x86_64").is_err());
    }
}
