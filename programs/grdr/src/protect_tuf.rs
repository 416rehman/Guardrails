// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! TUF mirror and configured HTTPS update-source resolution for `grdr protect`.

use std::fs;
use std::io::Read as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use grdr_crypto::constant_time_eq;
use grdr_ports::dist::EMBEDDED_DIST_TOML;
use grdr_update::{
    ReleasePublishStatus, RootMetadata, SignedMetadata, SignedRolloutPlan, SnapshotMetadata,
    TargetDescriptor, TargetsMetadata, TimestampMetadata, TufRole, UpdateTrust, canonical_sha256,
};
use jiff::Timestamp;
use reqwest::Url;

use crate::airgap::airgap_mirror::parse_json_signed;
use crate::airgap::verify_artefact_tuf::load_pinned_tuf_root;
use crate::airgap_limits::airgap_limits;
use crate::egress::{check_destination_allowed, parse_endpoint_host_port};
use crate::enrol::{EnrolCliError, ProtectOptions};
use crate::enrol_state::load_enrolment_root_pins;
use crate::fs_safe::{atomic_write_bytes, is_regular_file_nofollow, read_bounded_regular};
use crate::protect_source::{
    HostPackagePlatform, TempStagingGuard, VerifiedProtectPackage, check_regular_non_symlink,
    expected_extensions_label, matching_platform_for_file, no_package_source_error,
    stage_verified_package, verify_err, verify_from_source,
};
use crate::tar_archive::{read_tar_file, validate_archive_rel_path};

const DEPLOY_INITIAL_TUF_ROOT: &str = include_str!("../../../deploy/release/tuf/1.root.json");
const MAX_HTTP_TIMEOUT_SECS: u64 = 30;

pub(crate) fn verify_package_in_tuf_mirror(
    source: &Path,
    opts: &ProtectOptions,
) -> Result<VerifiedProtectPackage, EnrolCliError> {
    let meta = fs::symlink_metadata(source).map_err(verify_err)?;
    if meta.is_dir() {
        return verify_package_in_tuf_dir(source, None, opts, "offline bundle directory");
    }
    let staging = TempStagingGuard::create("mirror-tar")?;
    let entries = read_tar_file(source).map_err(verify_err)?;
    let limits = airgap_limits().map_err(verify_err)?;
    let mut total_bytes: u64 = 0;
    for entry in entries {
        validate_archive_rel_path(&entry.path).map_err(verify_err)?;
        total_bytes = total_bytes
            .checked_add(u64::try_from(entry.bytes.len()).unwrap_or(u64::MAX))
            .ok_or_else(|| verify_err("mirror archive size overflow"))?;
        if total_bytes > limits.max_artefact_bytes {
            return Err(verify_err("mirror archive exceeds size bound"));
        }
        let dest = staging.dir.join(&entry.path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(verify_err)?;
        }
        atomic_write_bytes(&dest, &entry.bytes, false).map_err(verify_err)?;
    }
    verify_package_in_tuf_dir(
        &staging.dir.clone(),
        Some(staging),
        opts,
        "offline mirror archive",
    )
}

pub(crate) fn resolve_from_configured_update_source(
    opts: &ProtectOptions,
) -> Result<VerifiedProtectPackage, EnrolCliError> {
    let cfg = load_protect_install_config(opts.state_dir.as_deref());
    if cfg.updates_enabled == Some(false)
        || cfg.update_authority == Some(crate::version::UpdateAuthorityKind::Managed)
    {
        return Err(no_package_source_error());
    }
    let configured_source = if let Some(src) = cfg.updates_source.clone() {
        src
    } else if cfg.updates_enabled == Some(true) {
        embedded_tuf_origin_from_dist()?
    } else {
        return Err(no_package_source_error());
    };

    if !configured_source.contains("://") {
        let local_path = PathBuf::from(&configured_source);
        let mut local_opts = opts.clone();
        if local_opts.expected_fingerprint.is_none() {
            local_opts.expected_fingerprint = cfg.updates_root_fingerprint.clone();
        }
        return verify_from_source(&local_path, &local_opts);
    }

    fetch_and_verify_remote_tuf_package(&configured_source, &cfg.updates_root_fingerprint, opts)
}

fn load_protect_install_config(state_dir: Option<&Path>) -> crate::version::LocalInstallConfig {
    if let Some(dir) = state_dir {
        let candidate = dir.join("install.toml");
        if let Ok(raw) = crate::fs_safe::read_bounded_utf8(&candidate, 64 * 1024) {
            return crate::version::parse_install_toml_minimal(&raw);
        }
        return crate::version::LocalInstallConfig::default();
    }
    crate::version::load_local_install_config(crate::cli_term::detect_install_profile(), None)
}

fn embedded_tuf_origin_from_dist() -> Result<String, EnrolCliError> {
    let mut in_endpoints = false;
    for line in EMBEDDED_DIST_TOML.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') {
            in_endpoints = trimmed == "[endpoints]";
            continue;
        }
        if in_endpoints
            && let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == "tuf_metadata_origin"
        {
            return Ok(v.trim().trim_matches('"').to_owned());
        }
    }
    Err(no_package_source_error())
}

fn resolve_tuf_root_for_dir(
    dir: &Path,
    opts: &ProtectOptions,
    now: Timestamp,
) -> Result<SignedMetadata<RootMetadata>, EnrolCliError> {
    if let Some(root_path) = opts.root.as_deref() {
        return load_pinned_tuf_root(root_path, opts.expected_fingerprint.as_deref(), now)
            .map(|p| p.metadata)
            .map_err(verify_err);
    }
    let dir_root = dir.join("tuf/root.json");
    let has_dir_root = is_regular_file_nofollow(&dir_root).ok() == Some(true);
    if has_dir_root
        && let Some(sd) = opts.state_dir.as_deref()
        && let Ok(pins) = load_enrolment_root_pins(sd)
        && let Some(fp) = pins.project_root_fingerprint
    {
        return load_pinned_tuf_root(&dir_root, Some(&fp), now)
            .map(|p| p.metadata)
            .map_err(verify_err);
    }
    if has_dir_root && let Some(expected_fp) = opts.expected_fingerprint.as_deref() {
        return load_pinned_tuf_root(&dir_root, Some(expected_fp), now)
            .map(|p| p.metadata)
            .map_err(verify_err);
    }
    parse_json_signed(
        DEPLOY_INITIAL_TUF_ROOT.as_bytes(),
        "embedded initial TUF root",
    )
    .map_err(verify_err)
}

fn resolve_verified_tuf_target_in_dir(
    dir: &Path,
    opts: &ProtectOptions,
) -> Result<(String, TargetDescriptor), EnrolCliError> {
    let limits = airgap_limits().map_err(verify_err)?;
    let now = Timestamp::now();
    let root = resolve_tuf_root_for_dir(dir, opts, now)?;
    let read_tuf = |rel: &str| -> Result<Vec<u8>, EnrolCliError> {
        read_bounded_regular(&dir.join(rel), limits.max_mirror_json_bytes)
            .map_err(|e| verify_err(format!("read {rel}: {e}")))
    };
    let timestamp: SignedMetadata<TimestampMetadata> =
        parse_json_signed(&read_tuf("tuf/timestamp.json")?, "timestamp.json")
            .map_err(verify_err)?;
    let snapshot: SignedMetadata<SnapshotMetadata> =
        parse_json_signed(&read_tuf("tuf/snapshot.json")?, "snapshot.json").map_err(verify_err)?;
    let targets: SignedMetadata<TargetsMetadata> =
        parse_json_signed(&read_tuf("tuf/targets.json")?, "targets.json").map_err(verify_err)?;
    let binaries: Option<SignedMetadata<TargetsMetadata>> =
        if snapshot.signed.meta.contains_key(&TufRole::Binaries) {
            Some(
                parse_json_signed(&read_tuf("tuf/binaries.json")?, "binaries.json")
                    .map_err(verify_err)?,
            )
        } else {
            None
        };

    let mut trust = UpdateTrust::new(root, now).map_err(verify_err)?;
    trust
        .verify_project_chain(
            &timestamp,
            &snapshot,
            &targets,
            binaries.as_ref(),
            None,
            now,
        )
        .map_err(verify_err)?;

    if snapshot.signed.meta.contains_key(&TufRole::Rollout) {
        let plan: SignedMetadata<SignedRolloutPlan> =
            parse_json_signed(&read_tuf("tuf/rollout.json")?, "rollout.json")
                .map_err(verify_err)?;
        trust
            .verify_rollout_plan(&plan, &snapshot, now)
            .map_err(verify_err)?;
        if matches!(
            plan.signed.publish_status,
            ReleasePublishStatus::Halted | ReleasePublishStatus::Withdrawn
        ) {
            let reason = plan
                .signed
                .halted_reason
                .unwrap_or_else(|| "release halted by TUF rollout metadata".to_owned());
            return Err(verify_err(reason));
        }
    }

    pick_tuf_package_descriptor(
        binaries.as_ref().map(|b| &b.signed.targets),
        &targets.signed.targets,
    )
}

fn verify_package_in_tuf_dir(
    dir: &Path,
    staging: Option<TempStagingGuard>,
    opts: &ProtectOptions,
    source_label: &'static str,
) -> Result<VerifiedProtectPackage, EnrolCliError> {
    let limits = airgap_limits().map_err(verify_err)?;
    let (target_rel, descriptor) = resolve_verified_tuf_target_in_dir(dir, opts)?;
    validate_archive_rel_path(&target_rel).map_err(verify_err)?;
    let pkg_path = resolve_local_tuf_target_file(dir, &target_rel, &descriptor)?;
    check_regular_non_symlink(&pkg_path, "TUF target package")?;
    let pkg_bytes =
        read_bounded_regular(&pkg_path, limits.max_artefact_bytes).map_err(verify_err)?;
    verify_descriptor_matches(&target_rel, &descriptor, &pkg_bytes)?;

    stage_verified_package(
        &pkg_path,
        descriptor.sha256,
        source_label,
        dir.display().to_string(),
        format!("tuf target `{target_rel}`"),
        staging,
    )
}

fn resolve_local_tuf_target_file(
    dir: &Path,
    target_rel: &str,
    descriptor: &TargetDescriptor,
) -> Result<PathBuf, EnrolCliError> {
    let mut candidates = vec![dir.join(target_rel), dir.join("targets").join(target_rel)];
    if let Ok(hashed) = grdr_update::mirror::consistent_target_path(target_rel, &descriptor.sha256)
    {
        candidates.push(dir.join("targets").join(&hashed));
        candidates.push(dir.join(&hashed));
    }
    for candidate in &candidates {
        if is_regular_file_nofollow(candidate).ok() == Some(true) {
            return Ok(candidate.clone());
        }
    }
    Err(verify_err(format!(
        "verified TUF target `{target_rel}` is missing under `{}`",
        dir.display()
    )))
}

fn pick_tuf_package_descriptor(
    binaries: Option<&std::collections::BTreeMap<String, TargetDescriptor>>,
    targets: &std::collections::BTreeMap<String, TargetDescriptor>,
) -> Result<(String, TargetDescriptor), EnrolCliError> {
    let candidates = HostPackagePlatform::current_candidates();
    for map in [binaries, Some(targets)].into_iter().flatten() {
        let mut matched: Vec<(&String, &TargetDescriptor)> = map
            .iter()
            .filter(|(rel, _)| {
                HostPackagePlatform::from_filename(rel)
                    .is_some_and(|plat| candidates.contains(&plat))
            })
            .collect();
        matched.sort_by_key(|(rel, _)| *rel);
        if let Some((rel, desc)) = matched.into_iter().next() {
            return Ok((rel.clone(), desc.clone()));
        }
    }
    Err(verify_err(format!(
        "TUF targets do not contain a system package for this operating system ({})",
        expected_extensions_label(candidates)
    )))
}

fn verify_descriptor_matches(
    rel: &str,
    desc: &TargetDescriptor,
    bytes: &[u8],
) -> Result<(), EnrolCliError> {
    let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let actual_sha = canonical_sha256(bytes);
    if actual_len != desc.length || !constant_time_eq(actual_sha.as_bytes(), desc.sha256.as_bytes())
    {
        return Err(verify_err(format!(
            "TUF digest/length mismatch for `{rel}`"
        )));
    }
    Ok(())
}

fn fetch_and_verify_remote_tuf_package(
    origin: &str,
    cfg_fingerprint: &Option<String>,
    opts: &ProtectOptions,
) -> Result<VerifiedProtectPackage, EnrolCliError> {
    validate_remote_update_origin(origin, opts)?;
    let limits = airgap_limits().map_err(verify_err)?;
    let client = reqwest::blocking::Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(MAX_HTTP_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(verify_err)?;

    let staging = TempStagingGuard::create("remote-tuf")?;
    fs::create_dir_all(staging.dir.join("tuf")).map_err(verify_err)?;
    let base = origin.trim_end_matches('/');

    for meta_file in [
        "tuf/timestamp.json",
        "tuf/snapshot.json",
        "tuf/targets.json",
    ] {
        let bytes = fetch_bounded_https(
            &client,
            &format!("{base}/{meta_file}"),
            limits.max_mirror_json_bytes,
        )?;
        atomic_write_bytes(&staging.dir.join(meta_file), &bytes, false).map_err(verify_err)?;
    }
    let snap: SignedMetadata<SnapshotMetadata> = parse_json_signed(
        &fs::read(staging.dir.join("tuf/snapshot.json")).map_err(verify_err)?,
        "snapshot.json",
    )
    .map_err(verify_err)?;
    for (role, path) in [
        (TufRole::Binaries, "tuf/binaries.json"),
        (TufRole::Rollout, "tuf/rollout.json"),
    ] {
        if snap.signed.meta.contains_key(&role) {
            let bytes = fetch_bounded_https(
                &client,
                &format!("{base}/{path}"),
                limits.max_mirror_json_bytes,
            )?;
            atomic_write_bytes(&staging.dir.join(path), &bytes, false).map_err(verify_err)?;
        }
    }

    let mut verify_opts = opts.clone();
    if verify_opts.expected_fingerprint.is_none() {
        verify_opts.expected_fingerprint = cfg_fingerprint.clone();
    }
    let (target_rel, descriptor) = resolve_verified_tuf_target_in_dir(&staging.dir, &verify_opts)?;
    validate_archive_rel_path(&target_rel).map_err(verify_err)?;
    let pkg_bytes = fetch_bounded_https(
        &client,
        &format!("{base}/{}", target_rel.trim_start_matches('/')),
        limits.max_artefact_bytes,
    )?;
    verify_descriptor_matches(&target_rel, &descriptor, &pkg_bytes)?;
    let pkg_dest = staging.dir.join(&target_rel);
    if let Some(parent) = pkg_dest.parent() {
        fs::create_dir_all(parent).map_err(verify_err)?;
    }
    atomic_write_bytes(&pkg_dest, &pkg_bytes, false).map_err(verify_err)?;
    let _ = matching_platform_for_file(&pkg_dest)?;

    stage_verified_package(
        &pkg_dest,
        descriptor.sha256,
        "configured update source",
        origin.to_owned(),
        format!("tuf target `{target_rel}`"),
        Some(staging),
    )
}

fn validate_remote_update_origin(origin: &str, opts: &ProtectOptions) -> Result<(), EnrolCliError> {
    let parsed =
        Url::parse(origin).map_err(|e| verify_err(format!("invalid update source URL: {e}")))?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(verify_err(
            "configured update source URL must use clean `https://` without credentials, query, or fragment",
        ));
    }
    let (host, _) = parse_endpoint_host_port(origin).map_err(verify_err)?;
    check_destination_allowed(opts.network_mode, &opts.allow, &host, "updates.sources")
        .map_err(|e| verify_err(e.to_string()))?;
    if is_forbidden_update_host(&host) {
        return Err(verify_err(format!(
            "configured update source host `{host}` is blocked by SSRF guard"
        )));
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && is_blocked_ip(ip)
    {
        return Err(verify_err(format!(
            "configured update source address `{ip}` is blocked by SSRF guard"
        )));
    }
    Ok(())
}

fn fetch_bounded_https(
    client: &reqwest::blocking::Client,
    url: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, EnrolCliError> {
    let resp = client
        .get(url)
        .send()
        .map_err(|e| verify_err(format!("fetch `{url}` failed: {e}")))?
        .error_for_status()
        .map_err(|e| verify_err(format!("fetch `{url}` returned error: {e}")))?;
    let mut out = Vec::new();
    resp.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| verify_err(format!("read `{url}` failed: {e}")))?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(verify_err(format!(
            "download from `{url}` exceeds {max_bytes} byte limit"
        )));
    }
    Ok(out)
}

fn is_forbidden_update_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    matches!(
        h.as_str(),
        "localhost"
            | "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || h.ends_with(".localhost")
        || h.ends_with(".local")
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (a == 100 && (b & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            let [seg0, ..] = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|m| is_blocked_ip(IpAddr::V4(m)))
        }
    }
}
