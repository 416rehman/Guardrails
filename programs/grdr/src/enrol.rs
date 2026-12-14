// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Endpoint enrolment and profile lifecycle transitions (`grdr join`, `grdr leave`, `grdr protect`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use grdr_model::enrolment::{CaptureLevel, DeviceLifecycleState, FleetTrust, InstallModeRecord};
use jiff::Timestamp;

use crate::airgap::airgap_verify_flow::{
    AirgapVerifyRequest, PendingAirgapState, verify_airgap_tar_deferred,
};
use crate::cli_contract::emit_json_success;
use crate::cli_term::ExitStatusCode;
use crate::egress::{NetworkMode, check_destination_allowed, parse_endpoint_host_port};
use crate::enrol_output::{print_enrol_error, print_lifecycle_output};
use crate::enrol_state::{
    consume_enrol_credential, count_local_audit_entries, delete_enrol_credential,
    discover_final_policy_rules, load_enrolled_server, load_or_init_state, resolve_state_dir,
    save_state,
};
use crate::protect_install::{OsProtectHost, ProtectHost};
use crate::protect_source::resolve_verified_protect_package;

const CODE_ENROL_INVALID: &str = "GRDR-ENROL-0001";
const CODE_ENROL_PROTECT_NO_SOURCE: &str = "GRDR-ENROL-0006";
const CODE_ENROL_PROTECT_VERIFY: &str = "GRDR-ENROL-0007";
const CODE_ENROL_PROTECT_ACTIVATE: &str = "GRDR-ENROL-0008";

#[derive(Debug, Clone)]
pub struct JoinOptions {
    pub server: String,
    pub enrol_file: Option<PathBuf>,
    pub readers: Vec<String>,
    pub packs_dir: Option<PathBuf>,
    pub backfill: bool,
    pub network_mode: NetworkMode,
    pub allow_patterns: Vec<String>,
    pub state_dir: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct ProtectOptions {
    pub package: Option<PathBuf>,
    pub from: Option<PathBuf>,
    pub bundle: Option<PathBuf>,
    pub trusted_root: Option<PathBuf>,
    pub trusted_root_sha256: Option<String>,
    pub accept_terms: Option<String>,
    pub expected_fingerprint: Option<String>,
    pub root: Option<PathBuf>,
    pub tuf_timestamp: Option<PathBuf>,
    pub tuf_snapshot: Option<PathBuf>,
    pub tuf_targets: Option<PathBuf>,
    pub platform_sig: Option<PathBuf>,
    pub network_mode: NetworkMode,
    pub allow: Vec<String>,
    pub state_dir: Option<PathBuf>,
    pub apply: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectOutcome {
    pub applied: bool,
    pub install_mode: Option<InstallModeRecord>,
    pub source_label: &'static str,
    pub source_display: String,
    pub package_sha256: String,
    pub verification_detail: String,
}

#[derive(serde::Serialize)]
struct ProtectJsonPayload<'a> {
    applied: bool,
    install_profile: Option<grdr_model::InstallProfile>,
    service_confirmed: bool,
    source: &'a str,
    source_location: &'a str,
    package_sha256: &'a str,
    verification: &'a str,
    device_id: Option<&'a str>,
    daemon_version: Option<&'a str>,
    next_step: Option<&'static str>,
}

#[derive(Debug, Clone, Args)]
pub struct JoinCliArgs {
    pub server: String,
    #[arg(long)]
    pub enrol_file: Option<PathBuf>,
    #[arg(long = "reader")]
    pub readers: Vec<String>,
    #[arg(long)]
    pub packs_dir: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    pub backfill: bool,
    #[arg(long, value_enum, default_value_t = NetworkMode::Standard)]
    pub network_mode: NetworkMode,
    #[arg(long = "allow")]
    pub allow: Vec<String>,
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct LeaveCliArgs {
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ProtectCliArgs {
    #[arg(long)]
    pub package: Option<PathBuf>,
    #[arg(long)]
    pub from: Option<PathBuf>,
    #[arg(long)]
    pub bundle: Option<PathBuf>,
    #[arg(long)]
    pub trusted_root: Option<PathBuf>,
    #[arg(long)]
    pub trusted_root_sha256: Option<String>,
    #[arg(long)]
    pub accept_terms: Option<String>,
    #[arg(long)]
    pub expected_fingerprint: Option<String>,
    #[arg(long)]
    pub root: Option<PathBuf>,
    #[arg(long)]
    pub tuf_timestamp: Option<PathBuf>,
    #[arg(long)]
    pub tuf_snapshot: Option<PathBuf>,
    #[arg(long)]
    pub tuf_targets: Option<PathBuf>,
    #[arg(long)]
    pub platform_sig: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = NetworkMode::Standard)]
    pub network_mode: NetworkMode,
    #[arg(long = "allow")]
    pub allow: Vec<String>,
    #[arg(long, default_value_t = false)]
    pub apply: bool,
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnrolCliError {
    #[error("{CODE_ENROL_INVALID}: I/O error on `{path}`: {detail}")]
    Io { path: String, detail: String },
    #[error("{CODE_ENROL_INVALID}: {0}")]
    Invalid(String),
    #[error("{CODE_ENROL_PROTECT_NO_SOURCE}: {0}")]
    ProtectSourceUnavailable(String),
    #[error("{CODE_ENROL_PROTECT_VERIFY}: {0}")]
    ProtectVerificationFailed(String),
    #[error("{CODE_ENROL_PROTECT_ACTIVATE}: {0}")]
    ProtectActivationFailed(String),
    #[error("{code}: {detail}")]
    ProtectRefused { code: &'static str, detail: String },
    #[error("{code}: {detail}")]
    ProtectUnreachable { code: &'static str, detail: String },
    #[error("{0}")]
    Egress(#[from] crate::egress::EgressError),
}

impl Default for ProtectOptions {
    fn default() -> Self {
        Self {
            package: None,
            from: None,
            bundle: None,
            trusted_root: None,
            trusted_root_sha256: None,
            accept_terms: None,
            expected_fingerprint: None,
            root: None,
            tuf_timestamp: None,
            tuf_snapshot: None,
            tuf_targets: None,
            platform_sig: None,
            network_mode: NetworkMode::Standard,
            allow: Vec::new(),
            state_dir: None,
            apply: false,
        }
    }
}

pub fn handle_join_args(args: JoinCliArgs) -> ExitCode {
    run_join_command(
        &JoinOptions {
            server: args.server,
            enrol_file: args.enrol_file,
            readers: args.readers,
            packs_dir: args.packs_dir,
            backfill: args.backfill,
            network_mode: args.network_mode,
            allow_patterns: args.allow,
            state_dir: args.state_dir,
        },
        args.json,
    )
}

pub fn handle_leave_args(args: LeaveCliArgs) -> ExitCode {
    run_leave_command(args.state_dir.as_deref(), args.json)
}

pub fn handle_protect_args(args: ProtectCliArgs) -> ExitCode {
    run_protect_command(
        &ProtectOptions {
            package: args.package,
            from: args.from,
            bundle: args.bundle,
            trusted_root: args.trusted_root,
            trusted_root_sha256: args.trusted_root_sha256,
            accept_terms: args.accept_terms,
            expected_fingerprint: args.expected_fingerprint,
            root: args.root,
            tuf_timestamp: args.tuf_timestamp,
            tuf_snapshot: args.tuf_snapshot,
            tuf_targets: args.tuf_targets,
            platform_sig: args.platform_sig,
            network_mode: args.network_mode,
            allow: args.allow,
            state_dir: args.state_dir,
            apply: args.apply,
        },
        args.json,
    )
}

pub fn load_enrolment_summary(state_dir: Option<&Path>) -> Option<String> {
    load_enrolled_server(state_dir)
}

pub fn run_join_command(opts: &JoinOptions, json: bool) -> ExitCode {
    match execute_join(opts) {
        Ok(state) => print_lifecycle_output("enrol.join", &state, json),
        Err(err) => print_enrol_error("enrol.join", &err, json),
    }
}

pub fn run_leave_command(state_dir: Option<&Path>, json: bool) -> ExitCode {
    match execute_leave(state_dir) {
        Ok(state) => print_lifecycle_output("enrol.leave", &state, json),
        Err(err) => print_enrol_error("enrol.leave", &err, json),
    }
}

pub fn run_protect_command(opts: &ProtectOptions, json: bool) -> ExitCode {
    match execute_protect(opts) {
        Ok(outcome) => {
            if json {
                let payload = ProtectJsonPayload {
                    applied: outcome.applied,
                    install_profile: outcome.install_mode.as_ref().map(|m| m.install_profile),
                    service_confirmed: outcome.install_mode.is_some(),
                    source: outcome.source_label,
                    source_location: &outcome.source_display,
                    package_sha256: &outcome.package_sha256,
                    verification: &outcome.verification_detail,
                    device_id: outcome.install_mode.as_ref().map(|m| m.device_id.as_str()),
                    daemon_version: outcome
                        .install_mode
                        .as_ref()
                        .map(|m| m.daemon_version.as_str()),
                    next_step: (!outcome.applied).then_some(
                        "Run `grdr protect --apply` to install and activate Protected mode.",
                    ),
                };
                return emit_json_success("enrol.protect", &payload, None, ExitStatusCode::Success);
            }
            if outcome.applied {
                println!(
                    "Protected mode is active (verified from {}; daemon confirms Protected).",
                    outcome.source_label
                );
            } else {
                println!(
                    "Verified system package from {} ({}; sha256 {}). Pass `--apply` to install and activate Protected mode.",
                    outcome.source_label, outcome.source_display, outcome.package_sha256
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => print_enrol_error("enrol.protect", &err, json),
    }
}

pub fn execute_join(opts: &JoinOptions) -> Result<DeviceLifecycleState, EnrolCliError> {
    let server = crate::enrol_tls::https_origin(&opts.server)?
        .origin()
        .ascii_serialization();
    let (host, _) = parse_endpoint_host_port(&server)?;
    check_destination_allowed(
        opts.network_mode,
        &opts.allow_patterns,
        &host,
        "enrolment.server_url",
    )?;

    let locked_from_packs = discover_final_policy_rules(opts.packs_dir.as_deref());
    let consumed = consume_enrol_credential(
        opts.enrol_file.as_deref(),
        &opts.server,
        &opts.readers,
        locked_from_packs,
    )?;

    let dir = resolve_state_dir(opts.state_dir.as_deref())?;
    let current = load_or_init_state(&dir)?;
    let history_count = count_local_audit_entries(&dir);
    let now = Timestamp::now();

    let local_org_id = match current {
        DeviceLifecycleState::Standalone { local_org_id, .. } => local_org_id,
        DeviceLifecycleState::Enrolled {
            local_org_alias, ..
        } => local_org_alias,
    };

    let next = DeviceLifecycleState::Enrolled {
        server_url: server,
        capture_level: CaptureLevel::Metadata,
        local_org_alias: local_org_id,
        server_org_id: consumed.server_org_id,
        readers: consumed.readers,
        locked_rules: consumed.locked_rules,
        backfill_audit: opts.backfill,
        enrolled_user: consumed.enrolled_user,
        history_preserved_entries: history_count,
        joined_at: now,
        project_root_fingerprint: consumed.project_root_fingerprint,
        deployment_root_fingerprint: consumed.deployment_root_fingerprint,
        fleet_trust: Box::new(FleetTrust {
            server_tls_anchors: consumed.server_tls_anchors,
            ..FleetTrust::default()
        }),
    };
    save_state(&dir, &next)?;
    if let Some(path) = opts.enrol_file.as_deref() {
        delete_enrol_credential(path).map_err(|err| {
            EnrolCliError::Invalid(format!(
                "enrolment saved, but the credential file could not be removed ({err})"
            ))
        })?;
    }
    Ok(next)
}

pub fn execute_leave(state_dir: Option<&Path>) -> Result<DeviceLifecycleState, EnrolCliError> {
    let dir = resolve_state_dir(state_dir)?;
    let current = load_or_init_state(&dir)?;
    let history_count = count_local_audit_entries(&dir);
    let now = Timestamp::now();

    let local_org_id = match current {
        DeviceLifecycleState::Enrolled {
            local_org_alias, ..
        } => local_org_alias,
        DeviceLifecycleState::Standalone { local_org_id, .. } => local_org_id,
    };

    let next = DeviceLifecycleState::Standalone {
        capture_level: CaptureLevel::Metadata,
        local_org_id,
        history_preserved_entries: history_count,
        updated_at: now,
    };
    save_state(&dir, &next)?;
    Ok(next)
}

pub fn execute_protect(opts: &ProtectOptions) -> Result<ProtectOutcome, EnrolCliError> {
    execute_protect_with_host(opts, &OsProtectHost)
}

pub fn execute_protect_with_host(
    opts: &ProtectOptions,
    host: &dyn ProtectHost,
) -> Result<ProtectOutcome, EnrolCliError> {
    let verified = resolve_verified_protect_package(opts)?;
    if !opts.apply {
        return Ok(ProtectOutcome {
            applied: false,
            install_mode: None,
            source_label: verified.source_label,
            source_display: verified.source_display,
            package_sha256: verified.package_sha256,
            verification_detail: verified.verification_detail,
        });
    }
    host.run_package_installer(&verified)?;
    let install_mode = host.confirm_service_protected()?;
    if let Some(pending) = verified.pending_commit {
        pending.commit()?;
    }
    Ok(ProtectOutcome {
        applied: true,
        install_mode: Some(install_mode),
        source_label: verified.source_label,
        source_display: verified.source_display,
        package_sha256: verified.package_sha256,
        verification_detail: verified.verification_detail,
    })
}

pub(crate) fn verify_protect_bundle_extracted(
    bundle: &Path,
    override_root: Option<&Path>,
    expected_fp: Option<&str>,
    state_dir: Option<&Path>,
    accept_terms: Option<&str>,
    extract_dir: &Path,
) -> Result<(String, Vec<String>, Option<PendingAirgapState>), EnrolCliError> {
    let (outcome, _manifest_sha, pending_state) =
        verify_airgap_tar_deferred(&AirgapVerifyRequest {
            override_root,
            expected_fingerprint: expected_fp,
            state_dir,
            accept_terms_digest: accept_terms,
            extract_dir: Some(extract_dir),
            ..AirgapVerifyRequest::new(bundle, "local-operator")
        })
        .map_err(crate::protect_source::map_airgap_err)?;
    let rel_paths = collect_regular_rel_paths(extract_dir, extract_dir)?;
    Ok((outcome.bundle_id, rel_paths, pending_state))
}

fn collect_regular_rel_paths(root: &Path, current: &Path) -> Result<Vec<String>, EnrolCliError> {
    let mut found = Vec::new();
    let entries = fs::read_dir(current).map_err(|e| EnrolCliError::Io {
        path: current.display().to_string(),
        detail: e.to_string(),
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| EnrolCliError::Io {
            path: current.display().to_string(),
            detail: e.to_string(),
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| EnrolCliError::Io {
            path: path.display().to_string(),
            detail: e.to_string(),
        })?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            found.extend(collect_regular_rel_paths(root, &path)?);
        } else if meta.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            found.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    found.sort();
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_leave_preserves_history_and_rejects_bad_origins() {
        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-enrol-{}", uuid::Uuid::now_v7().simple()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("audit.log.jsonl"), b"{\"seq\":1}\n{\"seq\":2}\n").unwrap();
        let enrol_tok = dir.join("enrol.txt");
        fs::write(&enrol_tok, b"airgap-deployment-anchor").unwrap();

        let http_err = execute_join(&JoinOptions {
            server: "http://server.airgap.test".into(),
            enrol_file: Some(enrol_tok.clone()),
            readers: vec![],
            packs_dir: None,
            backfill: false,
            network_mode: NetworkMode::Standard,
            allow_patterns: vec![],
            state_dir: Some(dir.clone()),
        });
        assert!(http_err.is_err());

        let imds_v6 = execute_join(&JoinOptions {
            server: "https://[::ffff:169.254.169.254]/latest".into(),
            enrol_file: Some(enrol_tok.clone()),
            readers: vec![],
            packs_dir: None,
            backfill: false,
            network_mode: NetworkMode::Standard,
            allow_patterns: vec![],
            state_dir: Some(dir.clone()),
        });
        assert!(imds_v6.is_err());

        let joined = execute_join(&JoinOptions {
            server: "https://server.airgap.test:8443".into(),
            enrol_file: Some(enrol_tok.clone()),
            readers: vec![],
            packs_dir: None,
            backfill: false,
            network_mode: NetworkMode::Isolated,
            allow_patterns: vec![".airgap.test".into()],
            state_dir: Some(dir.clone()),
        })
        .unwrap();
        assert!(matches!(
            joined,
            DeviceLifecycleState::Enrolled {
                history_preserved_entries: 2,
                ..
            }
        ));
        assert!(!enrol_tok.exists(), "enrol file must be deleted after join");

        let left = execute_leave(Some(&dir)).unwrap();
        assert!(matches!(
            left,
            DeviceLifecycleState::Standalone {
                history_preserved_entries: 2,
                ..
            }
        ));

        let bare_deb = dir.join("grdr.deb");
        fs::write(&bare_deb, b"bare-package").unwrap();
        let bad_protect = execute_protect(&ProtectOptions {
            from: Some(bare_deb),
            state_dir: Some(dir.clone()),
            ..ProtectOptions::default()
        });
        assert!(matches!(
            bad_protect,
            Err(EnrolCliError::ProtectVerificationFailed(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enrolment_record_keeps_the_keys_grdr_daemon_reads() {
        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-enrol-{}", uuid::Uuid::now_v7().simple()));
        fs::create_dir_all(&dir).unwrap();
        let enrol_tok = dir.join("enrol.txt");
        fs::write(&enrol_tok, b"airgap-deployment-anchor").unwrap();
        let joined = execute_join(&JoinOptions {
            server: "https://server.airgap.test:8443".into(),
            enrol_file: Some(enrol_tok),
            readers: vec![],
            packs_dir: None,
            backfill: false,
            network_mode: NetworkMode::Isolated,
            allow_patterns: vec![".airgap.test".into()],
            state_dir: Some(dir.clone()),
        })
        .unwrap();
        let written: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join("enrolment-state.json")).unwrap())
                .unwrap();
        assert_eq!(written["state"], "enrolled");
        assert_eq!(written["server_url"], "https://server.airgap.test:8443");
        assert!(written.get("deployment_id").is_none());
        assert!(written.get("pinned_keys").is_none());

        let DeviceLifecycleState::Enrolled {
            server_url,
            capture_level,
            local_org_alias,
            server_org_id,
            readers,
            locked_rules,
            backfill_audit,
            enrolled_user,
            history_preserved_entries,
            joined_at,
            project_root_fingerprint,
            deployment_root_fingerprint,
            ..
        } = joined
        else {
            panic!("join must enrol");
        };
        let pinned = DeviceLifecycleState::Enrolled {
            server_url,
            capture_level,
            local_org_alias,
            server_org_id,
            readers,
            locked_rules,
            backfill_audit,
            enrolled_user,
            history_preserved_entries,
            joined_at,
            project_root_fingerprint,
            deployment_root_fingerprint,
            fleet_trust: Box::new(FleetTrust {
                deployment_id: Some("dep-prod-1".into()),
                spki_pins: vec!["ab".repeat(32)],
                pinned_keys: vec![grdr_model::TrustedKeyInfo::new(
                    "fleet-k1",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    &[grdr_model::KeyPurpose::CheckinReply],
                )],
                ..FleetTrust::default()
            }),
        };
        let doc = serde_json::to_value(&pinned).unwrap();
        assert_eq!(doc["deployment_id"], "dep-prod-1");
        assert_eq!(doc["spki_pins"][0], "ab".repeat(32));
        assert_eq!(doc["pinned_keys"][0]["key_id"], "fleet-k1");
        assert_eq!(
            serde_json::from_value::<DeviceLifecycleState>(doc).unwrap(),
            pinned
        );

        let _ = fs::remove_dir_all(&dir);
    }

    struct FakeProtectHost {
        installed: std::cell::RefCell<Vec<PathBuf>>,
        confirmed: std::cell::Cell<usize>,
        install_err: Option<EnrolCliError>,
        confirm_res: Result<grdr_model::enrolment::InstallModeRecord, EnrolCliError>,
    }

    impl FakeProtectHost {
        fn succeeding() -> Self {
            Self {
                installed: std::cell::RefCell::new(Vec::new()),
                confirmed: std::cell::Cell::new(0),
                install_err: None,
                confirm_res: Ok(grdr_model::enrolment::InstallModeRecord {
                    schema_version: grdr_model::enrolment::INSTALL_MODE_SCHEMA_VERSION.to_owned(),
                    install_profile: grdr_model::InstallProfile::Protected,
                    device_id: "dev-protect-test".to_owned(),
                    daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
                    updated_at: Timestamp::now(),
                }),
            }
        }
    }

    impl ProtectHost for FakeProtectHost {
        fn run_package_installer(
            &self,
            package: &crate::protect_source::VerifiedProtectPackage,
        ) -> Result<(), EnrolCliError> {
            self.installed
                .borrow_mut()
                .push(package.installer_path.clone());
            match &self.install_err {
                Some(err) => Err(err.clone()),
                None => Ok(()),
            }
        }

        fn confirm_service_protected(
            &self,
        ) -> Result<grdr_model::enrolment::InstallModeRecord, EnrolCliError> {
            self.confirmed.set(self.confirmed.get().saturating_add(1));
            self.confirm_res.clone()
        }
    }

    fn build_test_tuf_pkg_dir(
        dir: &Path,
        pkg_name: &str,
        pkg_bytes: &[u8],
    ) -> (PathBuf, String, PathBuf) {
        use std::collections::BTreeMap;

        use grdr_crypto::SigningKeypair;
        use grdr_update::mirror::consistent_target_path;
        use grdr_update::{
            SnapshotMetadata, SnapshotTargetRef, TargetDescriptor, TargetsMetadata,
            TimestampMetadata, TufRole, TufRootKind, canonical_sha256, sign_metadata,
        };

        let tuf_dir = dir.join("tuf");
        fs::create_dir_all(&tuf_dir).unwrap();
        let key = SigningKeypair::generate().unwrap();
        let exp =
            Timestamp::from_second(Timestamp::now().as_second().saturating_add(86_400)).unwrap();
        let root_meta =
            crate::airgap::airgap_s31_extended::mk_s31_root(TufRootKind::Project, &key, exp)
                .unwrap();
        let root_fp =
            crate::airgap::airgap_bundle_tuf::root_fingerprint(&root_meta.signed).unwrap();
        let root_path = tuf_dir.join("root.json");
        fs::write(&root_path, serde_json::to_vec(&root_meta).unwrap()).unwrap();

        let pkg_sha = canonical_sha256(pkg_bytes);
        let target_rel = format!("packages/{pkg_name}");
        let consistent = consistent_target_path(&target_rel, &pkg_sha).unwrap();
        let pkg_on_disk = dir.join("targets").join(consistent);
        fs::create_dir_all(pkg_on_disk.parent().unwrap()).unwrap();
        fs::write(&pkg_on_disk, pkg_bytes).unwrap();

        let mut targets_map = BTreeMap::new();
        targets_map.insert(
            target_rel,
            TargetDescriptor {
                role: TufRole::Targets,
                pack_kind: grdr_update::PackKind::SchemaPolicy,
                signer_class: grdr_update::SignerClass::ProjectContent,
                version: "0.1.0".into(),
                generation: 1,
                sha256: pkg_sha,
                length: u64::try_from(pkg_bytes.len()).unwrap(),
            },
        );
        let targets = sign_metadata(
            TargetsMetadata {
                role: TufRole::Targets,
                version: 1,
                expires: exp,
                targets: targets_map,
            },
            &[&key],
        )
        .unwrap();
        let tgt_raw = serde_json::to_vec(&targets.signed).unwrap();
        let mut snap_meta = BTreeMap::new();
        snap_meta.insert(
            TufRole::Targets,
            SnapshotTargetRef {
                version: 1,
                sha256: canonical_sha256(&tgt_raw),
                length: u64::try_from(tgt_raw.len()).unwrap(),
            },
        );
        let snap = sign_metadata(
            SnapshotMetadata {
                version: 1,
                expires: exp,
                meta: snap_meta,
                published_unix_s: None,
            },
            &[&key],
        )
        .unwrap();
        let snap_raw = serde_json::to_vec(&snap.signed).unwrap();
        let ts = sign_metadata(
            TimestampMetadata {
                version: 1,
                expires: exp,
                snapshot: SnapshotTargetRef {
                    version: 1,
                    sha256: canonical_sha256(&snap_raw),
                    length: u64::try_from(snap_raw.len()).unwrap(),
                },
            },
            &[&key],
        )
        .unwrap();

        fs::write(
            tuf_dir.join("targets.json"),
            serde_json::to_vec(&targets).unwrap(),
        )
        .unwrap();
        fs::write(
            tuf_dir.join("snapshot.json"),
            serde_json::to_vec(&snap).unwrap(),
        )
        .unwrap();
        fs::write(
            tuf_dir.join("timestamp.json"),
            serde_json::to_vec(&ts).unwrap(),
        )
        .unwrap();
        (root_path, root_fp, pkg_on_disk)
    }

    #[test]
    fn protect_without_source_returns_coded_error_naming_three_ways_and_changes_no_file() {
        let dir = crate::fs_safe::private_test_base_dir().join(format!(
            "grdr-protect-nosrc-{}",
            uuid::Uuid::now_v7().simple()
        ));
        fs::create_dir_all(&dir).unwrap();

        let err = execute_protect(&ProtectOptions {
            state_dir: Some(dir.clone()),
            ..ProtectOptions::default()
        })
        .expect_err("missing source must fail");
        let text = err.to_string();
        assert!(matches!(err, EnrolCliError::ProtectSourceUnavailable(_)));
        assert!(text.contains(CODE_ENROL_PROTECT_NO_SOURCE), "{text}");
        assert!(text.contains("--package"), "{text}");
        assert!(text.contains("--from"), "{text}");
        assert!(text.contains("install.toml"), "{text}");
        assert!(
            fs::read_dir(&dir).unwrap().next().is_none(),
            "no file may be created on missing source"
        );

        let install_toml = dir.join("install.toml");
        fs::write(&install_toml, "[updates]\nenabled = false\n").unwrap();
        let disabled_err = execute_protect(&ProtectOptions {
            state_dir: Some(dir.clone()),
            ..ProtectOptions::default()
        })
        .expect_err("updates.enabled = false with no package/from must fail");
        assert!(matches!(
            disabled_err,
            EnrolCliError::ProtectSourceUnavailable(_)
        ));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn protect_verifies_tuf_dir_configured_source_and_package_and_refuses_tampering() {
        let dir = crate::fs_safe::private_test_base_dir().join(format!(
            "grdr-protect-flow-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let mirror = dir.join("mirror");
        let state_dir = dir.join("state");
        fs::create_dir_all(&state_dir).unwrap();

        let host_ext =
            crate::protect_source::HostPackagePlatform::current_candidates()[0].extension();
        let pkg_name = format!("grdr-test{host_ext}");
        let pkg_bytes = b"verified-installer-payload".to_vec();
        let (root_path, root_fp, pkg_path) = build_test_tuf_pkg_dir(&mirror, &pkg_name, &pkg_bytes);

        let preview_host = FakeProtectHost::succeeding();
        let preview_res = execute_protect_with_host(
            &ProtectOptions {
                from: Some(mirror.clone()),
                root: Some(root_path.clone()),
                expected_fingerprint: Some(root_fp.clone()),
                state_dir: Some(state_dir.clone()),
                apply: false,
                ..ProtectOptions::default()
            },
            &preview_host,
        )
        .expect("--from TUF mirror dir without --apply must preview cleanly");
        assert!(!preview_res.applied);
        assert!(preview_res.install_mode.is_none());
        assert!(preview_host.installed.borrow().is_empty());
        assert_eq!(preview_host.confirmed.get(), 0);

        let host_from = FakeProtectHost::succeeding();
        let ok_from = execute_protect_with_host(
            &ProtectOptions {
                from: Some(mirror.clone()),
                root: Some(root_path.clone()),
                expected_fingerprint: Some(root_fp.clone()),
                state_dir: Some(state_dir.clone()),
                apply: true,
                ..ProtectOptions::default()
            },
            &host_from,
        )
        .expect("--from TUF mirror dir must succeed");
        assert!(ok_from.applied);
        assert_eq!(
            ok_from.install_mode.as_ref().unwrap().install_profile,
            grdr_model::InstallProfile::Protected
        );
        assert_eq!(host_from.installed.borrow().len(), 1);
        assert_eq!(host_from.confirmed.get(), 1);

        fs::write(
            state_dir.join("install.toml"),
            format!(
                "[updates]\nenabled = true\nsources = [\"dir:{}\"]\nroot_fingerprint = \"{root_fp}\"\n",
                mirror.display().to_string().replace('\\', "\\\\")
            ),
        )
        .unwrap();
        let host_cfg = FakeProtectHost::succeeding();
        let ok_cfg = execute_protect_with_host(
            &ProtectOptions {
                root: Some(root_path.clone()),
                state_dir: Some(state_dir.clone()),
                apply: true,
                ..ProtectOptions::default()
            },
            &host_cfg,
        )
        .expect("configured update source must succeed");
        assert_eq!(
            ok_cfg.install_mode.as_ref().unwrap().install_profile,
            grdr_model::InstallProfile::Protected
        );
        assert_eq!(host_cfg.installed.borrow().len(), 1);

        let host_pkg = FakeProtectHost::succeeding();
        let ok_pkg = execute_protect_with_host(
            &ProtectOptions {
                package: Some(pkg_path.clone()),
                root: Some(root_path.clone()),
                expected_fingerprint: Some(root_fp.clone()),
                tuf_timestamp: Some(mirror.join("tuf/timestamp.json")),
                tuf_snapshot: Some(mirror.join("tuf/snapshot.json")),
                tuf_targets: Some(mirror.join("tuf/targets.json")),
                state_dir: Some(state_dir.clone()),
                apply: true,
                ..ProtectOptions::default()
            },
            &host_pkg,
        )
        .expect("--package with TUF targets proof must succeed");
        assert_eq!(
            ok_pkg.install_mode.as_ref().unwrap().install_profile,
            grdr_model::InstallProfile::Protected
        );
        assert_eq!(host_pkg.installed.borrow().len(), 1);

        let wrong_ext_pkg = dir.join(if cfg!(windows) {
            "wrong.pkg"
        } else {
            "wrong.msi"
        });
        fs::write(&wrong_ext_pkg, b"wrong-os").unwrap();
        let wrong_host = FakeProtectHost::succeeding();
        let wrong_err = execute_protect_with_host(
            &ProtectOptions {
                package: Some(wrong_ext_pkg),
                ..ProtectOptions::default()
            },
            &wrong_host,
        )
        .expect_err("wrong OS package must be refused");
        assert!(matches!(
            wrong_err,
            EnrolCliError::ProtectVerificationFailed(_)
        ));
        assert!(wrong_host.installed.borrow().is_empty());

        fs::write(&pkg_path, b"tampered-installer-payload").unwrap();
        let tampered_host = FakeProtectHost::succeeding();
        let tampered_err = execute_protect_with_host(
            &ProtectOptions {
                from: Some(mirror.clone()),
                root: Some(root_path.clone()),
                expected_fingerprint: Some(root_fp.clone()),
                ..ProtectOptions::default()
            },
            &tampered_host,
        )
        .expect_err("tampered TUF target must be refused");
        assert!(matches!(
            tampered_err,
            EnrolCliError::ProtectVerificationFailed(_)
        ));
        assert!(tampered_host.installed.borrow().is_empty());

        let ssrf_dir = dir.join("ssrf-state");
        fs::create_dir_all(&ssrf_dir).unwrap();
        fs::write(
            ssrf_dir.join("install.toml"),
            "[updates]\nenabled = true\nsources = [\"https://169.254.169.254/update\"]\n",
        )
        .unwrap();
        let ssrf_host = FakeProtectHost::succeeding();
        let ssrf_err = execute_protect_with_host(
            &ProtectOptions {
                state_dir: Some(ssrf_dir),
                ..ProtectOptions::default()
            },
            &ssrf_host,
        )
        .expect_err("SSRF update source must be refused");
        assert!(matches!(
            ssrf_err,
            EnrolCliError::ProtectRefused {
                code: CODE_ENROL_PROTECT_VERIFY,
                ..
            }
        ));
        assert!(ssrf_host.installed.borrow().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn protect_fails_closed_on_installer_error_or_unconfirmed_daemon_mode() {
        let dir = crate::fs_safe::private_test_base_dir().join(format!(
            "grdr-protect-actfail-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let host_ext =
            crate::protect_source::HostPackagePlatform::current_candidates()[0].extension();
        let (root_path, root_fp, _pkg) =
            build_test_tuf_pkg_dir(&dir, &format!("grdr-test{host_ext}"), b"installer");

        let mut fail_install = FakeProtectHost::succeeding();
        fail_install.install_err = Some(EnrolCliError::ProtectActivationFailed(
            "UAC cancelled".into(),
        ));
        let state_dir = dir.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let err1 = execute_protect_with_host(
            &ProtectOptions {
                from: Some(dir.clone()),
                root: Some(root_path.clone()),
                expected_fingerprint: Some(root_fp.clone()),
                state_dir: Some(state_dir.clone()),
                apply: true,
                ..ProtectOptions::default()
            },
            &fail_install,
        )
        .expect_err("failed installer must error");
        assert!(matches!(err1, EnrolCliError::ProtectActivationFailed(_)));
        assert_eq!(fail_install.confirmed.get(), 0);

        let mut fail_confirm = FakeProtectHost::succeeding();
        fail_confirm.confirm_res = Err(EnrolCliError::ProtectActivationFailed(
            "service reported user mode".into(),
        ));
        let err2 = execute_protect_with_host(
            &ProtectOptions {
                from: Some(dir.clone()),
                root: Some(root_path),
                expected_fingerprint: Some(root_fp),
                state_dir: Some(state_dir),
                apply: true,
                ..ProtectOptions::default()
            },
            &fail_confirm,
        )
        .expect_err("unconfirmed protected service must fail");
        assert!(matches!(err2, EnrolCliError::ProtectActivationFailed(_)));
        assert_eq!(fail_confirm.installed.borrow().len(), 1);
        assert_eq!(fail_confirm.confirmed.get(), 1);

        let mode_path = dir.join("mode-record.json");
        let missing_mode = crate::protect_install::extract_install_mode_from_record_path(
            &mode_path,
            br#"{"install_profile":"protected","device_id":"dev-x","daemon_version":"0.9.9"}"#,
            false,
        );
        assert!(
            missing_mode.is_err(),
            "missing disk record must fail cleanly"
        );

        let disk_record = grdr_model::enrolment::InstallModeRecord {
            schema_version: grdr_model::enrolment::INSTALL_MODE_SCHEMA_VERSION.to_owned(),
            install_profile: grdr_model::InstallProfile::Protected,
            device_id: "dev-x".to_owned(),
            daemon_version: "0.9.9".to_owned(),
            updated_at: jiff::Timestamp::now(),
        };
        fs::write(
            &mode_path,
            grdr_wire::data_dirs::encode_install_mode_record(&disk_record).unwrap(),
        )
        .unwrap();
        let rec = crate::protect_install::extract_install_mode_from_record_path(
            &mode_path,
            br#"{"install_profile":"protected","device_id":"dev-x","daemon_version":"0.9.9"}"#,
            false,
        )
        .expect("valid disk record must confirm Protected");
        assert_eq!(rec.install_profile, grdr_model::InstallProfile::Protected);
        assert_eq!(rec.device_id, "dev-x");
        assert_eq!(rec.daemon_version, "0.9.9");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn protect_preview_and_rejected_bundle_never_mutate_absent_or_relative_state_dir() {
        use crate::airgap::airgap_s31_authority::{build_with_authority, create_authority};
        use crate::airgap::airgap_s31_extended::{empty_s31_req, write_s31_packs};

        let dir = crate::fs_safe::private_test_base_dir().join(format!(
            "grdr-protect-readonly-preview-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let ext = crate::protect_source::HostPackagePlatform::current_candidates()[0].extension();
        let mirror = dir.join("tuf-mirror");
        let (root_path, root_fp, _) =
            build_test_tuf_pkg_dir(&mirror, &format!("grdr-prev{ext}"), b"tuf-bin");

        let rel_tuf_state = PathBuf::from(format!(
            "rel-protect-tuf-state-{}",
            uuid::Uuid::now_v7().simple()
        ));
        assert!(!rel_tuf_state.exists());
        let preview_host = FakeProtectHost::succeeding();
        let preview = execute_protect_with_host(
            &ProtectOptions {
                from: Some(mirror.clone()),
                root: Some(root_path.clone()),
                expected_fingerprint: Some(root_fp.clone()),
                state_dir: Some(rel_tuf_state.clone()),
                apply: false,
                ..ProtectOptions::default()
            },
            &preview_host,
        )
        .expect("preview with absent relative state_dir must succeed");
        assert!(!preview.applied);
        assert!(
            !rel_tuf_state.exists(),
            "read-only preview must not create state_dir or watermarks"
        );

        let mut fail_confirm = FakeProtectHost::succeeding();
        fail_confirm.confirm_res = Err(EnrolCliError::ProtectActivationFailed(
            "not protected".into(),
        ));
        let abs_tuf_state = dir.join("tuf-state");
        assert!(
            execute_protect_with_host(
                &ProtectOptions {
                    from: Some(mirror.clone()),
                    root: Some(root_path.clone()),
                    expected_fingerprint: Some(root_fp.clone()),
                    state_dir: Some(abs_tuf_state.clone()),
                    apply: true,
                    ..ProtectOptions::default()
                },
                &fail_confirm,
            )
            .is_err()
        );
        assert!(
            !abs_tuf_state.exists(),
            "TUF watermarks must not commit when confirm_service_protected fails"
        );

        let apply_ok = FakeProtectHost::succeeding();
        execute_protect_with_host(
            &ProtectOptions {
                from: Some(mirror),
                root: Some(root_path),
                expected_fingerprint: Some(root_fp),
                state_dir: Some(abs_tuf_state.clone()),
                apply: true,
                ..ProtectOptions::default()
            },
            &apply_ok,
        )
        .expect("apply after confirm must commit TUF watermarks");
        assert!(
            abs_tuf_state
                .join("verify-artefact-watermarks.json")
                .is_file()
        );

        let packs_dir = dir.join("packs");
        write_s31_packs(&packs_dir).unwrap();
        let authority = create_authority(&dir.join("authority"), "protect-bundle").unwrap();
        let packs_only_tar = dir.join("packs-only.tar");
        let packs_summary = build_with_authority(
            &empty_s31_req(&packs_dir, &packs_only_tar, "packs-only", "1.0.0"),
            &authority,
        )
        .unwrap();

        let bundle_state = dir.join("bundle-state");
        let packs_only_err = execute_protect_with_host(
            &ProtectOptions {
                from: Some(packs_only_tar),
                root: Some(authority.root_path.clone()),
                expected_fingerprint: Some(packs_summary.root_fingerprint),
                accept_terms: Some(packs_summary.manifest_sha256),
                state_dir: Some(bundle_state.clone()),
                apply: true,
                ..ProtectOptions::default()
            },
            &FakeProtectHost::succeeding(),
        )
        .expect_err("packs-only bundle must be rejected");
        assert!(matches!(
            packs_only_err,
            EnrolCliError::ProtectVerificationFailed(_)
        ));
        assert!(
            !bundle_state.exists(),
            "rejected packs-only bundle must not create state_dir, .grdr-state.lock, or airgap state"
        );

        let bin_dir = dir.join("bins");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(
            bin_dir.join(format!("grdr-bundle{ext}")),
            b"bundle-installer",
        )
        .unwrap();
        let pkg_tar = dir.join("with-pkg.tar");
        let mut pkg_req = empty_s31_req(&packs_dir, &pkg_tar, "with-pkg", "1.0.0");
        pkg_req.binaries_dir = Some(&bin_dir);
        let pkg_summary = build_with_authority(&pkg_req, &authority).unwrap();

        let preview_bundle = execute_protect_with_host(
            &ProtectOptions {
                from: Some(pkg_tar.clone()),
                root: Some(authority.root_path.clone()),
                expected_fingerprint: Some(pkg_summary.root_fingerprint.clone()),
                accept_terms: Some(pkg_summary.manifest_sha256.clone()),
                state_dir: Some(bundle_state.clone()),
                apply: false,
                ..ProtectOptions::default()
            },
            &FakeProtectHost::succeeding(),
        )
        .expect("airgap bundle preview must succeed");
        assert!(!preview_bundle.applied);
        assert!(
            !bundle_state.exists(),
            "airgap bundle preview must not create state_dir, lock, or airgap-watermarks.json"
        );

        assert!(
            execute_protect_with_host(
                &ProtectOptions {
                    from: Some(pkg_tar.clone()),
                    root: Some(authority.root_path.clone()),
                    expected_fingerprint: Some(pkg_summary.root_fingerprint.clone()),
                    accept_terms: Some(pkg_summary.manifest_sha256.clone()),
                    state_dir: Some(bundle_state.clone()),
                    apply: true,
                    ..ProtectOptions::default()
                },
                &fail_confirm,
            )
            .is_err()
        );
        assert!(
            !bundle_state.exists(),
            "airgap state must not commit before confirm_service_protected succeeds"
        );

        execute_protect_with_host(
            &ProtectOptions {
                from: Some(pkg_tar),
                root: Some(authority.root_path),
                expected_fingerprint: Some(pkg_summary.root_fingerprint),
                accept_terms: Some(pkg_summary.manifest_sha256),
                state_dir: Some(bundle_state.clone()),
                apply: true,
                ..ProtectOptions::default()
            },
            &FakeProtectHost::succeeding(),
        )
        .expect("airgap bundle apply must commit airgap state after confirm");
        assert!(bundle_state.join("airgap-watermarks.json").is_file());

        let _ = fs::remove_dir_all(&rel_tuf_state);
        let _ = fs::remove_dir_all(&dir);
    }
}
