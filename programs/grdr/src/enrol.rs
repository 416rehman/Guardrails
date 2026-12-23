// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Endpoint enrolment and profile lifecycle transitions (`grdr join`, `grdr leave`, `grdr protect`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use grdr_model::enrolment::InstallModeRecord;
use grdr_model::enrolment_join::JOIN_KEY_ENV;
use jiff::Timestamp;
use zeroize::Zeroizing;

use crate::airgap::airgap_verify_flow::{
    AirgapVerifyRequest, PendingAirgapState, verify_airgap_tar_deferred,
};
use crate::cli_contract::emit_json_success;
use crate::cli_term::ExitStatusCode;
use crate::egress::NetworkMode;
use crate::enrol_credential::JoinSources;
use crate::enrol_join::{JoinOptions, Prompt, execute_join, execute_leave};
use crate::enrol_output::{print_enrol_error, print_joined, print_lifecycle_output};
use crate::enrol_state::load_enrolled_server;
use crate::protect_install::{OsProtectHost, ProtectHost, ServiceExpectation};
use crate::protect_source::resolve_verified_protect_package;

const CODE_ENROL_INVALID: &str = "GRDR-ENROL-0001";
pub(crate) const CODE_ENROL_SERVICE_UNREACHABLE: &str = "GRDR-ENROL-0007";
pub(crate) const CODE_ENROL_PROTECT_NO_SOURCE: &str = "GRDR-ENROL-0015";
pub(crate) const CODE_ENROL_PROTECT_VERIFY: &str = "GRDR-ENROL-0016";
pub(crate) const CODE_ENROL_PROTECT_ACTIVATE: &str = "GRDR-ENROL-0017";
pub(crate) const CODE_ENROL_PROTECT_STATE_NOT_SAVED: &str = "GRDR-ENROL-0018";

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
    /// Set when Protected mode is active but the rollback state could not be recorded.
    pub state_warning: Option<String>,
}

#[derive(serde::Serialize)]
struct ProtectWarning<'a> {
    code: &'static str,
    message: &'a str,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    warning: Option<ProtectWarning<'a>>,
}

/// `grdr join <server>`: the one command every deployment path runs.
// grdr:allow-s4 clap parses independent CLI flags (--backfill, --yes, --json)
#[derive(Debug, Clone, Args)]
pub struct JoinCliArgs {
    /// The server's HTTPS address.
    pub server: String,
    /// The enrolment file the console renders (`enrol.toml`): the server's signed identity, its
    /// private TLS root when it has one, and usually the enrolment key.
    #[arg(long)]
    pub enrol_file: Option<PathBuf>,
    /// A file holding only the enrolment key; `-` reads it from standard input. Deployment tools
    /// can pass the key in `GRDR_ENROL_KEY` instead. The key is never a command-line argument.
    #[arg(long)]
    pub key_file: Option<PathBuf>,
    /// `sha256:<hex>` of the server certificate's public key, as `grdr server init` prints it.
    #[arg(long)]
    pub server_fingerprint: Option<String>,
    #[arg(long, default_value_t = false)]
    pub backfill: bool,
    #[arg(long, value_enum, default_value_t = NetworkMode::Standard)]
    pub network_mode: NetworkMode,
    #[arg(long = "allow")]
    pub allow: Vec<String>,
    /// Join without asking to confirm the organisation's terms.
    #[arg(long, short = 'y', default_value_t = false)]
    pub yes: bool,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct LeaveCliArgs {
    /// Leave locally without asking the server to retire this machine, e.g. when the server is unreachable.
    #[arg(long, default_value_t = false)]
    pub force: bool,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ProtectCliArgs {
    /// Install this `.msi`, `.pkg`, `.deb` or `.rpm` file, after checking it against its Sigstore bundle or a pinned TUF chain.
    #[arg(long)]
    pub package: Option<PathBuf>,
    /// Use the package in this directory or air-gap bundle instead of the configured update source.
    #[arg(long)]
    pub from: Option<PathBuf>,
    /// The Sigstore bundle for `--package`; defaults to `<package>.sigstore.json` beside it.
    #[arg(long)]
    pub bundle: Option<PathBuf>,
    /// A Sigstore trusted root file to verify `--package` against, in place of the one built into this release.
    #[arg(long)]
    pub trusted_root: Option<PathBuf>,
    /// `sha256` hex digest the `--trusted-root` file must have.
    #[arg(long)]
    pub trusted_root_sha256: Option<String>,
    /// The `sha256` digest of the air-gap bundle manifest, to accept its terms.
    #[arg(long)]
    pub accept_terms: Option<String>,
    /// The TUF root fingerprint to trust, confirmed out of band.
    #[arg(long)]
    pub expected_fingerprint: Option<String>,
    /// A TUF root file to trust instead of the one built into this release; needs `--expected-fingerprint`.
    #[arg(long)]
    pub root: Option<PathBuf>,
    /// TUF `timestamp.json` for verifying `--package` offline.
    #[arg(long)]
    pub tuf_timestamp: Option<PathBuf>,
    /// TUF `snapshot.json` for verifying `--package` offline.
    #[arg(long)]
    pub tuf_snapshot: Option<PathBuf>,
    /// TUF `targets.json` for verifying `--package` offline.
    #[arg(long)]
    pub tuf_targets: Option<PathBuf>,
    /// The operating system signature file for `--package`; when given, the package must match it.
    #[arg(long)]
    pub platform_sig: Option<PathBuf>,
    /// Whether fetching the package may reach the network (`standard`) or only the `--allow` list (`isolated`).
    #[arg(long, value_enum, default_value_t = NetworkMode::Standard)]
    pub network_mode: NetworkMode,
    /// A host the package fetch may reach when `--network-mode isolated`; repeat for more.
    #[arg(long = "allow")]
    pub allow: Vec<String>,
    /// Install the verified package and switch to Protected mode. Without it, only verify.
    #[arg(long, default_value_t = false)]
    pub apply: bool,
    /// Keep the verification state (rollback watermarks) in this directory.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Print the result as JSON.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnrolCliError {
    #[error("{CODE_ENROL_INVALID}: I/O error on `{path}`: {detail}")]
    Io {
        path: String,
        detail: String,
        /// The OS refused access; carried from the failure site, never read back from `detail`.
        denied: bool,
    },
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
    /// The Guardrails service refused or could not finish the change; the text carries its code.
    #[error("{0}")]
    Service(String),
    /// The Guardrails service could not be reached at all; the text says how to start it.
    #[error("{CODE_ENROL_SERVICE_UNREACHABLE}: {0}")]
    ServiceUnreachable(String),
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
    let opts = JoinOptions {
        server: args.server,
        sources: JoinSources {
            enrol_file: args.enrol_file,
            key_file: args.key_file,
            key_env: std::env::var(JOIN_KEY_ENV).ok().map(Zeroizing::new),
            server_fingerprint: args.server_fingerprint,
        },
        backfill: args.backfill,
        network_mode: args.network_mode,
        allow_patterns: args.allow,
    };
    let prompt = Prompt::for_terminal(args.yes || args.json);
    match execute_join(&opts, &prompt) {
        Ok(joined) => print_joined(&joined, args.json),
        Err(err) => print_enrol_error("enrol.join", &err, args.json),
    }
}

pub fn handle_leave_args(args: LeaveCliArgs) -> ExitCode {
    match execute_leave(args.force) {
        Ok(state) => print_lifecycle_output("enrol.leave", &state, args.json),
        Err(err) => print_enrol_error("enrol.leave", &err, args.json),
    }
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
                    warning: outcome
                        .state_warning
                        .as_deref()
                        .map(|message| ProtectWarning {
                            code: CODE_ENROL_PROTECT_STATE_NOT_SAVED,
                            message,
                        }),
                };
                return emit_json_success("enrol.protect", &payload, None, ExitStatusCode::Success);
            }
            if outcome.applied {
                println!(
                    "Protected mode is active (verified from {}; daemon confirms Protected).",
                    outcome.source_label
                );
                if let Some(message) = &outcome.state_warning {
                    eprintln!("{CODE_ENROL_PROTECT_STATE_NOT_SAVED}: {message}");
                }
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
            state_warning: None,
        });
    }
    let expect = ServiceExpectation {
        not_before: Timestamp::now(),
        version: verified.expected_version.clone(),
    };
    host.run_package_installer(&verified)?;
    let install_mode = host.confirm_service_protected(&expect)?;
    // Protected mode is already active here, so a failure to record the rollback state is a
    // warning, not a failed protect.
    let state_warning = verified.pending_commit.and_then(|pending| {
        pending.commit().err().map(|err| {
            format!("Protected mode is active, but the verification state was not saved ({err}); run `grdr protect --apply` again to record it")
        })
    });
    Ok(ProtectOutcome {
        applied: true,
        install_mode: Some(install_mode),
        source_label: verified.source_label,
        source_display: verified.source_display,
        package_sha256: verified.package_sha256,
        verification_detail: verified.verification_detail,
        state_warning,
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
        denied: crate::fs_safe::IoCause::is_permission_denied(&e),
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| EnrolCliError::Io {
            path: current.display().to_string(),
            detail: e.to_string(),
            denied: crate::fs_safe::IoCause::is_permission_denied(&e),
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| EnrolCliError::Io {
            path: path.display().to_string(),
            detail: e.to_string(),
            denied: crate::fs_safe::IoCause::is_permission_denied(&e),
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
    use grdr_model::enrolment::{
        CaptureLevel, DeviceLifecycleState, ENROLMENT_RECORD_FILE, FleetTrust,
    };

    #[test]
    fn protect_refuses_a_bare_package_without_a_verified_bundle() {
        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-enrol-{}", uuid::Uuid::now_v7().simple()));
        fs::create_dir_all(&dir).unwrap();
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
        let pinned = DeviceLifecycleState::Enrolled {
            server_url: "https://server.airgap.test:8443".into(),
            capture_level: CaptureLevel::Metadata,
            local_org_alias: "org_local_standalone".into(),
            server_org_id: "org-default".into(),
            readers: Vec::new(),
            locked_rules: Vec::new(),
            admission: grdr_model::enrolment::DeviceAdmission::Admitted,
            backfill_audit: false,
            history_preserved_entries: 0,
            joined_at: Timestamp::UNIX_EPOCH,
            project_root_fingerprint: None,
            deployment_root_fingerprint: None,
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
        assert_eq!(doc["state"], "enrolled");
        assert_eq!(doc["deployment_id"], "dep-prod-1");
        assert_eq!(doc["spki_pins"][0], "ab".repeat(32));
        assert_eq!(doc["pinned_keys"][0]["key_id"], "fleet-k1");
        assert_eq!(
            serde_json::from_value::<DeviceLifecycleState>(doc).unwrap(),
            pinned
        );
    }

    #[test]
    fn join_and_leave_write_no_enrolment_record_of_their_own() {
        let non_test_sources = [
            include_str!("enrol.rs"),
            include_str!("enrol_join.rs"),
            include_str!("enrol_output.rs"),
        ];
        for source in non_test_sources {
            let prod = source.split("#[cfg(test)]").next().unwrap_or(source);
            for writer in ["save_state", "atomic_write_bytes", "ENROLMENT_RECORD_FILE"] {
                assert!(!prod.contains(writer), "{writer}");
            }
        }
        let state_src = include_str!("enrol_state.rs");
        let state_prod = state_src.split("#[cfg(test)]").next().unwrap_or(state_src);
        for writer in ["save_state", "atomic_write_bytes"] {
            assert!(!state_prod.contains(writer), "{writer}");
        }
    }

    #[test]
    fn protect_apply_refuses_without_writing_the_service_record() {
        let dir = crate::fs_safe::private_test_base_dir().join(format!(
            "grdr-protect-refuse-{}",
            uuid::Uuid::now_v7().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("install.toml"), "[updates]\nenabled = false\n").unwrap();
        let err = execute_protect(&ProtectOptions {
            apply: true,
            state_dir: Some(dir.clone()),
            ..ProtectOptions::default()
        })
        .unwrap_err();
        assert!(
            matches!(err, EnrolCliError::ProtectSourceUnavailable(_)),
            "got: {err}"
        );
        assert!(!dir.join(ENROLMENT_RECORD_FILE).exists());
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
            _expect: &ServiceExpectation,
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
                role: TufRole::Binaries,
                pack_kind: grdr_update::PackKind::Binary,
                signer_class: grdr_update::SignerClass::ProjectBinaries,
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
                targets: BTreeMap::new(),
            },
            &[&key],
        )
        .unwrap();
        let binaries = sign_metadata(
            TargetsMetadata {
                role: TufRole::Binaries,
                version: 1,
                expires: exp,
                targets: targets_map,
            },
            &[&key],
        )
        .unwrap();
        let mut snap_meta = BTreeMap::new();
        for (role, signed) in [
            (
                TufRole::Targets,
                serde_json::to_vec(&targets.signed).unwrap(),
            ),
            (
                TufRole::Binaries,
                serde_json::to_vec(&binaries.signed).unwrap(),
            ),
        ] {
            snap_meta.insert(
                role,
                SnapshotTargetRef {
                    version: 1,
                    sha256: canonical_sha256(&signed),
                    length: u64::try_from(signed.len()).unwrap(),
                },
            );
        }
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
            tuf_dir.join("binaries.json"),
            serde_json::to_vec(&binaries).unwrap(),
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
        fs::write(dir.join("install.toml"), "[updates]\nenabled = false\n").unwrap();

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
            fs::read_dir(&dir).unwrap().count() == 1,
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
        let pkg_name = format!("grdr-test-{}{host_ext}", std::env::consts::ARCH);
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
                "[updates]\nenabled = true\nsources = [\"dir:{}\"]\n",
                mirror.display().to_string().replace('\\', "\\\\")
            ),
        )
        .unwrap();
        let host_cfg = FakeProtectHost::succeeding();
        let ok_cfg = execute_protect_with_host(
            &ProtectOptions {
                root: Some(root_path.clone()),
                expected_fingerprint: Some(root_fp.clone()),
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
                tuf_targets: Some(mirror.join("tuf/binaries.json")),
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
        let (root_path, root_fp, _pkg) = build_test_tuf_pkg_dir(
            &dir,
            &format!("grdr-test-{}{host_ext}", std::env::consts::ARCH),
            b"installer",
        );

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

    struct BlockStateHost {
        inner: FakeProtectHost,
        block: PathBuf,
    }

    impl ProtectHost for BlockStateHost {
        fn run_package_installer(
            &self,
            package: &crate::protect_source::VerifiedProtectPackage,
        ) -> Result<(), EnrolCliError> {
            self.inner.run_package_installer(package)?;
            fs::write(&self.block, b"not a directory").unwrap();
            Ok(())
        }

        fn confirm_service_protected(
            &self,
            expect: &ServiceExpectation,
        ) -> Result<grdr_model::enrolment::InstallModeRecord, EnrolCliError> {
            self.inner.confirm_service_protected(expect)
        }
    }

    #[test]
    fn failing_to_save_state_after_activation_is_a_warning_not_a_failed_protect() {
        let dir = crate::fs_safe::private_test_base_dir().join(format!(
            "grdr-protect-state-warning-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ext = crate::protect_source::HostPackagePlatform::current_candidates()[0].extension();
        let mirror = dir.join("tuf-mirror");
        let (root_path, root_fp, _) = build_test_tuf_pkg_dir(
            &mirror,
            &format!("grdr-warn-{}{ext}", std::env::consts::ARCH),
            b"tuf-bin",
        );
        let state = dir.join("tuf-state");
        let host = BlockStateHost {
            inner: FakeProtectHost::succeeding(),
            block: state.clone(),
        };
        let outcome = execute_protect_with_host(
            &ProtectOptions {
                from: Some(mirror),
                root: Some(root_path),
                expected_fingerprint: Some(root_fp),
                state_dir: Some(state),
                apply: true,
                ..ProtectOptions::default()
            },
            &host,
        )
        .expect("an active Protected install is not reported as a failure");
        assert!(outcome.applied);
        assert!(outcome.install_mode.is_some());
        assert!(outcome.state_warning.is_some());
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
        let (root_path, root_fp, _) = build_test_tuf_pkg_dir(
            &mirror,
            &format!("grdr-prev-{}{ext}", std::env::consts::ARCH),
            b"tuf-bin",
        );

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
