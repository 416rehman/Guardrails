// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Endpoint enrolment and profile lifecycle transitions (`grdr join`, `grdr leave`, `grdr protect`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use grdr_model::enrolment::DeviceLifecycleState;
use grdr_model::enrolment_join::JOIN_KEY_ENV;
use zeroize::Zeroizing;

use crate::airgap::airgap_verify_flow::{AirgapVerifyRequest, verify_airgap_tar};
use crate::egress::NetworkMode;
use crate::enrol_credential::JoinSources;
use crate::enrol_join::{JoinOptions, Prompt, execute_join, execute_leave};
use crate::enrol_output::{print_enrol_error, print_joined, print_lifecycle_output};
use crate::enrol_state::{load_enrolled_server, load_or_init_state, resolve_state_dir};
use crate::fs_safe::reject_symlinks_on_existing_prefixes;

const CODE_ENROL_INVALID: &str = "GRDR-ENROL-0001";
const CODE_PROTECT_UNVERIFIED: &str = "GRDR-UPD-0002";

#[derive(Debug, Clone)]
pub struct ProtectOptions {
    pub from: Option<PathBuf>,
    pub accept_terms: Option<String>,
    pub expected_fingerprint: Option<String>,
    pub root: Option<PathBuf>,
    pub apply: bool,
    pub state_dir: Option<PathBuf>,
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
    #[arg(long)]
    pub from: Option<PathBuf>,
    #[arg(long)]
    pub accept_terms: Option<String>,
    #[arg(long)]
    pub expected_fingerprint: Option<String>,
    #[arg(long)]
    pub root: Option<PathBuf>,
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
    #[error("{CODE_PROTECT_UNVERIFIED}: {0}")]
    UnverifiedArtifact(String),
    #[error("{0}")]
    Egress(#[from] crate::egress::EgressError),
    /// The Guardrails service refused or could not finish the change; the text carries its code.
    #[error("{0}")]
    Service(String),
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
            from: args.from,
            accept_terms: args.accept_terms,
            expected_fingerprint: args.expected_fingerprint,
            root: args.root,
            apply: args.apply,
            state_dir: args.state_dir,
        },
        args.json,
    )
}

pub fn load_enrolment_summary(state_dir: Option<&Path>) -> Option<String> {
    load_enrolled_server(state_dir)
}

pub fn run_protect_command(opts: &ProtectOptions, json: bool) -> ExitCode {
    match execute_protect(opts) {
        Ok((state, applied, bundle_digest)) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "apiVersion": "grdr.cli.v1alpha1",
                        "type": "enrol.protect",
                        "applied": applied,
                        "verified_bundle_sha256": bundle_digest,
                        "lifecycle": state,
                    })
                );
            } else {
                println!(
                    "Protect profile (applied={applied}, verified_bundle={:?}): {:?}",
                    bundle_digest, state
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => print_enrol_error("enrol.protect", &err, json),
    }
}

pub fn execute_protect(
    opts: &ProtectOptions,
) -> Result<(DeviceLifecycleState, bool, Option<String>), EnrolCliError> {
    let verified_sha = match opts.from.as_deref() {
        Some(src) => Some(verify_protect_source(
            src,
            opts.root.as_deref(),
            opts.expected_fingerprint.as_deref(),
            opts.state_dir.as_deref(),
            opts.accept_terms.as_deref(),
        )?),
        None => None,
    };

    if opts.apply {
        let brand = crate::brand::brand_short_name();
        return Err(EnrolCliError::Invalid(format!(
            "switching to the Protected profile requires installing the {brand} system package; the CLI does not write the service's enrolment record"
        )));
    }

    let dir = resolve_state_dir(opts.state_dir.as_deref())?;
    let current = load_or_init_state(&dir)?;
    if matches!(current, DeviceLifecycleState::Enrolling { .. }) {
        return Err(EnrolCliError::Invalid(
            "GRDR-ENROL-0009: a join is in progress; wait until `grdr status` shows it settled"
                .into(),
        ));
    }
    Ok((current, false, verified_sha))
}

fn verify_protect_bundle(
    bundle: &Path,
    override_root: Option<&Path>,
    expected_fp: Option<&str>,
    state_dir: Option<&Path>,
    accept_terms: Option<&str>,
) -> Result<String, EnrolCliError> {
    let (_, manifest_sha) = verify_airgap_tar(&AirgapVerifyRequest {
        override_root,
        expected_fingerprint: expected_fp,
        state_dir,
        accept_terms_digest: accept_terms,
        ..AirgapVerifyRequest::new(bundle, "local-operator")
    })
    .map_err(|e| EnrolCliError::UnverifiedArtifact(e.to_string()))?;
    Ok(manifest_sha)
}

fn verify_protect_source(
    src: &Path,
    override_root: Option<&Path>,
    expected_fp: Option<&str>,
    state_dir: Option<&Path>,
    accept_terms: Option<&str>,
) -> Result<String, EnrolCliError> {
    reject_symlinks_on_existing_prefixes(src).map_err(|e| EnrolCliError::Io {
        path: src.display().to_string(),
        detail: e.to_string(),
    })?;
    let meta = fs::symlink_metadata(src).map_err(|e| EnrolCliError::Io {
        path: src.display().to_string(),
        detail: e.to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(EnrolCliError::UnverifiedArtifact(
            "symlinks are forbidden for --from protect source".into(),
        ));
    }
    if meta.is_file() {
        let ext = src.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "tar" {
            return Err(EnrolCliError::UnverifiedArtifact(
                "bare package files without DSSE envelope and TUF metadata cannot be verified under project root".into(),
            ));
        }
        return verify_protect_bundle(src, override_root, expected_fp, state_dir, accept_terms);
    }
    if meta.is_dir() {
        let tar_candidate = src.join("grdr-airgap.tar");
        if let Ok(cand_meta) = fs::symlink_metadata(&tar_candidate)
            && !cand_meta.file_type().is_symlink()
            && cand_meta.is_file()
        {
            return verify_protect_bundle(
                &tar_candidate,
                override_root,
                expected_fp,
                state_dir,
                accept_terms,
            );
        }
        return Err(EnrolCliError::UnverifiedArtifact(
            "mirror directory lacks verified TUF/DSSE air-gap bundle".into(),
        ));
    }
    Err(EnrolCliError::UnverifiedArtifact(
        "unsupported --from artifact type".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::InstallProfile;
    use grdr_model::enrolment::{CaptureLevel, ENROLMENT_RECORD_FILE, FleetTrust};
    use jiff::Timestamp;

    #[test]
    fn protect_refuses_a_bare_package_without_a_verified_bundle() {
        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-enrol-{}", uuid::Uuid::now_v7().simple()));
        fs::create_dir_all(&dir).unwrap();
        let bare_deb = dir.join("grdr.deb");
        fs::write(&bare_deb, b"bare-package").unwrap();
        let bad_protect = execute_protect(&ProtectOptions {
            from: Some(bare_deb),
            accept_terms: None,
            expected_fingerprint: None,
            root: None,
            apply: true,
            state_dir: Some(dir.clone()),
        });
        assert!(matches!(
            bad_protect,
            Err(EnrolCliError::UnverifiedArtifact(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enrolment_record_keeps_the_keys_grdr_daemon_reads() {
        let pinned = DeviceLifecycleState::Enrolled {
            server_url: "https://server.airgap.test:8443".into(),
            profile: InstallProfile::User,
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
        let err = execute_protect(&ProtectOptions {
            from: None,
            accept_terms: None,
            expected_fingerprint: None,
            root: None,
            apply: true,
            state_dir: Some(dir.clone()),
        })
        .unwrap_err();
        assert!(matches!(err, EnrolCliError::Invalid(_)), "got: {err}");
        assert!(!dir.join(ENROLMENT_RECORD_FILE).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
