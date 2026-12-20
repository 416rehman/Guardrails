// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Server air-gap bundle importer: two-half verification, resumable upload to
//! `FilesystemBlobStore`, operator audit logging, and offline freshness vouching.

#[path = "airgap_import_vouch.rs"]
mod vouch;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use grdr_ports::{OrgId, SingleCtx};
use grdr_update::{
    AirgapDigestPayload, BundleApprovalState, UpdateError, UpdateTrust, canonical_sha256,
    verify_airgap_digests,
};

use self::vouch::{issue_prepared_freshness_vouch, prepare_deployment_signer};
use crate::airgap::airgap_cli_args::print_json_pretty;
use crate::airgap::airgap_import_ops::{
    BlobStagingPlan, ServerImportAuditEntry, append_audit_entry,
    promote_staged_bundle_blobs_pending_commit, stage_bundle_blobs,
};
use crate::airgap::airgap_state::{
    checked_now, commit_airgap_state, load_airgap_journal, read_installed_channel_manifest_sha,
    read_installed_channel_version, resolve_trust_anchor, validate_incoming_security_floor,
    validate_safe_path_segment,
};
use crate::airgap::airgap_update_import::refuse_halted_release;
use crate::airgap::airgap_verify_flow::inspect_bundle_root;
use crate::airgap::server_keys::KeysBackendArgs;
use crate::airgap::{AirgapCliError, exit_code_of};
use crate::airgap_bundle::{PATH_MANIFEST_JSON, root_fingerprint};
use crate::airgap_verify::{
    embedded_tuf_chain, load_parsed_tar_bundle, load_yanks_for_verify, stage_verified_members,
    verify_extended_bundle_rules, verify_required_bundle_envelope, yanks_to_halts,
};
use crate::fs_safe::{acquire_state_dir_lock, atomic_write_bytes, ensure_safe_dir_all};

const REGISTRY_PREFIXES: [&str; 3] = ["images/", "charts/", "blobs/"];

#[derive(Debug, Clone, Subcommand)]
pub enum ServerAirgapCommand {
    /// Verify and import an air-gap bundle offline into server blob storage and local image archive.
    Import(Box<ServerAirgapImportArgs>),
}

#[derive(Debug, Clone, Args)]
pub struct ServerAirgapImportArgs {
    #[arg(long)]
    pub bundle: PathBuf,
    #[command(flatten)]
    pub options: ImportOptions,
}

/// Options shared by `server airgap import` and `update import`.
#[derive(Debug, Clone, Args)]
pub struct CommonImportOptions {
    #[arg(long)]
    pub root: Option<PathBuf>,
    #[arg(long)]
    pub expected_fingerprint: Option<String>,
    #[arg(long)]
    pub state_dir: PathBuf,
    #[arg(long)]
    pub blob_store_dir: PathBuf,
    /// Site mirror (see `server mirror sync`): a halt in its signed `rollout.json` refuses the bundle's release.
    #[arg(long)]
    pub mirror_dir: Option<PathBuf>,
    #[arg(long, default_value = "airgap-site")]
    pub org_id: String,
    #[arg(long)]
    pub registry_out: Option<PathBuf>,
    #[arg(long)]
    pub installed_base_sha256: Option<String>,
    #[arg(long, default_value_t = false)]
    pub print_root: bool,
    #[arg(long)]
    pub accept_terms: Option<String>,
    #[arg(long, default_value = "airgap-operator")]
    pub operator_id: String,
    #[arg(long)]
    pub yanks_file: Option<PathBuf>,
    #[arg(long)]
    pub deployment_root: Option<PathBuf>,
    #[arg(long)]
    pub resume_session: Option<String>,
    /// Stage at most this many new blobs, then pause until a later `--resume-session` run.
    #[arg(long)]
    pub pause_after_blobs: Option<usize>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// Everything `server airgap import` needs besides the bundle path, including server key-store
/// flags for freshness vouching.
#[derive(Debug, Clone, Args)]
pub struct ImportOptions {
    #[command(flatten)]
    pub common: CommonImportOptions,
    /// Vouch for freshness with the fleet key the server holds in its Keys back end.
    #[command(flatten)]
    pub keys: KeysBackendArgs,
    #[arg(long, conflicts_with_all = ["data_dir", "object_store_dir", "keys_config"])]
    pub deployment_key_dir: Option<PathBuf>,
    /// Separate per-custodian deployment key file(s) (required when deployment threshold >= 2).
    #[arg(long = "deployment-key", conflicts_with_all = ["data_dir", "object_store_dir", "keys_config"])]
    pub deployment_keys: Vec<PathBuf>,
    /// Freshness vouch validity in hours; defaults to and is capped by `airgap.*_freshness_vouch_hours`.
    #[arg(long)]
    pub valid_hours: Option<i64>,
}

impl ImportOptions {
    pub fn from_common(common: CommonImportOptions) -> Self {
        Self {
            common,
            keys: KeysBackendArgs::default(),
            deployment_key_dir: None,
            deployment_keys: Vec::new(),
            valid_hours: None,
        }
    }
}

impl std::ops::Deref for ImportOptions {
    type Target = CommonImportOptions;

    fn deref(&self) -> &CommonImportOptions {
        &self.common
    }
}

impl std::ops::DerefMut for ImportOptions {
    fn deref_mut(&mut self) -> &mut CommonImportOptions {
        &mut self.common
    }
}

impl std::ops::Deref for ServerAirgapImportArgs {
    type Target = ImportOptions;

    fn deref(&self) -> &ImportOptions {
        &self.options
    }
}

impl std::ops::DerefMut for ServerAirgapImportArgs {
    fn deref_mut(&mut self) -> &mut ImportOptions {
        &mut self.options
    }
}

pub fn handle_server_airgap_command(cmd: ServerAirgapCommand) -> ExitCode {
    match cmd {
        ServerAirgapCommand::Import(args) => handle_server_airgap_import(*args),
    }
}

pub fn handle_server_airgap_import(args: ServerAirgapImportArgs) -> ExitCode {
    exit_code_of(run_import_command(&args))
}

fn run_import_command(args: &ServerAirgapImportArgs) -> Result<ExitCode, AirgapCliError> {
    if args.print_root {
        let report = inspect_bundle_root(&args.bundle, args.root.as_deref())?;
        if args.json {
            print_json_pretty(&report)?;
        } else {
            println!(
                "Project root_fp={} version={} manifest_sha256={} (unverified; pass --accept-terms <sha> to import)",
                report.root_fingerprint, report.root_version, report.manifest_sha256
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

    match run_server_airgap_import(args) {
        Ok(audit) => {
            if args.json {
                print_json_pretty(&serde_json::json!({
                    "apiVersion": "grdr.cli.v1alpha1",
                    "type": "server.airgap.import",
                    "audit": audit,
                }))?;
            } else {
                println!(
                    "Imported bundle {}@{} (blobs={}, resumed_skipped={}, outbound_requests={}) operator={}",
                    audit.bundle_id,
                    audit.bundle_version,
                    audit.imported_blobs,
                    audit.resumed_skipped_blobs,
                    audit.outbound_requests,
                    audit.operator_id
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => {
            if args.json {
                print_json_pretty(&serde_json::json!({
                    "apiVersion": "grdr.cli.v1alpha1",
                    "type": "server.airgap.import",
                    "ok": false,
                    "error": err.to_string(),
                }))?;
            } else {
                eprintln!("{err}");
            }
            Ok(ExitCode::FAILURE)
        }
    }
}

pub fn run_server_airgap_import(
    args: &ServerAirgapImportArgs,
) -> Result<ServerImportAuditEntry, AirgapCliError> {
    let org = OrgId::new(&args.org_id)
        .map_err(|e| AirgapCliError::InvalidInput(format!("invalid --org-id: {e}")))?;
    let ctx = SingleCtx::new(org);
    if let Some(ref sid) = args.resume_session {
        validate_safe_path_segment(sid, "resume_session")?;
    }

    let _state_lock = acquire_state_dir_lock(&args.state_dir)
        .map_err(|e| io_err(&args.state_dir, &e.to_string()))?;

    let parsed = load_parsed_tar_bundle(&args.bundle)?;
    let now = checked_now(Some(&args.state_dir))?;
    let resolved_anchor = resolve_trust_anchor(
        args.root.as_deref(),
        Some(&args.state_dir),
        args.expected_fingerprint.as_deref(),
        &parsed,
        now,
    )?;
    let trusted_root = &resolved_anchor.root;
    let deployment_signer = prepare_deployment_signer(args, now)?;
    if let Some(mirror_dir) = &args.mirror_dir {
        refuse_halted_release(
            mirror_dir,
            &parsed.manifest.bundle_id,
            &parsed.manifest.bundle_version,
            trusted_root,
            now,
        )?;
    }
    let actual_root_fp = root_fingerprint(&trusted_root.signed)?;
    let root_version = trusted_root.signed.version;
    let mut trust = UpdateTrust::new(trusted_root.clone(), now)?;

    let accepted_terms_digest = match args.accept_terms.as_deref() {
        None => return Err(UpdateError::TermsNotAccepted.into()),
        Some(accepted) if accepted != parsed.manifest_sha256 => {
            return Err(AirgapCliError::InvalidInput(format!(
                "GRDR-UPD-0010: --accept-terms digest `{accepted}` != bundle manifest `{}`",
                parsed.manifest_sha256
            )));
        }
        Some(accepted) => accepted.to_owned(),
    };
    let approval = BundleApprovalState::TermsAccepted {
        operator_id: args.operator_id.clone(),
        accepted_at: now,
    };

    let dsse_payload = parsed.envelope.decode_payload()?;
    if dsse_payload != parsed.manifest_bytes {
        return Err(UpdateError::ArtifactIntegrity {
            target: PATH_MANIFEST_JSON.into(),
            detail: "meta/airgap-manifest.json diverges from DSSE payload".into(),
        }
        .into());
    }

    let yanks = load_yanks_for_verify(Some(&args.state_dir), args.yanks_file.as_deref())?;
    let halts = yanks_to_halts(&yanks);
    let mut journal = load_airgap_journal(&args.state_dir)?;
    let tuf_chain = embedded_tuf_chain(&parsed)?;
    let outcome = verify_airgap_digests(
        &mut trust,
        &tuf_chain,
        &AirgapDigestPayload {
            envelope: &parsed.envelope,
            artifacts: &parsed.artifacts,
        },
        &approval,
        &halts,
        &mut journal,
        now,
    )?;
    verify_required_bundle_envelope(&parsed, &outcome, &actual_root_fp)?;

    let installed_base = resolve_installed_base(
        args.installed_base_sha256.as_deref(),
        &args.state_dir,
        &outcome.bundle_id,
    )?;
    let installed_channel_ver =
        read_installed_channel_version(&args.state_dir, &outcome.bundle_id)?;
    let extended = verify_extended_bundle_rules(
        &parsed,
        &outcome,
        installed_base.as_deref(),
        installed_channel_ver.as_deref(),
        &yanks,
    )?;
    let security_floor = extended.as_ref().and_then(|e| e.security_floor.as_deref());
    validate_incoming_security_floor(&outcome.bundle_id, &outcome.bundle_version, security_floor)?;
    let prepared_vouch = issue_prepared_freshness_vouch(
        deployment_signer.as_ref(),
        args,
        tuf_chain.snapshot,
        root_version,
        now,
    )?;

    ensure_safe_dir_all(&args.state_dir, true)
        .map_err(|e| io_err(&args.state_dir, &e.to_string()))?;

    let session_id = match &args.resume_session {
        Some(id) => id.clone(),
        None => {
            let short = parsed
                .manifest_sha256
                .get(..12)
                .unwrap_or(&parsed.manifest_sha256);
            format!("import-{short}")
        }
    };
    let staging_plan = BlobStagingPlan {
        blob_store_dir: &args.blob_store_dir,
        state_dir: &args.state_dir,
        ctx: &ctx,
        session_id: &session_id,
        bundle_version: &outcome.bundle_version,
        source: &parsed.source,
        artifacts: &parsed.artifacts,
        manifest_sha256: &parsed.manifest_sha256,
        pause_after_blobs: args.pause_after_blobs,
    };
    let staged_session = stage_bundle_blobs(&staging_plan, now)?;

    let mut registry_images_staged = 0usize;
    let staged_registry = match &args.registry_out {
        Some(reg_dir) => {
            registry_images_staged = parsed
                .artifacts
                .iter()
                .filter(|a| is_registry_member(&a.path))
                .count();
            Some(stage_verified_members(
                reg_dir,
                &parsed,
                is_registry_member,
            )?)
        }
        None => None,
    };

    let promoted = promote_staged_bundle_blobs_pending_commit(&staging_plan, staged_session)?;
    let (imported_blobs, resumed_skipped_blobs) =
        (promoted.imported_blobs, promoted.resumed_skipped_blobs);

    if let Some(sink) = staged_registry {
        sink.commit_all()?;
    }

    let freshness_vouch_issued = if let Some(vouch_bytes) = prepared_vouch {
        atomic_write_bytes(
            &args.state_dir.join("freshness-vouch.json"),
            &vouch_bytes,
            true,
        )
        .map_err(|e| io_err(&args.state_dir, &e.to_string()))?;
        true
    } else {
        false
    };

    commit_airgap_state(
        &args.state_dir,
        &resolved_anchor,
        &mut journal,
        &outcome.bundle_id,
        security_floor,
        &parsed.manifest_sha256,
    )?;

    promoted.mark_completed()?;

    let audit = ServerImportAuditEntry {
        operator_id: args.operator_id.clone(),
        org_id: args.org_id.clone(),
        bundle_id: outcome.bundle_id,
        bundle_version: outcome.bundle_version,
        manifest_sha256: canonical_sha256(&parsed.manifest_bytes),
        root_fingerprint: actual_root_fp,
        terms_accepted_digest: accepted_terms_digest,
        imported_blobs,
        resumed_skipped_blobs,
        registry_images_staged,
        freshness_vouch_issued,
        outbound_requests: 0,
        imported_at: now,
    };
    append_audit_entry(&args.state_dir.join("airgap-import-audit.jsonl"), &audit)?;
    Ok(audit)
}

fn is_registry_member(path: &str) -> bool {
    REGISTRY_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

fn resolve_installed_base(
    override_base: Option<&str>,
    state_dir: &Path,
    channel: &str,
) -> Result<Option<String>, AirgapCliError> {
    if let Some(base) = override_base {
        return Ok(Some(base.to_owned()));
    }
    read_installed_channel_manifest_sha(state_dir, channel)
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}
