// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Server air-gap bundle importer: two-half verification, resumable upload to
//! `FilesystemBlobStore`, operator audit logging, and offline freshness vouching.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use grdr_crypto::SigningKeypair;
use grdr_ports::{OrgId, SingleCtx};
use grdr_update::{
    BundleApprovalState, FreshnessVouchRequest, RootMetadata, SignedMetadata, SnapshotMetadata,
    UpdateError, UpdateTrust, canonical_sha256, issue_freshness_vouch, verify_airgap_bundle,
    verify_root_self,
};
use jiff::Timestamp;

use crate::airgap::airgap_bundle_tuf::load_deployment_signers;
use crate::airgap::airgap_cli_args::print_json_pretty;
use crate::airgap::airgap_import_ops::{
    BlobStagingPlan, ServerImportAuditEntry, append_audit_entry, stage_and_promote_bundle_blobs,
};
use crate::airgap::airgap_state::{
    check_and_update_watermarks, checked_now, load_yanks_for_verify, read_installed_manifest_sha,
    resolve_and_persist_trust_anchor, validate_safe_path_segment, yanks_to_halts,
};
use crate::airgap::airgap_update_import::refuse_halted_release;
use crate::airgap::airgap_verify_flow::inspect_bundle_root;
use crate::airgap::{AirgapCliError, exit_code_of};
use crate::airgap_bundle::{PATH_MANIFEST_JSON, root_fingerprint};
use crate::airgap_limits::resolve_vouch_hours;
use crate::airgap_verify::{
    ParsedTarBundle, extract_verified_artifacts, load_parsed_tar_bundle, read_root_metadata_file,
    verify_extended_bundle_rules, verify_required_bundle_envelope,
};
use crate::fs_safe::{atomic_write_bytes, ensure_safe_dir_all};

const SECONDS_PER_HOUR: i64 = 3_600;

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

/// Everything an import needs besides the source, shared by `server airgap import` and `update import`.
#[derive(Debug, Clone, Args)]
pub struct ImportOptions {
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
    pub deployment_key_dir: Option<PathBuf>,
    /// Freshness vouch validity in hours; defaults to and is capped by `airgap.*_freshness_vouch_hours`.
    #[arg(long)]
    pub valid_hours: Option<i64>,
    #[arg(long)]
    pub resume_session: Option<String>,
    /// Stage at most this many new blobs, then pause until a later `--resume-session` run.
    #[arg(long)]
    pub pause_after_blobs: Option<usize>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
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

    let parsed = load_parsed_tar_bundle(&args.bundle)?;
    let now = checked_now(Some(&args.state_dir))?;
    let trusted_root = resolve_and_persist_trust_anchor(
        args.root.as_deref(),
        Some(&args.state_dir),
        args.expected_fingerprint.as_deref(),
        &parsed,
        now,
        false,
    )?;
    if let Some(mirror_dir) = &args.mirror_dir {
        refuse_halted_release(
            mirror_dir,
            &parsed.manifest.bundle_id,
            &parsed.manifest.bundle_version,
            &trusted_root,
            now,
        )?;
    }
    let actual_root_fp = root_fingerprint(&trusted_root.signed)?;
    let root_version = trusted_root.signed.version;
    let mut trust = UpdateTrust::new(trusted_root, now)?;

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
    let outcome = verify_airgap_bundle(
        &trust,
        &parsed.envelope,
        &parsed.artifacts,
        &approval,
        &halts,
        now,
    )?;
    verify_required_bundle_envelope(&parsed, &outcome, &actual_root_fp)?;

    let installed_base =
        resolve_installed_base(args.installed_base_sha256.as_deref(), &args.state_dir);
    verify_extended_bundle_rules(&parsed, &outcome, installed_base.as_deref(), &yanks)?;
    let verified_tuf_snap = verify_embedded_tuf_snapshot(&mut trust, &parsed, now)?;
    let prepared_vouch =
        prepare_freshness_vouch(args, verified_tuf_snap.as_ref(), root_version, now)?;

    check_and_update_watermarks(
        &args.state_dir,
        &outcome,
        root_version,
        parsed.manifest.created_at,
        &parsed.manifest_sha256,
        false,
    )?;

    ensure_safe_dir_all(&args.state_dir, false)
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
    let (imported_blobs, resumed_skipped_blobs) = stage_and_promote_bundle_blobs(
        &BlobStagingPlan {
            blob_store_dir: &args.blob_store_dir,
            state_dir: &args.state_dir,
            ctx: &ctx,
            session_id: &session_id,
            bundle_version: &outcome.bundle_version,
            manifest_sha256: &parsed.manifest_sha256,
            artifacts: &parsed.artifacts,
            pause_after_blobs: args.pause_after_blobs,
        },
        now,
    )?;

    let mut registry_images_staged = 0usize;
    if let Some(reg_dir) = &args.registry_out {
        let image_items: Vec<_> = parsed
            .artifacts
            .iter()
            .filter(|a| a.path.starts_with("images/") || a.path.starts_with("charts/"))
            .cloned()
            .collect();
        registry_images_staged = image_items.len();
        extract_verified_artifacts(reg_dir, &image_items)?;
    }

    let freshness_vouch_issued = if let Some(vouch_bytes) = prepared_vouch {
        atomic_write_bytes(
            &args.state_dir.join("freshness-vouch.json"),
            &vouch_bytes,
            false,
        )
        .map_err(|e| io_err(&args.state_dir, &e.to_string()))?;
        true
    } else {
        false
    };

    resolve_and_persist_trust_anchor(
        args.root.as_deref(),
        Some(&args.state_dir),
        args.expected_fingerprint.as_deref(),
        &parsed,
        now,
        true,
    )?;
    check_and_update_watermarks(
        &args.state_dir,
        &outcome,
        root_version,
        parsed.manifest.created_at,
        &parsed.manifest_sha256,
        true,
    )?;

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

fn verify_embedded_tuf_snapshot(
    trust: &mut UpdateTrust,
    parsed: &ParsedTarBundle,
    now: Timestamp,
) -> Result<Option<SignedMetadata<SnapshotMetadata>>, AirgapCliError> {
    let (Some(ts), Some(snap), Some(targets)) = (
        parsed.tuf_timestamp.as_ref(),
        parsed.tuf_snapshot.as_ref(),
        parsed.tuf_targets.as_ref(),
    ) else {
        return Ok(None);
    };
    trust.verify_project_chain(ts, snap, targets, None, None, now)?;
    let desc = targets
        .signed
        .targets
        .get(PATH_MANIFEST_JSON)
        .ok_or_else(|| {
            UpdateError::MalformedMetadata(format!(
                "embedded TUF targets missing `{PATH_MANIFEST_JSON}` descriptor"
            ))
        })?;
    let expected_len = u64::try_from(parsed.manifest_bytes.len()).unwrap_or(u64::MAX);
    if desc.sha256 != parsed.manifest_sha256 || desc.length != expected_len {
        return Err(UpdateError::ArtifactIntegrity {
            target: PATH_MANIFEST_JSON.into(),
            detail: "embedded TUF targets descriptor diverges from airgap manifest".into(),
        }
        .into());
    }
    Ok(Some(snap.clone()))
}

fn prepare_freshness_vouch(
    args: &ServerAirgapImportArgs,
    verified_tuf_snap: Option<&SignedMetadata<SnapshotMetadata>>,
    root_version: u64,
    now: Timestamp,
) -> Result<Option<Vec<u8>>, AirgapCliError> {
    let (Some(dep_root_path), Some(dep_key_dir)) =
        (&args.deployment_root, &args.deployment_key_dir)
    else {
        return Ok(None);
    };
    let snap = verified_tuf_snap.ok_or_else(|| {
        UpdateError::MalformedMetadata(
            "bundle missing verified TUF timestamp/snapshot/targets chain required for freshness vouch"
                .into(),
        )
    })?;
    let dep_root: SignedMetadata<RootMetadata> = read_root_metadata_file(dep_root_path)?;
    verify_root_self(&dep_root, now)?;
    let fleet_keys = load_deployment_signers(dep_key_dir, &dep_root.signed)?;
    let key_refs: Vec<&SigningKeypair> = fleet_keys.iter().collect();
    let valid_hours = resolve_vouch_hours(args.valid_hours)?;
    let vouch_exp = Timestamp::from_second(
        now.as_second()
            .saturating_add(valid_hours.saturating_mul(SECONDS_PER_HOUR)),
    )
    .map_err(|e| AirgapCliError::InvalidInput(format!("freshness vouch expiry: {e}")))?;
    let vouch = issue_freshness_vouch(&FreshnessVouchRequest {
        deployment_root: &dep_root.signed,
        fleet_signers: &key_refs,
        deployment_id: &args.org_id,
        project_root_version: root_version,
        project_snapshot: &snap.signed,
        imported_at: now,
        issued_at: now,
        expires: vouch_exp,
    })?;
    let vouch_bytes = serde_json::to_vec_pretty(&vouch)
        .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    Ok(Some(vouch_bytes))
}

fn resolve_installed_base(override_base: Option<&str>, state_dir: &Path) -> Option<String> {
    override_base
        .map(ToOwned::to_owned)
        .or_else(|| read_installed_manifest_sha(state_dir))
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}
