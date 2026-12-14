// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Offline `grdr verify-artefact`: Sigstore bundle, pinned release identity, TUF chain and
//! platform attestation.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use grdr_crypto::constant_time_eq;
use grdr_ports::dist::load_embedded_dist_manifest;
use grdr_update::{UpdateError, canonical_sha256};
use jiff::Timestamp;
use sigstore_verify::types::Artifact;

use crate::airgap::AirgapCliError;
use crate::airgap::verify_artefact_refusal::SigstoreRefusal;
use crate::airgap::verify_artefact_sigstore::{ReleaseIdentity, verify_sigstore_bundle};
pub use crate::airgap::verify_artefact_tuf::VerifyArtefactTufInputs;
use crate::airgap::verify_artefact_tuf::{
    ManifestBinding, PendingTufWatermarks, load_pinned_tuf_root, read_file_bounded,
    resolve_platform_sig_status, trusted_root_is_pinned_by_targets,
    verify_release_manifest_binding, verify_tuf_targets_chain,
};
use crate::airgap::verify_artefact_types::{ArtefactVerificationReport, PlatformSignatureStatus};
use crate::airgap_limits::airgap_limits;

#[derive(Debug, Clone, Args)]
pub struct VerifyArtefactCliArgs {
    #[arg(long)]
    pub artefact: PathBuf,
    /// Sigstore bundle (`.sigstore.json`) published next to the artefact.
    #[arg(long)]
    pub bundle: PathBuf,
    /// Sigstore `trusted_root.json`; must be pinned by `--trusted-root-sha256` or a verified TUF target.
    #[arg(long)]
    pub trusted_root: PathBuf,
    /// SHA-256 of the pinned `trusted_root.json`, confirmed out of band.
    #[arg(long)]
    pub trusted_root_sha256: Option<String>,
    #[arg(long)]
    pub release_manifest: Option<PathBuf>,
    #[arg(long)]
    pub release_manifest_dsse: Option<PathBuf>,
    #[arg(long)]
    pub tuf_root: Option<PathBuf>,
    /// Fingerprint of the project TUF root, confirmed out of band; required with `--tuf-root`.
    #[arg(long)]
    pub expected_root_fingerprint: Option<String>,
    #[arg(long)]
    pub tuf_timestamp: Option<PathBuf>,
    #[arg(long)]
    pub tuf_snapshot: Option<PathBuf>,
    #[arg(long)]
    pub tuf_targets: Option<PathBuf>,
    #[arg(long)]
    pub deployment_root: Option<PathBuf>,
    /// Fingerprint of the deployment TUF root, confirmed out of band; required with `--deployment-root`.
    #[arg(long)]
    pub expected_deployment_root_fingerprint: Option<String>,
    #[arg(long)]
    pub tuf_freshness: Option<PathBuf>,
    #[arg(long)]
    pub deployment_id: Option<String>,
    #[arg(long)]
    pub tuf_state_dir: Option<PathBuf>,
    #[arg(long)]
    pub platform_sig: Option<PathBuf>,
    /// OIDC issuer of the release signer; defaults to the value pinned in this build's distribution data.
    #[arg(long)]
    pub expected_issuer: Option<String>,
    /// Source repository of the release signer; defaults to this build's distribution data.
    #[arg(long)]
    pub expected_repository: Option<String>,
    /// Release workflow path; defaults to this build's distribution data.
    #[arg(long)]
    pub expected_workflow: Option<String>,
    /// Source ref the release was built from; a value ending in `/` pins a prefix. Defaults to this build's distribution data.
    #[arg(long)]
    pub expected_ref: Option<String>,
    /// SLSA v1 builder id a provenance bundle must name; defaults to this build's distribution data.
    #[arg(long)]
    pub expected_builder_id: Option<String>,
    /// SLSA v1 build type a provenance bundle must name; defaults to this build's distribution data.
    #[arg(long)]
    pub expected_build_type: Option<String>,
    #[arg(long, default_value_t = false)]
    pub require_platform_signature: bool,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

pub struct VerifyArtefactRequest<'a> {
    pub artefact: &'a Path,
    pub bundle: &'a Path,
    pub trusted_root: &'a Path,
    pub trusted_root_sha256: Option<&'a str>,
    pub release_manifest: Option<&'a Path>,
    pub tuf: &'a VerifyArtefactTufInputs<'a>,
    pub platform_sig: Option<&'a Path>,
    pub identity: &'a ReleaseIdentity,
    pub require_platform_signature: bool,
}

pub(crate) fn embedded_release_identity() -> Result<ReleaseIdentity, AirgapCliError> {
    let signing = load_embedded_dist_manifest()
        .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?
        .signing;
    Ok(ReleaseIdentity {
        issuer: signing.oidc_issuer,
        repository: signing.repository,
        workflow_path: signing.workflow_path,
        source_ref: signing.source_ref,
        builder_id: signing.slsa_builder_id,
        build_type: signing.slsa_build_type,
    })
}

impl VerifyArtefactCliArgs {
    fn release_identity(&self) -> Result<ReleaseIdentity, AirgapCliError> {
        let base = embedded_release_identity()?;
        let pick = |name: &str, over: &Option<String>, pinned: String| match over {
            Some(value) if value.trim().is_empty() => Err(AirgapCliError::InvalidInput(format!(
                "--{name} must not be empty"
            ))),
            Some(value) => Ok(value.clone()),
            None => Ok(pinned),
        };
        Ok(ReleaseIdentity {
            issuer: pick("expected-issuer", &self.expected_issuer, base.issuer)?,
            repository: pick(
                "expected-repository",
                &self.expected_repository,
                base.repository,
            )?,
            workflow_path: pick(
                "expected-workflow",
                &self.expected_workflow,
                base.workflow_path,
            )?,
            source_ref: pick("expected-ref", &self.expected_ref, base.source_ref)?,
            builder_id: pick(
                "expected-builder-id",
                &self.expected_builder_id,
                base.builder_id,
            )?,
            build_type: pick(
                "expected-build-type",
                &self.expected_build_type,
                base.build_type,
            )?,
        })
    }
}

pub fn handle_verify_artefact_args(args: VerifyArtefactCliArgs) -> ExitCode {
    if args.tuf_state_dir.is_some()
        && crate::caller::gate(
            crate::caller::Effect::Mutate,
            &crate::caller::detect_caller(),
        ) == crate::caller::Gate::Refuse
    {
        eprintln!(
            "`grdr verify-artefact --tuf-state-dir` mutates persisted watermarks, so an agent cannot run it. Ask a person to run it."
        );
        return crate::caller::Contract::load().map_or(ExitCode::FAILURE, |c| c.refused_exit());
    }
    let json = args.json;
    match run_verify_artefact(&args) {
        Ok((report, identity)) => {
            if json {
                match serde_json::to_string_pretty(&serde_json::json!({
                    "apiVersion": "grdr.cli.v1alpha1",
                    "type": "verify.artefact",
                    "report": report,
                })) {
                    Ok(txt) => println!("{txt}"),
                    Err(e) => {
                        eprintln!("GRDR-AIRGAP-0002: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!(
                    "Verified offline artefact {} (sha256={}, signed by the pinned {}@{}, platform_sig={})",
                    report.artefact_path,
                    report.artefact_sha256,
                    identity.workflow_path,
                    identity.source_ref,
                    platform_status_label(report.platform_signature_status)
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => report_verify_failure(&err, json),
    }
}

fn run_verify_artefact(
    args: &VerifyArtefactCliArgs,
) -> Result<(ArtefactVerificationReport, ReleaseIdentity), AirgapCliError> {
    let identity = args.release_identity()?;
    let tuf = VerifyArtefactTufInputs {
        tuf_root: args.tuf_root.as_deref(),
        expected_root_fingerprint: args.expected_root_fingerprint.as_deref(),
        tuf_timestamp: args.tuf_timestamp.as_deref(),
        tuf_snapshot: args.tuf_snapshot.as_deref(),
        tuf_targets: args.tuf_targets.as_deref(),
        deployment_root: args.deployment_root.as_deref(),
        expected_deployment_root_fingerprint: args.expected_deployment_root_fingerprint.as_deref(),
        tuf_freshness: args.tuf_freshness.as_deref(),
        deployment_id: args.deployment_id.as_deref(),
        tuf_state_dir: args.tuf_state_dir.as_deref(),
        release_manifest_dsse: args.release_manifest_dsse.as_deref(),
    };
    let report = verify_artefact_offline(&VerifyArtefactRequest {
        artefact: &args.artefact,
        bundle: &args.bundle,
        trusted_root: &args.trusted_root,
        trusted_root_sha256: args.trusted_root_sha256.as_deref(),
        release_manifest: args.release_manifest.as_deref(),
        tuf: &tuf,
        platform_sig: args.platform_sig.as_deref(),
        identity: &identity,
        require_platform_signature: args.require_platform_signature,
    })?;
    Ok((report, identity))
}

pub fn verify_artefact_offline(
    req: &VerifyArtefactRequest<'_>,
) -> Result<ArtefactVerificationReport, AirgapCliError> {
    let (report, pending) = verify_artefact_offline_deferred(req)?;
    if let Some(pending) = pending {
        pending.commit()?;
    }
    Ok(report)
}

pub fn verify_artefact_offline_deferred(
    req: &VerifyArtefactRequest<'_>,
) -> Result<(ArtefactVerificationReport, Option<PendingTufWatermarks>), AirgapCliError> {
    let limits = airgap_limits()?;
    let now = Timestamp::now();
    let artefact_bytes = read_file_bounded(req.artefact, limits.max_artefact_bytes)?;
    let artefact_sha256 = canonical_sha256(&artefact_bytes);
    let trusted_root_raw = read_file_bounded(req.trusted_root, limits.max_meta_json_bytes)?;
    let trusted_root_sha256 = canonical_sha256(&trusted_root_raw);

    let root = req
        .tuf
        .tuf_root
        .map(|path| load_pinned_tuf_root(path, req.tuf.expected_root_fingerprint, now))
        .transpose()?;
    let verified_chain = match (req.tuf.tuf_targets, root.as_ref()) {
        (Some(path), Some(root)) => Some(verify_tuf_targets_chain(
            path,
            root,
            req.tuf,
            &artefact_bytes,
            &artefact_sha256,
            now,
        )?),
        (Some(_), None) => {
            return Err(
                UpdateError::UnauthorizedRoot("--tuf-targets requires --tuf-root".into()).into(),
            );
        }
        (None, _) => None,
    };
    let verified_targets = verified_chain.as_ref().map(|chain| &chain.targets);

    match req.trusted_root_sha256 {
        Some(pin) => {
            if !constant_time_eq(pin.as_bytes(), trusted_root_sha256.as_bytes()) {
                return Err(SigstoreRefusal::TrustedRoot.refuse(format_args!(
                    "Sigstore trusted root sha256:{trusted_root_sha256} is not pinned: does not match --trusted-root-sha256"
                )));
            }
        }
        None => {
            let trusted_root_len = u64::try_from(trusted_root_raw.len()).unwrap_or(u64::MAX);
            let pinned_by_tuf = verified_targets.is_some_and(|targets| {
                trusted_root_is_pinned_by_targets(targets, &trusted_root_sha256, trusted_root_len)
            });
            if !pinned_by_tuf {
                return Err(SigstoreRefusal::TrustedRoot.refuse(format_args!(
                    "Sigstore trusted root sha256:{trusted_root_sha256} is not pinned: pass --trusted-root-sha256 or verify it as a designated TUF target"
                )));
            }
        }
    }

    let bundle_raw = read_file_bounded(req.bundle, limits.max_meta_json_bytes)?;
    let bundle_json = std::str::from_utf8(&bundle_raw).map_err(|e| {
        SigstoreRefusal::Bundle.refuse(format_args!("Sigstore bundle is not UTF-8: {e}"))
    })?;
    let trusted_root_json = std::str::from_utf8(&trusted_root_raw).map_err(|e| {
        SigstoreRefusal::TrustedRoot.refuse(format_args!("trusted_root.json is not UTF-8: {e}"))
    })?;
    let evidence = verify_sigstore_bundle(
        Artifact::from_blob(&artefact_bytes),
        bundle_json,
        trusted_root_json,
        req.identity,
    )?;

    if let Some(manifest) = req.release_manifest {
        verify_release_manifest_binding(&ManifestBinding {
            manifest_path: manifest,
            manifest_dsse_path: req.tuf.release_manifest_dsse,
            root: root.as_ref(),
            verified_targets,
            trusted_root_sha256: &trusted_root_sha256,
            identity: req.identity,
            artefact_sha256: &artefact_sha256,
            now,
        })?;
    }
    let platform_signature_status = resolve_platform_sig_status(
        req.platform_sig,
        &artefact_sha256,
        root.as_ref(),
        req.identity,
        now,
    )?;
    if req.require_platform_signature
        && platform_signature_status != PlatformSignatureStatus::Verified
    {
        return Err(UpdateError::InvalidSignature(format!(
            "platform signature required but status is `{}`",
            platform_status_label(platform_signature_status)
        ))
        .into());
    }

    let pending_watermarks = verified_chain.and_then(|chain| chain.pending_watermarks);

    Ok((
        ArtefactVerificationReport {
            verified: true,
            artefact_path: req.artefact.display().to_string(),
            artefact_sha256,
            verified_at_signed_timestamp: evidence.signed_at,
            oidc_issuer: evidence.issuer,
            repository: evidence.repository,
            workflow_path: evidence.workflow_path,
            source_ref: evidence.source_ref,
            platform_signature_status,
            offline_mode: true,
        },
        pending_watermarks,
    ))
}

/// The `--json` failure document. A Sigstore refusal carries its code and reason name, so a script
/// never parses the message.
fn failure_json(err: &AirgapCliError) -> serde_json::Value {
    let mut doc = serde_json::json!({
        "apiVersion": "grdr.cli.v1alpha1",
        "type": "verify.artefact",
        "verified": false,
        "error": err.to_string(),
    });
    if let (AirgapCliError::Sigstore { refusal, .. }, Some(fields)) = (err, doc.as_object_mut()) {
        fields.insert("code".into(), refusal.code().into());
        fields.insert("reason".into(), refusal.reason().into());
    }
    doc
}

fn report_verify_failure(err: &AirgapCliError, json: bool) -> ExitCode {
    if json {
        println!("{}", failure_json(err));
    } else {
        eprintln!("{err}");
    }
    ExitCode::FAILURE
}

const fn platform_status_label(status: PlatformSignatureStatus) -> &'static str {
    match status {
        PlatformSignatureStatus::Verified => "verified",
        PlatformSignatureStatus::AuthenticodeChainUntrusted => "authenticode-chain-untrusted",
        PlatformSignatureStatus::NotPlatformSigned => "not platform-signed",
        PlatformSignatureStatus::Invalid => "invalid",
    }
}

#[cfg(test)]
#[path = "verify_artefact_tests.rs"]
pub(crate) mod tests;
