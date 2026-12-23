// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Deployment-root resolution and freshness vouch signing for `grdr server airgap import`.

use grdr_crypto::{SigningKeypair, constant_time_eq};
use grdr_update::{
    FreshnessVouchRequest, RootMetadata, SignedMetadata, SnapshotMetadata, UpdateError,
    issue_freshness_vouch, verify_root_self,
};
use jiff::Timestamp;

use super::ServerAirgapImportArgs;
use crate::airgap::AirgapCliError;
use crate::airgap::server_keys_cli::FleetSource;
use crate::airgap_bundle::root_fingerprint;
use crate::airgap_limits::resolve_vouch_hours;
use crate::airgap_verify::read_root_metadata_file;
use crate::enrol_state::load_enrolment_root_pins;

const SECONDS_PER_HOUR: i64 = 3_600;

pub(super) struct PreparedDeploymentVouch {
    dep_root: RootMetadata,
    deployment_id: String,
    fleet_keys: Vec<SigningKeypair>,
}

pub(super) fn prepare_deployment_signer(
    args: &ServerAirgapImportArgs,
    now: Timestamp,
) -> Result<Option<PreparedDeploymentVouch>, AirgapCliError> {
    let has_files = args.deployment_key_dir.is_some() || !args.deployment_keys.is_empty();
    let has_keys = args.keys.is_set();
    if has_keys && has_files {
        return Err(crate::airgap::server_keys::refused(
            "sign with the server's fleet key or with key files, not both".into(),
        ));
    }
    let dep_root_path = match (&args.deployment_root, has_keys || has_files) {
        (None, false) => return Ok(None),
        (Some(path), true) => path,
        (Some(_), false) => {
            return Err(AirgapCliError::InvalidInput(
                "--deployment-root requires server storage flags (--data-dir, or --profile with --object-store-dir, and optional --keys-config) or --deployment-key for freshness vouching"
                    .into(),
            ));
        }
        (None, true) => {
            return Err(AirgapCliError::InvalidInput(
                "freshness vouching keys (--data-dir, --object-store-dir, --profile, --keys-config, or --deployment-key) require --deployment-root"
                    .into(),
            ));
        }
    };
    let _ = resolve_vouch_hours(args.valid_hours)?;
    let dep_root: SignedMetadata<RootMetadata> = read_root_metadata_file(dep_root_path)?;
    verify_root_self(&dep_root, now)?;
    let enrolled_pins = load_enrolment_root_pins(&args.state_dir)
        .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    if let Some(enrolled_dep_fp) = enrolled_pins.deployment_root_fingerprint {
        let actual_dep_fp = root_fingerprint(&dep_root.signed)?;
        if !constant_time_eq(actual_dep_fp.as_bytes(), enrolled_dep_fp.as_bytes()) {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "deployment root fingerprint `{actual_dep_fp}` does not match enrolment pin `{enrolled_dep_fp}`"
            ))
            .into());
        }
    }
    let store = if has_keys {
        Some(args.keys.open_for_signing()?)
    } else {
        None
    };
    // Key files sign for the site's org id; the server's keys for the deployment they hold.
    let key_file_deployment = store.is_none().then_some(args.org_id.as_str());
    let source = FleetSource::select(
        store.as_ref(),
        args.deployment_key_dir.as_deref(),
        &args.deployment_keys,
        key_file_deployment,
    )?
    .ok_or_else(|| AirgapCliError::InvalidInput("missing deployment vouching source".into()))?;
    let (deployment_id, fleet_keys) = source.signers(&dep_root.signed)?;
    Ok(Some(PreparedDeploymentVouch {
        dep_root: dep_root.signed,
        deployment_id,
        fleet_keys,
    }))
}

pub(super) fn issue_prepared_freshness_vouch(
    prepared: Option<&PreparedDeploymentVouch>,
    args: &ServerAirgapImportArgs,
    snap: &SignedMetadata<SnapshotMetadata>,
    root_version: u64,
    now: Timestamp,
) -> Result<Option<Vec<u8>>, AirgapCliError> {
    let Some(prepared) = prepared else {
        return Ok(None);
    };
    let key_refs: Vec<&SigningKeypair> = prepared.fleet_keys.iter().collect();
    let valid_hours = resolve_vouch_hours(args.valid_hours)?;
    let vouch_exp = Timestamp::from_second(
        now.as_second()
            .saturating_add(valid_hours.saturating_mul(SECONDS_PER_HOUR)),
    )
    .map_err(|e| AirgapCliError::InvalidInput(format!("freshness vouch expiry: {e}")))?;
    let vouch = issue_freshness_vouch(&FreshnessVouchRequest {
        deployment_root: &prepared.dep_root,
        fleet_signers: &key_refs,
        deployment_id: &prepared.deployment_id,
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
