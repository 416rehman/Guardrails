// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Extended offline S-31 scenarios: server import staging/promotion and signed mirror convergence/delta.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use grdr_blob::FilesystemBlobStore;
use grdr_core::policy::{ESSENTIALS_DISK_SIG_JSON, ESSENTIALS_SIGNED_FILES};
use grdr_crypto::SigningKeypair;
use grdr_ports::{BlobPort as _, OrgId, SingleCtx, TenantCtx, TenantPath};
use grdr_update::{RootKeyRole, RootMetadata, TufRole, TufRootKind, sign_metadata};
use jiff::Timestamp;

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_bundle_sign::BuildSigning;
use crate::airgap::airgap_import::{
    CommonImportOptions, ImportOptions, ServerAirgapImportArgs, run_server_airgap_import,
};
use crate::airgap::airgap_mirror::CeremonyKindCli;
use crate::airgap::airgap_policy::{
    OpenVexDocument, OpenVexStatement, VexStatus, evaluate_openvex_exposure,
};
use crate::airgap::airgap_s31::S31ScenarioReport;
use crate::airgap::airgap_s31_authority::{
    build_with_authority, create_authority, run_phased_ceremony,
};
use crate::airgap_bundle::{AirgapBuildRequest, AirgapFullBuildRequest};

pub fn s31_server_import_resumable_and_audit(
    root: &Path,
) -> Result<S31ScenarioReport, AirgapCliError> {
    let packs_root = root.join("packs");
    let images = root.join("images");
    let proj_ceremony = root.join("proj-ceremony");
    let dep_keys = root.join("dep-keys");
    let ceremony_out = root.join("dep-ceremony");
    for d in [&images, &dep_keys] {
        fs::create_dir_all(d).map_err(|e| s31_ext_err("S31-03", &e.to_string()))?;
    }
    write_s31_packs(&packs_root)?;
    write_s31_file(&images.join("server.oci"), b"img-bytes")?;

    let authority = create_authority(&proj_ceremony, "proj-c1")?;

    run_phased_ceremony(
        &ceremony_out,
        CeremonyKindCli::Deployment,
        "dep-c1",
        &[("custodian-1", "env-custodian-1")],
        1,
    )?;

    let tar_out = root.join("srv.tar");
    let mut req = empty_s31_req(&packs_root, &tar_out, "srv-b1", "1.0.0");
    req.images_dir = Some(&images);
    let summary = build_with_authority(&req, &authority)?;

    let state_dir = root.join("state");
    let blob_dir = root.join("blobs");
    let reg_out = root.join("reg");

    let mut import_args = ServerAirgapImportArgs {
        bundle: tar_out,
        options: ImportOptions {
            common: CommonImportOptions {
                root: Some(authority.root_path),
                expected_fingerprint: Some(summary.root_fingerprint),
                state_dir,
                blob_store_dir: blob_dir.clone(),
                mirror_dir: None,
                org_id: "site-airgap".into(),
                registry_out: Some(reg_out),
                installed_base_sha256: None,
                print_root: false,
                accept_terms: Some("wrong-digest".into()),
                operator_id: "alice".into(),
                yanks_file: None,
                deployment_root: Some(ceremony_out.join("out/1.root.json")),
                resume_session: Some("sess-1".into()),
                pause_after_blobs: Some(2),
                json: false,
            },
            deployment_key_dir: Some(dep_keys.clone()),
            keys: Default::default(),
            deployment_keys: Vec::new(),
            valid_hours: None,
        },
    };
    if run_server_airgap_import(&import_args).is_ok() {
        return Err(s31_ext_err("S31-03", "mismatched --accept-terms succeeded"));
    }

    import_args.accept_terms = Some(summary.manifest_sha256.clone());
    if run_server_airgap_import(&import_args).is_ok() {
        return Err(s31_ext_err(
            "S31-03",
            "missing deployment-fleet key should fail closed",
        ));
    }

    fs::copy(
        crate::airgap::airgap_s31_authority::custodian_key_path(&ceremony_out, "custodian-1"),
        dep_keys.join("deployment-fleet.key"),
    )
    .map_err(|e| s31_ext_err("S31-03", &e.to_string()))?;

    if run_server_airgap_import(&import_args).is_ok() {
        return Err(s31_ext_err("S31-03", "interrupted session should pause"));
    }

    let store =
        FilesystemBlobStore::open(&blob_dir).map_err(|e| s31_ext_err("S31-03", &e.to_string()))?;
    let org = OrgId::new("site-airgap").map_err(|e| s31_ext_err("S31-03", &e.to_string()))?;
    let single = SingleCtx::new(org);
    let final_tp = TenantPath::parse(&single, "bundles/1.0.0/images/server.oci")
        .map_err(|e| s31_ext_err("S31-03", &e.to_string()))?;
    let ctx = TenantCtx::Single(single);
    if store
        .get(&ctx, &final_tp)
        .map_err(|e| s31_ext_err("S31-03", &e.to_string()))?
        .is_some()
    {
        return Err(s31_ext_err(
            "S31-03",
            "interrupted upload leaked blob before promotion",
        ));
    }

    import_args.pause_after_blobs = None;
    let audit = run_server_airgap_import(&import_args)?;
    if audit.resumed_skipped_blobs != 2
        || audit.outbound_requests != 0
        || !audit.freshness_vouch_issued
    {
        return Err(s31_ext_err(
            "S31-03",
            "resumable import or audit invariants failed",
        ));
    }

    if store
        .get(&ctx, &final_tp)
        .map_err(|e| s31_ext_err("S31-03", &e.to_string()))?
        .is_none()
    {
        return Err(s31_ext_err(
            "S31-03",
            "promoted blob missing from FilesystemBlobStore",
        ));
    }

    Ok(S31ScenarioReport {
        id: "S31-03".into(),
        passed: true,
        detail:
            "server importer verified two-phase staging/promotion, audit JSONL, vouch, zero egress"
                .into(),
    })
}

pub fn empty_s31_req<'a>(
    packs_dir: &'a Path,
    out: &'a Path,
    bundle_id: &'a str,
    version: &'a str,
) -> AirgapFullBuildRequest<'a> {
    AirgapFullBuildRequest {
        base: AirgapBuildRequest {
            packs_dir,
            out,
            bundle_id,
            version,
            tuf_version: 1,
            expires_days: 90,
            halted_releases: &[],
            created_at: Timestamp::now(),
            signing: BuildSigning::Stage,
        },
        binaries_dir: None,
        images_dir: None,
        charts_dir: None,
        apt_dir: None,
        rpm_dir: None,
        docs_dir: None,
        terraform_dir: None,
        models_dir: None,
        csaf_dir: None,
        sources_dir: None,
        org_policy: None,
        catalogue_packs: None,
        sbom_path: None,
        vex_path: None,
        dependencies_lock_path: None,
        release_manifest_path: None,
        trusted_root_path: None,
        rollout_path: None,
        platforms: &[],
        delta_from_version: None,
        delta_from_manifest_sha256: None,
        minimum_base_version: None,
        security_floor: None,
        yanked_releases: &[],
        split_bytes: None,
    }
}

pub fn mk_s31_root(
    kind: TufRootKind,
    k: &SigningKeypair,
    expires: Timestamp,
) -> Result<grdr_update::SignedMetadata<RootMetadata>, AirgapCliError> {
    let role = RootKeyRole {
        key_ids: vec![k.key_id().to_owned()],
        threshold: 1,
    };
    let mut roles = BTreeMap::from([
        (TufRole::Root, role.clone()),
        (TufRole::Timestamp, role.clone()),
        (TufRole::Snapshot, role.clone()),
        (TufRole::Targets, role.clone()),
        (TufRole::Binaries, role.clone()),
        (TufRole::Rollout, role.clone()),
    ]);
    if kind == TufRootKind::Deployment {
        roles.insert(TufRole::Fleet, role);
    }
    Ok(sign_metadata(
        RootMetadata {
            root_kind: kind,
            version: 1,
            expires,
            keys: BTreeMap::from([(
                k.key_id().to_owned(),
                grdr_model::TrustedKeyInfo {
                    key_id: k.key_id().to_owned(),
                    public_key_b64: k.public_key_b64(),
                    purposes: Vec::new(),
                },
            )]),
            roles,
            consistent_snapshot: None,
        },
        &[k],
    )?)
}

pub fn write_s31_packs(packs_root: &Path) -> Result<(), AirgapCliError> {
    let essentials = packs_root.join("essentials");
    for &(path, bytes) in ESSENTIALS_SIGNED_FILES {
        write_s31_file(&essentials.join(path), bytes)?;
    }
    write_s31_file(
        &essentials.join("signature.json"),
        ESSENTIALS_DISK_SIG_JSON.as_bytes(),
    )
}

pub fn write_s31_file(path: &Path, bytes: &[u8]) -> Result<(), AirgapCliError> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| s31_ext_err("IO", &e.to_string()))?;
    }
    fs::write(path, bytes).map_err(|e| s31_ext_err("IO", &e.to_string()))
}

pub fn s31_ext_err(id: &str, detail: &str) -> AirgapCliError {
    AirgapCliError::InvalidInput(format!("S31[{id}]: {detail}"))
}

pub(super) fn verify_s31_openvex() -> Result<(), AirgapCliError> {
    let vex = OpenVexDocument {
        document_id: "vex-s31".into(),
        statements: vec![OpenVexStatement {
            vulnerability_id: "CVE-2026-0001".into(),
            product_id: "grdr".into(),
            status: VexStatus::NotAffected,
            justification: Some("component_not_present".into()),
        }],
    };
    let vex_report = evaluate_openvex_exposure(&vex, &["CVE-2026-0001", "CVE-2026-9999"]);
    if vex_report.suppressed_cves != vec!["CVE-2026-0001".to_owned()]
        || vex_report.active_affected_cves != vec!["CVE-2026-9999".to_owned()]
    {
        return Err(s31_ext_err("S31-06", "OpenVEX suppression logic failed"));
    }
    let conflict_vex = OpenVexDocument {
        document_id: "vex-conflict".into(),
        statements: vec![
            OpenVexStatement {
                vulnerability_id: "CVE-2026-1234".into(),
                product_id: "grdr".into(),
                status: VexStatus::Affected,
                justification: None,
            },
            OpenVexStatement {
                vulnerability_id: "CVE-2026-1234".into(),
                product_id: "grdr".into(),
                status: VexStatus::NotAffected,
                justification: Some("trailing-claim".into()),
            },
        ],
    };
    let conflict_report = evaluate_openvex_exposure(&conflict_vex, &["CVE-2026-1234"]);
    if !conflict_report.suppressed_cves.is_empty()
        || conflict_report.active_affected_cves != vec!["CVE-2026-1234".to_owned()]
    {
        return Err(s31_ext_err(
            "S31-06",
            "OpenVEX trailing NotAffected wrongly overrode Affected",
        ));
    }
    Ok(())
}
