// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Offline S-31 signing authority: a project root made by the phased ceremony with one key
//! directory per custodian, and bundle builds that stage, sign per custodian and assemble.

use std::path::{Path, PathBuf};

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_bundle_sign::{AssembleSigning, BuildSigning, sign_manifest_file};
use crate::airgap::airgap_bundle_tuf::root_fingerprint;
use crate::airgap::airgap_ceremony::{
    CeremonyKindCli, CeremonyPhase, KeysCeremonyArgs, run_keys_ceremony,
};
use crate::airgap::airgap_s31_extended::s31_ext_err;
use crate::airgap_bundle::{
    AirgapBuildOutcome, AirgapBuildSummary, AirgapFullBuildRequest, build_full_airgap_tar,
};

const ENV_RELEASE_SIGNER: &str = "env-release-signer";
const ENV_REBUILDER: &str = "env-rebuilder";
const ENV_RELEASE_OPS: &str = "env-release-ops";

#[derive(Debug, Clone)]
pub struct S31Authority {
    pub root_path: PathBuf,
    pub fingerprint: String,
    pub release_signer_key: PathBuf,
    pub rebuilder_key: PathBuf,
    pub ops_key: PathBuf,
}

pub fn run_phased_ceremony(
    work: &Path,
    kind: CeremonyKindCli,
    ceremony_id: &str,
    custodians: &[(&str, &str)],
    threshold: u32,
) -> Result<(), AirgapCliError> {
    let step = |phase, role: Option<&str>, env: Option<&str>, f: &dyn Fn(&mut KeysCeremonyArgs)| {
        let mut args = KeysCeremonyArgs {
            phase,
            kind: Some(kind),
            ceremony_id: ceremony_id.into(),
            role: role.map(Into::into),
            environment: env.map(Into::into),
            key_dir: env.map(|e| work.join(format!("envs/{e}/keys"))),
            contributions: Vec::new(),
            signatures: Vec::new(),
            draft: None,
            threshold,
            expires_days: Some(90),
            out: None,
            out_dir: None,
            json: false,
        };
        f(&mut args);
        run_keys_ceremony(&args)
    };
    let draft = work.join("root.draft.json");
    let mut contributions = Vec::new();
    for (role, env) in custodians {
        let out = work.join(format!("contributions/{role}.json"));
        step(CeremonyPhase::Contribute, Some(role), Some(env), &|a| {
            a.out = Some(out.clone());
        })?;
        contributions.push(out);
    }
    step(CeremonyPhase::Draft, None, None, &|a| {
        a.contributions = contributions.clone();
        a.out = Some(draft.clone());
    })?;
    let mut signatures = Vec::new();
    for (role, env) in custodians.iter().filter(|(role, _)| *role != "release-ops") {
        let out = work.join(format!("signatures/{role}.json"));
        step(CeremonyPhase::Sign, Some(role), Some(env), &|a| {
            a.draft = Some(draft.clone());
            a.out = Some(out.clone());
        })?;
        signatures.push(out);
    }
    step(CeremonyPhase::Combine, None, None, &|a| {
        a.draft = Some(draft.clone());
        a.signatures = signatures.clone();
        a.out_dir = Some(work.join("out"));
    })?;
    Ok(())
}

pub fn create_authority(work: &Path, ceremony_id: &str) -> Result<S31Authority, AirgapCliError> {
    run_phased_ceremony(
        work,
        CeremonyKindCli::Project,
        ceremony_id,
        &[
            ("release-signer", ENV_RELEASE_SIGNER),
            ("rebuilder", ENV_REBUILDER),
            ("release-ops", ENV_RELEASE_OPS),
        ],
        2,
    )?;
    let root_path = work.join("out/1.root.json");
    let raw = std::fs::read(&root_path).map_err(|e| s31_ext_err("S31-AUTH", &e.to_string()))?;
    let root: grdr_update::SignedMetadata<grdr_update::RootMetadata> =
        serde_json::from_slice(&raw).map_err(|e| s31_ext_err("S31-AUTH", &e.to_string()))?;
    let key = |env: &str, role: &str| work.join(format!("envs/{env}/keys/{role}.key"));
    Ok(S31Authority {
        fingerprint: root_fingerprint(&root.signed)?,
        root_path,
        release_signer_key: key(ENV_RELEASE_SIGNER, "release-signer"),
        rebuilder_key: key(ENV_REBUILDER, "rebuilder"),
        ops_key: key(ENV_RELEASE_OPS, "release-ops"),
    })
}

/// Stages the manifest, signs it once per custodian key, and assembles the bundle.
pub fn build_with_authority(
    req: &AirgapFullBuildRequest<'_>,
    authority: &S31Authority,
) -> Result<AirgapBuildSummary, AirgapCliError> {
    let mut staging = req.clone();
    staging.base.signing = BuildSigning::Stage;
    let AirgapBuildOutcome::Staged(staged) = build_full_airgap_tar(&staging)? else {
        return Err(s31_ext_err("S31-AUTH", "staging produced a bundle"));
    };
    let manifest = PathBuf::from(&staged.manifest_path);
    let mut signatures = Vec::new();
    for (index, key) in [&authority.release_signer_key, &authority.rebuilder_key]
        .into_iter()
        .enumerate()
    {
        let out = PathBuf::from(format!("{}.signature-{index}.json", staged.manifest_path));
        sign_manifest_file(&manifest, &staged.manifest_sha256, key, &out, &|_| {})?;
        signatures.push(out);
    }
    let mut assembling = req.clone();
    assembling.base.signing = BuildSigning::Assemble(AssembleSigning {
        project_root: &authority.root_path,
        expected_root_fingerprint: &authority.fingerprint,
        ops_key: &authority.ops_key,
        manifest_signatures: &signatures,
    });
    build_full_airgap_tar(&assembling)?.built()
}
