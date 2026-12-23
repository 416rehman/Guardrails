// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Offline S-31 signing authority: a project root made by the phased ceremony with one key
//! directory per custodian key, and bundle builds that stage, sign per custodian and assemble.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use grdr_update::{PROJECT_ROOT_KEYS, ProjectCustodian, RootDraft, TufRole};

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_bundle_online::sign_targets_file;
use crate::airgap::airgap_bundle_sign::{AssembleSigning, BuildSigning, sign_manifest_file};
use crate::airgap::airgap_bundle_tuf::root_fingerprint;
use crate::airgap::airgap_ceremony::{
    CeremonyKindCli, CeremonyPhase, KeysCeremonyArgs, run_keys_ceremony,
};
use crate::airgap::airgap_custody::KeyHolder;
use crate::airgap::airgap_s31_extended::s31_ext_err;
use crate::airgap_bundle::{
    AirgapBuildOutcome, AirgapBuildSummary, AirgapFullBuildRequest, build_full_airgap_tar,
};

const ENV_RELEASE_SIGNER: &str = "env-release-signer";
const ENV_REBUILDER: &str = "env-rebuilder";

#[derive(Debug, Clone)]
pub struct S31Authority {
    pub root_path: PathBuf,
    pub fingerprint: String,
    /// Private key file of every project root key, by its ceremony role.
    pub keys: BTreeMap<String, PathBuf>,
}

/// The signatures a bundle assembly takes, made per custodian from one staging run.
pub struct StagedSignatures {
    pub manifest: Vec<PathBuf>,
    pub targets: Vec<PathBuf>,
    pub tuf_keys: Vec<PathBuf>,
}

impl S31Authority {
    pub fn key(&self, role: &str) -> Result<&Path, AirgapCliError> {
        self.keys
            .get(role)
            .map(PathBuf::as_path)
            .ok_or_else(|| s31_ext_err("S31-AUTH", &format!("no `{role}` key")))
    }

    /// The private keys the ceremony made for `tuf_role`, in `PROJECT_ROOT_KEYS` order.
    pub fn role_keys(&self, tuf_role: TufRole) -> Result<Vec<&Path>, AirgapCliError> {
        PROJECT_ROOT_KEYS
            .iter()
            .filter(|k| k.tuf_role == tuf_role)
            .map(|k| self.key(k.role))
            .collect()
    }

    /// The snapshot and timestamp keys an assembly takes as `--tuf-key`.
    pub fn online_keys(&self) -> Result<Vec<PathBuf>, AirgapCliError> {
        let mut keys = Vec::new();
        for role in [TufRole::Snapshot, TufRole::Timestamp] {
            keys.extend(self.role_keys(role)?.into_iter().map(Path::to_path_buf));
        }
        Ok(keys)
    }

    /// Signs the staged manifest with each `binaries` key and the staged targets with each
    /// `targets` key, as each custodian does in its own environment.
    pub fn sign_staged(
        &self,
        manifest: &Path,
        manifest_sha256: &str,
        targets: &Path,
    ) -> Result<StagedSignatures, AirgapCliError> {
        let mut signed = StagedSignatures {
            manifest: Vec::new(),
            targets: Vec::new(),
            tuf_keys: self.online_keys()?,
        };
        for (index, key) in self.role_keys(TufRole::Binaries)?.into_iter().enumerate() {
            let out = PathBuf::from(format!("{}.signature-{index}.json", manifest.display()));
            sign_manifest_file(
                manifest,
                manifest_sha256,
                key,
                &KeyHolder::File,
                &out,
                &|_| {},
            )?;
            signed.manifest.push(out);
        }
        for (index, key) in self.role_keys(TufRole::Targets)?.into_iter().enumerate() {
            let out = PathBuf::from(format!("{}.signature-{index}.json", targets.display()));
            sign_targets_file(
                targets,
                manifest,
                manifest_sha256,
                key,
                &KeyHolder::File,
                &out,
            )?;
            signed.targets.push(out);
        }
        Ok(signed)
    }
}

/// The phased ceremony's key directory for `role`, one per key. Kept short: the conformance
/// suite nests it deep in the temp directory, under Windows' 260-character path limit.
fn custodian_key_dir(work: &Path, role: &str) -> PathBuf {
    work.join("keys").join(role)
}

/// Where the phased ceremony keeps `role`'s private key.
pub fn custodian_key_path(work: &Path, role: &str) -> PathBuf {
    custodian_key_dir(work, role).join(format!("{role}.key"))
}

/// Runs contribute, draft, sign (by every custodian holding a root key of the draft) and combine.
pub fn run_phased_ceremony(
    work: &Path,
    kind: CeremonyKindCli,
    ceremony_id: &str,
    custodians: &[(&str, &str)],
    threshold: u32,
) -> Result<(), AirgapCliError> {
    let step = |phase, role: Option<&str>, env: Option<&str>, f: &dyn Fn(&mut KeysCeremonyArgs)| {
        let key_dir = role.map(|r| custodian_key_dir(work, r));
        let mut args = KeysCeremonyArgs {
            phase,
            kind: Some(kind),
            ceremony_id: ceremony_id.into(),
            role: role.map(Into::into),
            environment: env.map(Into::into),
            key_dir,
            contributions: Vec::new(),
            signatures: Vec::new(),
            draft: None,
            online_keys: None,
            deployment_id: None,
            keys: Default::default(),
            threshold,
            expires_days: Some(90),
            env_keys: Vec::new(),
            contribution_digests: Vec::new(),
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
    let raw = std::fs::read(&draft).map_err(|e| s31_ext_err("S31-AUTH", &e.to_string()))?;
    let parsed: RootDraft =
        serde_json::from_slice(&raw).map_err(|e| s31_ext_err("S31-AUTH", &e.to_string()))?;
    let root_keys = parsed
        .root
        .roles
        .get(&TufRole::Root)
        .map(|r| r.key_ids.clone())
        .unwrap_or_default();
    let mut signatures = Vec::new();
    for contribution in parsed
        .contributions
        .iter()
        .filter(|c| root_keys.contains(&c.key_id))
    {
        let out = work.join(format!("signatures/{}.json", contribution.role));
        let env_bindings: Vec<String> = custodians
            .iter()
            .filter(|(_, env)| {
                env.trim()
                    .eq_ignore_ascii_case(contribution.environment.trim())
            })
            .map(|(role, _)| format!("{role}={}", custodian_key_path(work, role).display()))
            .collect();
        step(
            CeremonyPhase::Sign,
            Some(&contribution.role),
            Some(&contribution.environment),
            &|a| {
                a.env_keys = env_bindings.clone();
                a.draft = Some(draft.clone());
                a.out = Some(out.clone());
            },
        )?;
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
    let env = |custodian| match custodian {
        ProjectCustodian::ReleaseSigner => ENV_RELEASE_SIGNER,
        ProjectCustodian::Rebuilder => ENV_REBUILDER,
    };
    let custodians: Vec<(&str, &str)> = PROJECT_ROOT_KEYS
        .iter()
        .map(|k| (k.role, env(k.custodian)))
        .collect();
    run_phased_ceremony(work, CeremonyKindCli::Project, ceremony_id, &custodians, 2)?;
    let root_path = work.join("out/1.root.json");
    let raw = std::fs::read(&root_path).map_err(|e| s31_ext_err("S31-AUTH", &e.to_string()))?;
    let root: grdr_update::SignedMetadata<grdr_update::RootMetadata> =
        serde_json::from_slice(&raw).map_err(|e| s31_ext_err("S31-AUTH", &e.to_string()))?;
    Ok(S31Authority {
        fingerprint: root_fingerprint(&root.signed)?,
        root_path,
        keys: custodians
            .iter()
            .map(|(role, _)| ((*role).to_owned(), custodian_key_path(work, role)))
            .collect(),
    })
}

/// Stages the manifest and targets, signs them once per custodian key, and assembles the bundle.
pub fn build_with_authority(
    req: &AirgapFullBuildRequest<'_>,
    authority: &S31Authority,
) -> Result<AirgapBuildSummary, AirgapCliError> {
    let mut staging = req.clone();
    staging.base.signing = BuildSigning::Stage;
    let AirgapBuildOutcome::Staged(staged) = build_full_airgap_tar(&staging)? else {
        return Err(s31_ext_err("S31-AUTH", "staging produced a bundle"));
    };
    let signed = authority.sign_staged(
        Path::new(&staged.manifest_path),
        &staged.manifest_sha256,
        Path::new(&staged.targets_path),
    )?;
    let mut assembling = req.clone();
    assembling.base.signing = BuildSigning::Assemble(AssembleSigning {
        project_root: &authority.root_path,
        expected_root_fingerprint: &authority.fingerprint,
        tuf_keys: &signed.tuf_keys,
        manifest_signatures: &signed.manifest,
        targets_signatures: &signed.targets,
    });
    build_full_airgap_tar(&assembling)?.built()
}
