// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Persisted TUF journal opening and expired project-root recovery for `DualRootVerifier`.

use std::path::Path;

use grdr_os_clock::Clock;
use grdr_update::{RootMetadata, SignedMetadata, TufRootKind, UpdateError, UpdateTrust};

use crate::error::UpdaterError;
use crate::fs_safe::path_exists_nofollow;
use crate::journal_signer::JournalSigner;
use crate::tuf_journal::{
    collect_chain_resets, load_or_init_tuf_state_with_id, persist_rotated_tuf_journal,
};
use crate::verify::{DualRootVerifier, VerifierPersistence, WorkerVerifierOpen};

impl DualRootVerifier {
    /// Open persisted journal state or initialize it from bootstrap `--project-root-json` seed.
    pub fn open_or_init_bound(
        state_root: &Path,
        signer: &JournalSigner,
        project_root: Option<SignedMetadata<RootMetadata>>,
        deployment_root: Option<SignedMetadata<RootMetadata>>,
        deployment_id: Option<&str>,
        clock: &dyn Clock,
    ) -> Result<Self, UpdaterError> {
        let now = clock.now_wall().map_err(|e| UpdaterError::ClockFailed {
            detail: e.to_string(),
        })?;
        let journal_path = state_root.join("tuf-state.journal.json");
        if !path_exists_nofollow(&journal_path)? {
            let boot = project_root
                .clone()
                .ok_or_else(|| UpdaterError::TufVerification {
                    detail: "initial boot requires --project-root-json bootstrap seed".to_string(),
                })?;
            let mut pre = Self::with_timestamp(boot, deployment_root.clone(), now)?;
            if let Some(dep_id) = deployment_id {
                pre = pre.with_deployment_id(dep_id)?;
            }
            drop(pre);
        }
        let state = load_or_init_tuf_state_with_id(
            state_root,
            signer,
            project_root,
            deployment_root,
            deployment_id,
        )?;
        let mut verifier = Self::with_timestamp(
            state.project_root.clone(),
            state.deployment_root.clone(),
            now,
        )?;
        if let Some(ref dep_id) = state.deployment_id {
            verifier = verifier.with_deployment_id(dep_id.clone())?;
        }
        let (ts_wm, snap_wm, tgt_wm) = crate::tuf_journal::journal_watermarks(&state);
        verifier.trust.restore_watermarks(&ts_wm, &snap_wm, &tgt_wm);
        verifier.persistence = Some(VerifierPersistence {
            state_root: state_root.to_path_buf(),
            signer: signer.clone(),
            state,
        });
        Ok(verifier)
    }

    /// Open persisted journal state, entering fail-closed recovery mode only if an authenticated
    /// persisted `Project` root expired offline.
    pub fn open_or_await_recovery(
        state_root: &Path,
        signer: &JournalSigner,
        project_root: Option<SignedMetadata<RootMetadata>>,
        deployment_root: Option<SignedMetadata<RootMetadata>>,
        deployment_id: Option<&str>,
        clock: &dyn Clock,
    ) -> Result<WorkerVerifierOpen, UpdaterError> {
        match Self::open_or_init_bound(
            state_root,
            signer,
            project_root.clone(),
            deployment_root.clone(),
            deployment_id,
            clock,
        ) {
            Ok(v) => Ok(WorkerVerifierOpen::Active(Box::new(v))),
            Err(err) if path_exists_nofollow(&state_root.join("tuf-state.journal.json"))? => {
                let now = clock.now_wall().map_err(|e| UpdaterError::ClockFailed {
                    detail: e.to_string(),
                })?;
                let state = load_or_init_tuf_state_with_id(
                    state_root,
                    signer,
                    project_root,
                    deployment_root,
                    deployment_id,
                )?;
                if matches!(
                    UpdateTrust::new(state.project_root.clone(), now),
                    Err(UpdateError::MetadataExpired { .. })
                ) && state
                    .deployment_root
                    .as_ref()
                    .is_none_or(|d| d.signed.expires > now)
                {
                    Ok(WorkerVerifierOpen::ExpiredProjectRoot {
                        deployment_root: state.deployment_root,
                        deployment_id: state.deployment_id,
                    })
                } else {
                    Err(err)
                }
            }
            Err(err) => Err(err),
        }
    }

    /// Recover from a persisted expired `Project` root using a signed successor chain.
    pub fn recover_expired_project_root(
        state_root: &Path,
        signer: &JournalSigner,
        chain: &[SignedMetadata<RootMetadata>],
        deployment_root: Option<SignedMetadata<RootMetadata>>,
        deployment_id: Option<&str>,
        clock: &dyn Clock,
    ) -> Result<Self, UpdaterError> {
        let now = clock.now_wall().map_err(|e| UpdaterError::ClockFailed {
            detail: e.to_string(),
        })?;
        let final_root = chain
            .last()
            .cloned()
            .ok_or_else(|| UpdaterError::TufVerification {
                detail: "expired root recovery chain must contain at least one root".to_string(),
            })?;
        let mut state = load_or_init_tuf_state_with_id(
            state_root,
            signer,
            None,
            deployment_root,
            deployment_id,
        )?;
        let mut trust =
            UpdateTrust::recover_expired_project_root(state.project_root.clone(), chain, now)
                .map_err(|e| UpdaterError::TufVerification {
                    detail: e.to_string(),
                })?;
        if let Some(dep_root) = state.deployment_root.clone() {
            trust = trust.with_deployment_root(dep_root, now).map_err(|e| {
                UpdaterError::TufVerification {
                    detail: e.to_string(),
                }
            })?;
        }
        if let Some(dep_id) = state.deployment_id.clone() {
            trust =
                trust
                    .with_deployment_id(dep_id)
                    .map_err(|e| UpdaterError::TufVerification {
                        detail: e.to_string(),
                    })?;
        }
        let reset = collect_chain_resets(&state.project_root.signed.roles, chain);
        persist_rotated_tuf_journal(
            state_root,
            signer,
            &mut state,
            TufRootKind::Project,
            final_root.clone(),
            &reset,
        )?;
        let (ts_wm, snap_wm, tgt_wm) = crate::tuf_journal::journal_watermarks(&state);
        trust.restore_watermarks(&ts_wm, &snap_wm, &tgt_wm);
        let dep_meta = state.deployment_root.as_ref().map(|d| d.signed.clone());
        let dep_id = state.deployment_id.clone();
        Self::build_from_trust(
            trust,
            final_root.signed,
            dep_meta,
            dep_id,
            Some(VerifierPersistence {
                state_root: state_root.to_path_buf(),
                signer: signer.clone(),
                state,
            }),
        )
    }
}
