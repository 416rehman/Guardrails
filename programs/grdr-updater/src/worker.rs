// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Stateful supervised updater worker orchestrating TUF verification, `.grdrpack` A/B slot
//! activations, reboot-safe stabilization commits, handover markers, and update reports.

use std::path::PathBuf;

use grdr_model::InstallProfile;
use grdr_model::update::UpdateReport;
use grdr_os_clock::{Clock, SystemClock};
use grdr_os_keystore::device_keystore::KeyCustodyTier;
use grdr_peer_os::binary_sig::{DistTrust, load_embedded_dist_manifest};
use grdr_update::{RootMetadata, SignedMetadata, canonical_sha256};
use grdr_wire::messages::{UpdaterCommandFrame, UpdaterEventFrame};

use crate::cohort_fips::{worker_fips_self_test, worker_verify_handshake};
use crate::error::UpdaterError;
use crate::fs_safe::ensure_safe_dir;
use crate::handover::HandoverCoordinator;
use crate::journal_key::{JournalKeyCreation, JournalKeyStoreProbe, load_journal_signer};
use crate::journal_signer::JournalSigner;
use crate::signed_state::{SLOT_JOURNAL_FILE, present_journals, slot_binary_exists};
use crate::slots::{SlotActivationManager, UpdateAuthority};
use crate::state_lock::StateLock;
use crate::tuf_journal::TUF_JOURNAL_FILE;
use crate::verify::{DualRootVerifier, WorkerVerifierOpen};
use crate::worker_handlers::{slot_label, unknown_action_slot_fallback};

pub use crate::worker_ipc::{
    run_stdio_daemon_worker, run_stdio_daemon_worker_with_config,
    run_stdio_daemon_worker_with_runtime,
};

const DEFAULT_SELF_TEST_TIMEOUT_MS: u64 = 10_000;

/// Startup configuration provisioned by `grdr-daemon` or CLI for an `UpdaterWorkerState`.
#[derive(Clone, Debug)]
pub struct UpdaterWorkerConfig {
    pub authority: UpdateAuthority,
    pub install_profile: InstallProfile,
    pub project_root: Option<SignedMetadata<RootMetadata>>,
    pub deployment_root: Option<SignedMetadata<RootMetadata>>,
    pub deployment_id: Option<String>,
    /// What the host's hardware store for the journal key answered.
    pub journal_key_store: JournalKeyStoreProbe,
}

/// Optional runtime policies attached cleanly by CLI/tests without breaking `UpdaterWorkerConfig` literals.
#[derive(Clone, Debug)]
pub struct UpdaterWorkerRuntimeOptions {
    pub handover_dir: Option<PathBuf>,
    pub pgp_keyring: Option<Vec<u8>>,
    pub platform_trust: Option<DistTrust>,
    pub self_test_timeout_ms: u64,
    pub channel: String,
    pub device_id: String,
}

pub(crate) enum WorkerVerifierState {
    Unpinned,
    Active(Box<DualRootVerifier>),
    ExpiredProjectRecovery {
        deployment_root: Option<SignedMetadata<RootMetadata>>,
        deployment_id: Option<String>,
    },
}

/// Stateful worker managing verified slot transitions, handover markers, and persistent TUF roots.
pub struct UpdaterWorkerState {
    _state_lock: StateLock,
    pub(crate) state_root: PathBuf,
    pub(crate) journal_signer: JournalSigner,
    pub(crate) slots: SlotActivationManager,
    pub(crate) handover: HandoverCoordinator,
    pub(crate) verifier: WorkerVerifierState,
    pub(crate) pgp_keyring: Option<Vec<u8>>,
    pub(crate) platform_trust: DistTrust,
    pub(crate) self_test_timeout_ms: u64,
    pub(crate) channel: String,
    pub(crate) device_id: String,
    pub(crate) last_report: Option<UpdateReport>,
}

impl Default for UpdaterWorkerRuntimeOptions {
    fn default() -> Self {
        Self {
            handover_dir: None,
            pgp_keyring: None,
            platform_trust: None,
            self_test_timeout_ms: DEFAULT_SELF_TEST_TIMEOUT_MS,
            channel: "stable".to_owned(),
            device_id: "local".to_owned(),
        }
    }
}

impl Default for UpdaterWorkerConfig {
    fn default() -> Self {
        Self {
            authority: UpdateAuthority::SelfManaged,
            install_profile: InstallProfile::User,
            project_root: None,
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
        }
    }
}

impl UpdaterWorkerState {
    /// Open worker with default `SelfManaged` authority and unpinned initial roots.
    pub fn open(state_root: PathBuf) -> Result<Self, UpdaterError> {
        let clock = SystemClock::new();
        Self::open_with_config(state_root, UpdaterWorkerConfig::default(), &clock)
    }

    /// Open worker with pinned initial TUF roots and strict anti-reset journal loading.
    pub fn open_with_config(
        state_root: PathBuf,
        config: UpdaterWorkerConfig,
        clock: &dyn Clock,
    ) -> Result<Self, UpdaterError> {
        Self::open_with_runtime_options(
            state_root,
            config,
            UpdaterWorkerRuntimeOptions::default(),
            clock,
        )
    }

    /// Open worker with explicit handover export folder, OpenPGP keyring, and channel metadata.
    pub fn open_with_runtime_options(
        state_root: PathBuf,
        config: UpdaterWorkerConfig,
        runtime: UpdaterWorkerRuntimeOptions,
        clock: &dyn Clock,
    ) -> Result<Self, UpdaterError> {
        ensure_safe_dir(&state_root)?;
        let state_lock = StateLock::acquire(&state_root)?;
        let signer = load_journal_signer(
            config.install_profile,
            &state_root,
            JournalKeyCreation::FirstStart,
            &config.journal_key_store,
        )?;
        let custody = signer.custody_tier();
        tracing::info!(
            custody_tier = custody.as_str(),
            key_protection = custody.status_protection_label(),
            "journal key custody"
        );
        let journals = present_journals(&state_root)?;
        let has_journal = |file: &str| journals.iter().any(|journal| journal.file == file);
        let slots = if has_journal(SLOT_JOURNAL_FILE) {
            SlotActivationManager::open_existing(
                state_root.clone(),
                config.authority,
                signer.clone(),
            )?
        } else if !journals.is_empty() {
            return Err(UpdaterError::JournalUntrusted {
                detail: format!(
                    "refusing fresh slot journal when {} already exist",
                    journals
                        .iter()
                        .map(|j| j.file)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            });
        } else if slot_binary_exists(&state_root)? {
            return Err(UpdaterError::SlotTransitionInvalid {
                detail:
                    "slot binary exists without slots.journal.json; refusing fresh journal reset"
                        .into(),
            });
        } else {
            let version = env!("CARGO_PKG_VERSION");
            let initial_sha = canonical_sha256(format!("grdr-baseline:{version}").as_bytes());
            SlotActivationManager::open_or_init(
                state_root.clone(),
                config.authority,
                signer.clone(),
                version,
                1,
                initial_sha,
            )?
        };
        let tuf_journal_exists = has_journal(TUF_JOURNAL_FILE);
        let verifier = if config.project_root.is_some() || tuf_journal_exists {
            match DualRootVerifier::open_or_await_recovery(
                &state_root,
                &signer,
                config.project_root,
                config.deployment_root,
                config.deployment_id.as_deref(),
                clock,
            )? {
                WorkerVerifierOpen::Active(v) => WorkerVerifierState::Active(v),
                WorkerVerifierOpen::ExpiredProjectRoot {
                    deployment_root,
                    deployment_id,
                } => WorkerVerifierState::ExpiredProjectRecovery {
                    deployment_root,
                    deployment_id,
                },
            }
        } else {
            WorkerVerifierState::Unpinned
        };
        let platform_trust = match runtime.platform_trust {
            Some(trust) => trust,
            None => {
                load_embedded_dist_manifest()
                    .map_err(|e| UpdaterError::TufVerification {
                        detail: format!("load embedded dist.toml trust policy: {e}"),
                    })?
                    .trust
            }
        };
        let export_dir = runtime.handover_dir.or_else(|| {
            state_root
                .parent()
                .filter(|_p| state_root.file_name().is_some_and(|n| n == "updater-slots"))
                .map(PathBuf::from)
        });
        let handover =
            HandoverCoordinator::new(&state_root).with_signing(signer.clone(), export_dir);
        Ok(Self {
            _state_lock: state_lock,
            state_root,
            journal_signer: signer,
            slots,
            handover,
            verifier,
            pgp_keyring: runtime.pgp_keyring,
            platform_trust,
            self_test_timeout_ms: runtime.self_test_timeout_ms,
            channel: runtime.channel,
            device_id: runtime.device_id,
            last_report: None,
        })
    }

    pub(crate) fn trusted_project_root(&self) -> Option<&SignedMetadata<RootMetadata>> {
        match &self.verifier {
            WorkerVerifierState::Active(v) => v.project_root_signed(),
            WorkerVerifierState::Unpinned | WorkerVerifierState::ExpiredProjectRecovery { .. } => {
                None
            }
        }
    }

    /// How the journal key that seals this worker's state is held.
    #[must_use]
    pub fn journal_key_custody(&self) -> KeyCustodyTier {
        self.journal_signer.custody_tier()
    }

    #[must_use]
    pub const fn security_floor(&self) -> u64 {
        self.slots.security_floor()
    }

    #[must_use]
    pub const fn slots_manager(&self) -> &SlotActivationManager {
        &self.slots
    }

    /// Dispatch one `UpdaterCommandFrame` without failing open or rewriting pinned trust roots from payload.
    pub fn handle_command(
        &mut self,
        cmd: &UpdaterCommandFrame,
        clock: &dyn Clock,
    ) -> UpdaterEventFrame {
        let res = match cmd.action.as_str() {
            "query_slots" => self.query_slots_event(&cmd.command_id, clock),
            "last_report" => self.handle_last_report(cmd),
            "prepare_handover" => self.handle_prepare_handover(cmd, clock),
            "consume_handover" => self.handle_consume_handover(cmd, clock),
            "confirm_commit" => self.handle_confirm_commit(cmd, clock),
            "record_crash" => self.handle_record_crash(cmd, clock),
            "rollback" => self.handle_rollback(cmd, clock),
            "set_pin" => self.handle_set_pin(cmd),
            "set_pause" => self.handle_set_pause(cmd),
            "rotate_root" => self.handle_rotate_root(cmd, clock),
            "verify_tuf_repo" => self.handle_verify_tuf_repo(cmd, clock),
            "verify_and_activate" => self.handle_verify_and_activate(cmd, clock),
            "verify_pack_p7" => self.handle_verify_p7(cmd),
            "fips_self_test" => {
                let a = self.slots.active_slot();
                worker_fips_self_test(
                    cmd,
                    slot_label(a.slot),
                    &a.version,
                    self.slots.security_floor(),
                    clock,
                )
            }
            "verify_handshake" => {
                let a = self.slots.active_slot();
                worker_verify_handshake(
                    cmd,
                    &self.state_root,
                    self.trusted_project_root(),
                    slot_label(a.slot),
                    &a.version,
                    self.slots.security_floor(),
                    clock,
                )
            }
            other => Err(unknown_action_slot_fallback(other)),
        };
        let mut event = match res {
            Ok(ev) => ev,
            Err(err) => {
                self.record_error_report(&cmd.action, &err, clock);
                self.error_event(&cmd.command_id, &err)
            }
        };
        self.journal_key_custody()
            .as_str()
            .clone_into(&mut event.journal_key_custody);
        event
    }

    fn error_event(&self, command_id: &str, err: &UpdaterError) -> UpdaterEventFrame {
        let active = self.slots.active_slot();
        UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: command_id.to_owned(),
            active_slot: slot_label(active.slot).to_owned(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active: false,
            ok: false,
            error_code: err.code().to_owned(),
            detail: err.to_string(),
        }
    }
}
