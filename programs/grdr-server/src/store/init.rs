// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Building the server state at start: the storage a backend names, the tenant data restored from
//! it, the operator realm, and the keys and identifiers every other part of the server reads.

use super::*;

enum SnapshotFallback {
    Allow,
    Refuse,
}

impl AppState {
    #[cfg(test)]
    pub fn init(backend: StorageBackend, demo_seed: bool) -> Result<Self, CodedError> {
        Self::init_with_profile(ProfileKind::Embedded, backend, demo_seed)
    }

    #[cfg(test)]
    pub fn init_with_profile(
        profile: ProfileKind,
        backend: StorageBackend,
        demo_seed: bool,
    ) -> Result<Self, CodedError> {
        let seed = if demo_seed {
            SeedMode::Demo
        } else {
            SeedMode::Empty
        };
        Self::init_with_boot_trust(profile, backend, seed, BackendTrust::default())
    }

    pub fn init_with_boot_trust(
        profile: ProfileKind,
        backend: StorageBackend,
        seed: SeedMode,
        trust: BackendTrust<'_>,
    ) -> Result<Self, CodedError> {
        Self::init_with_options(profile, backend, seed, trust, None, SnapshotFallback::Allow)
    }

    /// Retries opening the store without reading `runtime-settings.json` or re-opening the Keys
    /// back end while PostgreSQL is unreachable.
    pub(crate) fn retry_init_with_boot_trust(
        profile: ProfileKind,
        backend: StorageBackend,
        seed: SeedMode,
        trust: BackendTrust<'_>,
    ) -> Result<Self, CodedError> {
        Self::init_with_options(
            profile,
            backend,
            seed,
            trust,
            None,
            SnapshotFallback::Refuse,
        )
    }

    #[cfg(test)]
    pub(crate) fn init_with_boot_defaults(
        profile: ProfileKind,
        backend: StorageBackend,
        seed: SeedMode,
        trust: BackendTrust<'_>,
        defaults_override: Option<grdr_wire::defaults::ResolvedDefaults>,
    ) -> Result<Self, CodedError> {
        Self::init_with_options(
            profile,
            backend,
            seed,
            trust,
            defaults_override,
            SnapshotFallback::Allow,
        )
    }

    fn init_with_options(
        profile: ProfileKind,
        backend: StorageBackend,
        seed: SeedMode,
        trust: BackendTrust<'_>,
        defaults_override: Option<grdr_wire::defaults::ResolvedDefaults>,
        snapshot_fallback: SnapshotFallback,
    ) -> Result<Self, CodedError> {
        validate_backend_endpoints(profile, &backend, trust)?;
        let policy = backend.transport_policy()?;

        let now = Timestamp::now();
        let limits = grdr_schema::limits::load_embedded_limits().map_err(|e| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Embedded operational limits failed to load: {e}"),
                "Restore contracts/limits.toml.",
            )
        })?;
        let opened = open_signing_key_and_storage(&backend, policy, trust);
        let (signing_key, storage, runtime_snapshots, without_store) = match opened {
            Ok(opened) => {
                let snapshots = RuntimeSnapshots::for_backend(
                    &backend,
                    trust.keys_config,
                    opened.snapshot_key,
                    limits.server.operator.boot_file_max_bytes,
                );
                (opened.signing_key, opened.storage, snapshots, None)
            }
            Err(err) => {
                if matches!(snapshot_fallback, SnapshotFallback::Refuse) {
                    return Err(err);
                }
                let snapshots = RuntimeSnapshots::for_backend(
                    &backend,
                    trust.keys_config,
                    None,
                    limits.server.operator.boot_file_max_bytes,
                );
                let resumed = snapshots.resume_without_store(err)?;
                // Only management /livez and /readyz run in this mode (startup_degraded.rs);
                // nothing signs tokens, receipts, bundles or check-in replies with this key.
                (ephemeral_signing_key()?, None, snapshots, Some(resumed))
            }
        };

        let schema_version = storage
            .as_deref()
            .map(EmbeddedStorage::schema_version)
            .transpose()?
            .unwrap_or_default();
        let defaults = match defaults_override {
            Some(d) => Arc::new(d),
            None => Arc::new(defaults_source::load_server_defaults()?),
        };
        let mut data = match &storage {
            Some(store) => store.restore_store_data(&signing_key, now)?,
            None => StoreData::default(),
        };
        let is_fresh_store = storage.is_none()
            || (data.surfaces.compliance_by_org.is_empty()
                && data.surfaces.first_run_by_org.is_empty()
                && data.devices.is_empty());
        data.defaults = Arc::clone(&defaults);
        if is_fresh_store {
            data.privacy.identity_mode = defaults_source::identity_mode_from_defaults(&defaults);
            data.otlp_config.enabled = defaults.config.privacy.otlp_enabled;
            data.surfaces.first_run.selected_profile =
                defaults.config.install.recommended_profile.clone();
        }
        let signed_essentials = integrity::normalize_restored_packs(&signing_key, &mut data)?;
        // Degraded boot uses an ephemeral signing key, so skip respond-ops.json sealed under the
        // cluster key rather than failing on key_id mismatch; management probes never read it.
        if without_store.is_none()
            && let Some(respond) =
                surfaces_respond_store::load_persisted_respond(&backend, &signing_key)?
        {
            data.respond = respond;
        }
        data.respond.validate_on_restore()?;
        if let Some(store) = &storage {
            let org_ids = data.known_tuning_org_ids();
            data.detections.detect = store.load_detect_states(&org_ids)?;
            data.respond.suppressions = store.load_org_suppressions(&org_ids)?;
            data.detections.tunable_overrides = store.load_org_tunables(&org_ids)?;
        }

        match seed {
            SeedMode::Empty => {}
            #[cfg(any(test, feature = "demo-seed"))]
            SeedMode::Demo => demo::apply_demo_seed(&mut data, now),
        }

        let page_key = signing_key.derive_aead_key("aip158.page_token");
        let (live_tx, _) = broadcast::channel(256);
        let kv = kv::DurableKv::new(storage.clone())?;
        let operator_kv = kv::DurableKv::new_operator(storage.clone())?;
        let identity_dir = match &backend {
            StorageBackend::Disk(dir) => Some(dir.as_path()),
            StorageBackend::Ha { state_dir, .. }
            | StorageBackend::Distributed { state_dir, .. } => Some(state_dir.as_path()),
            StorageBackend::Memory => None,
        };
        let operator_realm = Arc::new(match &without_store {
            None => operator_realm::OperatorRealmStore::load_or_init(
                &operator_kv,
                &signing_key,
                &limits.server.operator,
                &defaults,
                operator_realm::anchor::AuditAnchor::in_state_dir(identity_dir),
            )?,
            Some(resumed) => operator_realm::OperatorRealmStore::from_snapshot(
                &operator_kv,
                &signing_key,
                &limits.server.operator,
                &defaults,
                &resumed.settings,
            )?,
        });
        let (version, governance) = operator_realm.snapshot_governance(&operator_kv)?;
        if without_store.is_none() {
            runtime_snapshots.record(&governance);
        }
        data.held_ceiling = operator_ceiling::HeldCeiling::current(version, &governance.current);
        #[cfg(feature = "demo-seed")]
        if matches!(seed, SeedMode::Demo)
            && let Some(dir) = identity_dir
        {
            crate::fleet_key::ensure_demo_online_keys(dir, &limits.server.keys)?;
        }
        let (fleet_key, deployment_id) =
            FleetKey::load(identity_dir, &signing_key, &limits.server.keys)?;
        let fleet_replies = Arc::new(FleetReplySigner::new(deployment_id));
        let enrolment_digest_key = Arc::new(deployment_credentials::load_enrolment_digest_key(
            identity_dir,
        )?);
        data.identity_vault_root = Some(Arc::new(identity_vault::load_identity_vault_key(
            identity_dir,
        )?));
        let role_cache = Arc::new(crate::access::RoleCache::from_limits(
            &limits.server.tenancy,
        ));
        let console_writes =
            write_revision::WriteRealm::new(kv.clone(), limits.server.rpc.write_lock_stripes);
        let operator_writes = write_revision::WriteRealm::new(
            operator_kv.clone(),
            limits.server.rpc.write_lock_stripes,
        );
        #[cfg(any(test, feature = "demo-seed"))]
        let demo_devices = if matches!(seed, SeedMode::Demo) {
            data.devices.clone()
        } else {
            Vec::new()
        };
        let detect = Arc::new(crate::detect::DetectHost::load(&limits.server.detect)?);
        let state = Self {
            limits: Arc::new(limits),
            defaults,
            kv,
            role_bindings: Arc::default(),
            role_cache,
            operator_kv,
            operator_realm,
            runtime_snapshots,
            policy_gate: Arc::new(tokio::sync::Mutex::new(())),
            support_request_gate: Arc::new(tokio::sync::Mutex::new(())),
            support_flush_gate: Arc::new(tokio::sync::Mutex::new(())),
            tls_rotation: Arc::default(),
            detect,
            activity_reads: Arc::default(),
            tail_polls: Arc::default(),
            #[cfg(test)]
            fail_persist: Arc::default(),
            #[cfg(test)]
            fail_support_audit: Arc::default(),
            operation_waits: Arc::default(),
            console_writes,
            operator_writes,
            inner: Arc::new(RwLock::new(data)),
            live_tx,
            storage,
            schema_health: Arc::new(RwLock::new(match &without_store {
                None => Ok(schema_version),
                Some(resumed) => Err(resumed.store_error.clone()),
            })),
            backend,
            ephemeral_outbox: false,
            outbox_key_file: None,
            signing_key,
            enrolment_digest_key,
            fleet_key: Arc::new(fleet_key),
            fleet_replies,
            page_key,
            revisions: Arc::new(RevisionTable::new()),
            operator_revisions: Arc::new(RevisionTable::new()),
            live_tickets: Arc::new(Mutex::new(BTreeMap::new())),
            feed: Arc::new(EventFeed::new()),
            vpa: Arc::new(VpaHooks::new(signed_essentials)),
            chat: Arc::new(ChatCallbacks::default()),
            device_endpoint: DeviceEndpoint::default(),
            org_policy_signers: Arc::from([]),
        };
        #[cfg(any(test, feature = "demo-seed"))]
        if matches!(seed, SeedMode::Demo) {
            state.seed_demo_credentials(&demo_devices)?;
        }
        Ok(state)
    }
}
