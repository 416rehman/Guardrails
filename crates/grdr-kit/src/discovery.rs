// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Read-only periodic agent discovery source built on `grdr-discover` and `LocalFsPort` (`D-24`, `P14`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use grdr_crypto::{domain_hmac_sha256, encode_lower_hex};
use grdr_discover::abom::{
    ABOM_SCHEMA, AgentBom, AgentDeclaration, ObservedAgentState, build_agent_bom,
    reconcile_inventory_diff,
};
use grdr_discover::abom_decl::{AbomChangeKind, diff_agent_boms};
use grdr_discover::catalogue::AgentCatalogue;
use grdr_kit_schema::{
    AgentDetected, AgentDiscoveryKind, AgentRemovalReason, AgentRemoved, ChannelKind, ControlPoint,
    ExecutableRef, KitIdentity, kit_event,
};
use grdr_ports::LocalFsPort;
use zeroize::Zeroize;

use crate::config::{CatalogueSource, DiscoveryRoots, DiscoverySourceConfig, ValidatedKitConfig};
use crate::declaration::VerifiedDeclaration;
use crate::discovery_probe::{
    SnapshotMeta, detect_default_roots, probe_catalogue_agent, probe_vendor_declaration,
};
use crate::error::KitError;
use crate::source::{SourceObservation, TelemetrySource};

const SOURCE_NAME: &str = "discovery";
const IDENTITY_HMAC_DOMAIN: &str = "grdr.kit.identity.v1";
const PUBLIC_PACKAGE_ID_PREFIX: &str = "pkg:";

/// Periodic agent discovery collector emitting `AgentDetected` / `AgentRemoved` observations.
pub(crate) struct DiscoverySource {
    device_id: String,
    user_id: Option<String>,
    hook_command: String,
    interval: Duration,
    max_config_bytes: u64,
    json_max_depth: usize,
    roots: DiscoveryRoots,
    catalogue: AgentCatalogue,
    declarations: Vec<VerifiedDeclaration>,
    fs: Arc<dyn LocalFsPort>,
    pseudonym_key: Vec<u8>,
    previous_bom: Option<AgentBom>,
    previous_meta: BTreeMap<String, SnapshotMeta>,
}

impl DiscoverySource {
    pub(crate) fn new(
        validated: &ValidatedKitConfig,
        cfg: &DiscoverySourceConfig,
        catalogue_source: &CatalogueSource,
        fs: Arc<dyn LocalFsPort>,
        pseudonym_key: &[u8],
    ) -> Result<Self, KitError> {
        let catalogue = match catalogue_source {
            CatalogueSource::Embedded => {
                AgentCatalogue::embedded().map_err(|err| KitError::Discovery {
                    detail: format!("{}: {}", err.code, err.message),
                })?
            }
        };
        let interval_ms = cfg
            .interval_ms
            .unwrap_or(validated.default_discovery_interval_ms);
        let roots = cfg
            .root_overrides
            .clone()
            .unwrap_or_else(detect_default_roots);
        Ok(Self {
            device_id: validated.device_id.clone(),
            user_id: validated.user_id.clone(),
            hook_command: cfg.hook_command.clone(),
            interval: Duration::from_millis(interval_ms),
            max_config_bytes: validated.discovery_max_config_bytes,
            json_max_depth: validated.discovery_json_max_depth,
            roots,
            catalogue,
            declarations: validated.declarations.clone(),
            fs,
            pseudonym_key: pseudonym_key.to_vec(),
            previous_bom: None,
            previous_meta: BTreeMap::new(),
        })
    }

    fn collect_snapshot(
        &self,
    ) -> (
        Vec<ObservedAgentState>,
        Vec<AgentDeclaration>,
        BTreeMap<String, SnapshotMeta>,
    ) {
        let mut observed = Vec::new();
        let mut meta_map = BTreeMap::new();
        let declared_list: Vec<AgentDeclaration> = self
            .declarations
            .iter()
            .map(|d| d.declaration.clone())
            .collect();
        let declared_ids: BTreeSet<&str> =
            declared_list.iter().map(|d| d.agent_id.as_str()).collect();
        let catalogue_ids: BTreeSet<&str> = self
            .catalogue
            .agents()
            .iter()
            .map(|m| m.id.as_str())
            .collect();

        for manifest in self.catalogue.agents() {
            if let Some((obs, meta)) = probe_catalogue_agent(
                self.fs.as_ref(),
                &self.roots,
                &self.hook_command,
                self.max_config_bytes,
                self.json_max_depth,
                manifest,
                &declared_ids,
            ) && !meta_map.contains_key(&obs.agent_id)
            {
                meta_map.insert(obs.agent_id.clone(), meta);
                observed.push(obs);
            }
        }

        for decl in &self.declarations {
            let agent_id = decl.declaration.agent_id.as_str();
            if meta_map.contains_key(agent_id) {
                continue;
            }
            if catalogue_ids.contains(agent_id) && decl.probe_paths.is_empty() {
                continue;
            }
            if let Some((obs, meta)) = probe_vendor_declaration(self.fs.as_ref(), &self.roots, decl)
            {
                meta_map.insert(obs.agent_id.clone(), meta);
                observed.push(obs);
            }
        }

        (observed, declared_list, meta_map)
    }

    fn keyed_hex(&self, payload: &str) -> String {
        let digest = domain_hmac_sha256(
            &self.pseudonym_key,
            IDENTITY_HMAC_DOMAIN,
            payload.as_bytes(),
        );
        encode_lower_hex(&digest).chars().take(32).collect()
    }

    /// Package ids name public software and pass through; every other id (path, signer or
    /// declared) leaves the kit only as a keyed digest so it cannot be matched offline.
    fn outbound_program_id(&self, program_id: &str) -> String {
        if program_id.starts_with(PUBLIC_PACKAGE_ID_PREFIX) {
            return program_id.to_owned();
        }
        let kind = program_id.split_once(':').map_or("id", |(kind, _)| kind);
        format!("{kind}:hmac_{}", self.keyed_hex(program_id))
    }

    fn instance_id(&self, agent_id: &str, program_id: &str) -> String {
        format!(
            "agi_{}",
            self.keyed_hex(&format!("{agent_id}:{program_id}"))
        )
    }

    fn build_detected_observation(
        &self,
        agent_id: &str,
        program_id: &str,
        meta: Option<&SnapshotMeta>,
    ) -> SourceObservation {
        let discovery_kind = meta
            .map(|m| m.discovery_kind)
            .unwrap_or(AgentDiscoveryKind::Config);
        let vendor_declared = meta.is_some_and(|m| m.vendor_declared);
        let install_path = meta.and_then(|m| m.install_path.clone());
        let agent_version = meta.and_then(|m| m.agent_version.clone());
        let executable_path = meta.and_then(|m| m.executable_path.clone());
        let signer = meta.and_then(|m| m.observed_signer.clone());
        let instance_id = self.instance_id(agent_id, program_id);

        SourceObservation {
            identity: KitIdentity {
                agent_type_id: format!("agt_{agent_id}"),
                agent_instance_id: instance_id,
                session_stack: Vec::new(),
                tool_call_id: None,
                pid: None,
                parent_pid: None,
                executable: Some(ExecutableRef {
                    name: agent_id.to_owned(),
                    identity: self.outbound_program_id(program_id),
                    signer,
                    executable_path,
                }),
                user_pseudonym: self.user_id.clone(),
            },
            payload: kit_event::Payload::AgentDetected(AgentDetected {
                agent_slug: agent_id.to_owned(),
                agent_version: agent_version.clone(),
                discovery_kind: discovery_kind as i32,
                vendor_declared,
                install_path,
            }),
            agent_version,
            control_point: ControlPoint::Sensor,
            channel: ChannelKind::Other,
            source_component: SOURCE_NAME.to_owned(),
        }
    }

    fn build_removed_observation(
        &self,
        agent_id: &str,
        program_id: &str,
        prev_meta: Option<&SnapshotMeta>,
        reason: AgentRemovalReason,
    ) -> SourceObservation {
        let instance_id = self.instance_id(agent_id, program_id);
        SourceObservation {
            identity: KitIdentity {
                agent_type_id: format!("agt_{agent_id}"),
                agent_instance_id: instance_id,
                session_stack: Vec::new(),
                tool_call_id: None,
                pid: None,
                parent_pid: None,
                executable: Some(ExecutableRef {
                    name: agent_id.to_owned(),
                    identity: self.outbound_program_id(program_id),
                    signer: prev_meta.and_then(|m| m.observed_signer.clone()),
                    executable_path: None,
                }),
                user_pseudonym: self.user_id.clone(),
            },
            payload: kit_event::Payload::AgentRemoved(AgentRemoved {
                agent_slug: agent_id.to_owned(),
                reason: reason as i32,
                exit_code: None,
            }),
            agent_version: prev_meta.and_then(|m| m.agent_version.clone()),
            control_point: ControlPoint::Sensor,
            channel: ChannelKind::Other,
            source_component: SOURCE_NAME.to_owned(),
        }
    }
}

impl Drop for DiscoverySource {
    fn drop(&mut self) {
        self.pseudonym_key.zeroize();
    }
}

impl TelemetrySource for DiscoverySource {
    fn name(&self) -> &'static str {
        SOURCE_NAME
    }

    fn poll_interval(&self) -> Duration {
        self.interval
    }

    fn poll(&mut self) -> Result<Vec<SourceObservation>, KitError> {
        let (observed, declared, meta_map) = self.collect_snapshot();
        // Only reconcile declarations that are presently active so non-present declarations with
        // probe_paths do not emit false positive detections.
        let active_declared: Vec<AgentDeclaration> = declared
            .into_iter()
            .filter(|d| meta_map.contains_key(&d.agent_id))
            .collect();
        let diff_records = reconcile_inventory_diff(&active_declared, &observed);
        let next_bom = build_agent_bom(&self.device_id, &diff_records, &observed);
        let empty_bom = AgentBom {
            schema: ABOM_SCHEMA.to_owned(),
            device_id: self.device_id.clone(),
            components: Vec::new(),
            bom_digest: String::new(),
        };
        let before_bom = self.previous_bom.as_ref().unwrap_or(&empty_bom);
        let changes = diff_agent_boms(before_bom, &next_bom);

        let mut observations = Vec::with_capacity(changes.len());
        for entry in changes {
            match entry.kind {
                AbomChangeKind::Added | AbomChangeKind::Changed => {
                    let meta = meta_map.get(&entry.agent_id);
                    let pid = entry
                        .after_program_id
                        .as_deref()
                        .or_else(|| meta.map(|m| m.program_id.as_str()))
                        .unwrap_or("");
                    // A changed program identity yields a new instance id, so the old instance is
                    // retired first. An unchanged identity re-announces the same instance id and
                    // consumers upsert it.
                    if let Some(before) = entry
                        .before_program_id
                        .as_deref()
                        .filter(|before| *before != pid)
                    {
                        let prev = self.previous_meta.get(&entry.agent_id);
                        observations.push(self.build_removed_observation(
                            &entry.agent_id,
                            before,
                            prev,
                            AgentRemovalReason::Superseded,
                        ));
                    }
                    observations.push(self.build_detected_observation(&entry.agent_id, pid, meta));
                }
                AbomChangeKind::Removed => {
                    let prev = self.previous_meta.get(&entry.agent_id);
                    let pid = entry
                        .before_program_id
                        .as_deref()
                        .or_else(|| prev.map(|m| m.program_id.as_str()))
                        .unwrap_or("");
                    let reason = match prev {
                        Some(m) if m.vendor_declared || m.is_config_only => {
                            AgentRemovalReason::ConfigRemoved
                        }
                        _ => AgentRemovalReason::Uninstalled,
                    };
                    observations.push(self.build_removed_observation(
                        &entry.agent_id,
                        pid,
                        prev,
                        reason,
                    ));
                }
            }
        }

        self.previous_bom = Some(next_bom);
        self.previous_meta = meta_map;
        Ok(observations)
    }
}
