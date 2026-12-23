// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Signed runtime catalogue packs (`docs/design/05` section 3): one agent entry in a signed
//! envelope, verified against the keys trusted for `catalogue-pack` and layered over the catalogue
//! built into the release. A new agent ships as content, with no new build. The envelope itself
//! lives in `grdr_model::catalogue_pack`, so the privileged daemon can check it without linking
//! the parsers here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use grdr_model::catalogue_pack::{
    CATALOGUE_PACK_EXTENSION, CataloguePackEnvelope, VerifiedCataloguePack,
};
use grdr_model::discovery_probe::{CataloguePackSource, CataloguePacksReport, CataloguePacksSync};
use grdr_model::{CodedError, TrustedKeyInfo};
use grdr_ports::LocalFsPort;

use crate::catalogue::{AgentCatalogue, AgentManifest};

const CODE_CATALOGUE_PACK: &str = "GRDR-AGENTS-0012";

/// The catalogue the release carries plus every pack accepted on top of it. It remembers the pack
/// accepted under each file name so a file that stops verifying keeps its last good entry.
#[derive(Debug, Clone)]
pub struct CatalogueStack {
    base: AgentCatalogue,
    accepted: BTreeMap<String, CataloguePackSource>,
    effective: AgentCatalogue,
}

fn pack_err(message: impl Into<String>) -> CodedError {
    CodedError::new(
        CODE_CATALOGUE_PACK,
        message,
        "Re-issue the pack with a key pinned for the catalogue-pack purpose.",
    )
}

impl AgentCatalogue {
    /// This catalogue with the entry in `pack` layered on, or why the entry was refused.
    pub fn with_pack(
        &self,
        pack: &CataloguePackSource,
        max_bytes: u64,
    ) -> Result<Self, CodedError> {
        if !u64::try_from(pack.yaml.len()).is_ok_and(|len| len <= max_bytes) {
            return Err(pack_err(format!("larger than {max_bytes} bytes")));
        }
        let entry: AgentManifest = Self::parse_agent_yaml(&pack.yaml)?;
        self.with_entry(entry, pack.kind)
    }
}

impl CatalogueStack {
    #[must_use]
    pub fn new(base: AgentCatalogue) -> Self {
        Self {
            effective: base.clone(),
            base,
            accepted: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn effective(&self) -> &AgentCatalogue {
        &self.effective
    }

    /// Rebuilds the effective catalogue from the release catalogue and `sync`. Layers apply from
    /// the catalogue up to the organisation. A file that failed verification, or whose entry no
    /// longer layers, keeps the entry accepted under its name before; a file that is gone drops.
    pub fn sync(&mut self, sync: &CataloguePacksSync, max_bytes: u64) -> CataloguePacksReport {
        let mut candidates: BTreeMap<&str, &CataloguePackSource> = sync
            .packs
            .iter()
            .map(|pack| (pack.name.as_str(), pack))
            .collect();
        for name in &sync.unverified {
            if let Some(previous) = self.accepted.get(name) {
                candidates.entry(name.as_str()).or_insert(previous);
            }
        }
        let unverified: BTreeSet<&str> = sync.unverified.iter().map(String::as_str).collect();
        let mut ordered: Vec<&CataloguePackSource> = candidates.into_values().collect();
        ordered.sort_by(|a, b| (a.kind, &a.name).cmp(&(b.kind, &b.name)));

        let mut next = self.base.clone();
        let mut accepted = BTreeMap::new();
        let mut held = Vec::new();
        let mut refused = Vec::new();
        for pack in ordered {
            let layered = next
                .with_pack(pack, max_bytes)
                .map(|layered| (layered, pack));
            let outcome = match layered {
                Ok(done) => Ok(done),
                Err(reason) => {
                    refused.push(format!("{}: {}", pack.name, reason.message));
                    self.accepted
                        .get(&pack.name)
                        .filter(|previous| *previous != pack)
                        .and_then(|previous| {
                            next.with_pack(previous, max_bytes)
                                .ok()
                                .map(|layered| (layered, previous))
                        })
                        .ok_or(())
                }
            };
            if let Ok((layered, source)) = outcome {
                if unverified.contains(source.name.as_str()) || source != pack {
                    held.push(source.name.clone());
                }
                next = layered;
                accepted.insert(source.name.clone(), source.clone());
            }
        }
        for name in &sync.unverified {
            if !accepted.contains_key(name) {
                refused.push(format!("{name}: not verified and no earlier entry to keep"));
            }
        }
        let route_plan = next.route_plan();
        self.effective = next;
        self.accepted = accepted;
        CataloguePacksReport {
            loaded: self.accepted.len(),
            refused,
            held,
            route_plan,
        }
    }
}

/// `base` with every pack in `dir` that verifies against `trusted` layered on, and what became of
/// each file. This is the one-shot form for a command that scans once; the daemon keeps a
/// [`CatalogueStack`] instead.
#[must_use]
pub fn catalogue_with_installed_packs(
    base: AgentCatalogue,
    dir: &Path,
    fs: &dyn LocalFsPort,
    trusted: &[TrustedKeyInfo],
) -> (AgentCatalogue, CataloguePacksReport) {
    let mut stack = CatalogueStack::new(base);
    let sync = read_catalogue_packs(dir, fs, trusted);
    let report = stack.sync(&sync, catalogue_file_max_bytes());
    (stack.effective().clone(), report)
}

fn catalogue_file_max_bytes() -> u64 {
    grdr_schema::limits::embedded_limits().map_or(0, |limits| {
        limits.endpoint.linux_sensor.catalogue_file_max_bytes
    })
}

/// Reads and verifies every envelope in `dir`. A file that cannot be read or verified is named in
/// `unverified`, never loaded.
#[must_use]
pub fn read_catalogue_packs(
    dir: &Path,
    fs: &dyn LocalFsPort,
    trusted: &[TrustedKeyInfo],
) -> CataloguePacksSync {
    let mut sync = CataloguePacksSync::default();
    let Ok(limits) = grdr_schema::limits::embedded_limits() else {
        return sync;
    };
    let max_bytes = limits.endpoint.linux_sensor.catalogue_file_max_bytes;
    let max_files = limits.endpoint.discovery.max_dir_entries_per_walk;
    if !fs.is_regular_dir_nofollow(dir) {
        return sync;
    }
    let Ok(mut files) = fs.read_dir_entries(dir) else {
        return sync;
    };
    files.sort();
    for path in files.into_iter().take(max_files) {
        let is_pack = path
            .extension()
            .is_some_and(|ext| ext == CATALOGUE_PACK_EXTENSION);
        let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            continue;
        };
        if !is_pack {
            continue;
        }
        let verified = fs
            .read_bounded_regular_string(&path, max_bytes)
            .map_err(pack_err)
            .and_then(|raw| CataloguePackEnvelope::verify(&raw, trusted));
        match verified {
            Ok(VerifiedCataloguePack { kind, yaml }) => {
                sync.packs.push(CataloguePackSource { name, kind, yaml });
            }
            Err(_) => sync.unverified.push(name),
        }
    }
    sync
}

#[cfg(test)]
#[path = "catalogue_packs_tests.rs"]
mod tests;
