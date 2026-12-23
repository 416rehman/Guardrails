// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Customer packs: the packs an organisation writes itself, each owned by one layer.
//! Every other pack is managed (shipped, imported or signed elsewhere) and read-only here.

use std::collections::BTreeSet;

use grdr_model::{CodedError, LayerScope, PolicyPack};

pub(crate) const CODE_PACK_READ_ONLY: &str = "GRDR-POL-0016";

const CUSTOMER_PACK_VERSION: &str = "1";
const CUSTOMER_PACK_CHANNEL: &str = "customer";

/// A customer pack may read what the managed packs of its organisation declare they read, so its
/// rules lint the same way a rule written into a shipped pack did.
pub(super) fn managed_declared_reads(packs: &[PolicyPack]) -> BTreeSet<String> {
    packs
        .iter()
        .filter(|pack| LayerScope::owning_customer_pack(&pack.id).is_none())
        .flat_map(|pack| pack.declared_reads.iter().cloned())
        .collect()
}

pub(super) fn customer_pack(
    pack_id: &str,
    owner: &LayerScope,
    declared_reads: BTreeSet<String>,
) -> PolicyPack {
    PolicyPack {
        id: pack_id.to_owned(),
        name: format!("Customer rules ({})", owner.label()),
        description: format!("Rules written for the {} layer.", owner.label()),
        version: CUSTOMER_PACK_VERSION.into(),
        channel: CUSTOMER_PACK_CHANNEL.into(),
        rules: Vec::new(),
        declared_reads,
        key_id: None,
        signature: None,
    }
}

pub(super) fn ensure_customer_pack(pack: &PolicyPack) -> Result<(), CodedError> {
    match LayerScope::owning_customer_pack(&pack.id) {
        Some(_) => Ok(()),
        None => Err(pack_read_only(&pack.id)),
    }
}

pub(super) fn pack_read_only(pack_id: &str) -> CodedError {
    CodedError::new(
        CODE_PACK_READ_ONLY,
        format!("Policy pack `{pack_id}` is managed and read-only."),
        "Change its rules with a layer setting, or write a customer rule instead.",
    )
}
