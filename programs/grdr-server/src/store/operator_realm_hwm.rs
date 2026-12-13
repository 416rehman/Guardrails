// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The operator audit high-water mark: the most entries the ledger has ever counted, kept outside
//! the ledger row so a truncated, rolled-back or deleted ledger fails verification.

use grdr_model::CodedError;
use grdr_ports::operator_namespaces::OPERATOR_AUDIT_HWM;
use serde::{Deserialize, Serialize};

use crate::store::CODE_STORE_IO;
use crate::store::kv::{DurableKv, Expect, KvError, Versioned};

use super::ledger_ops::audit_kv_error;

pub(super) const KEY_HWM: &str = "hwm";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct HighWaterMark {
    pub entry_count: u64,
}

pub(super) fn load_hwm(kv: &DurableKv) -> Result<Option<Versioned<HighWaterMark>>, CodedError> {
    kv.get(OPERATOR_AUDIT_HWM, KEY_HWM).map_err(audit_kv_error)
}

/// Raises the high-water mark to `entry_count`. Failing here fails the append, so the caller
/// never acts on an entry whose rollback could go unnoticed.
pub(super) fn raise_hwm(
    kv: &DurableKv,
    entry_count: u64,
    cas_attempts: usize,
) -> Result<(), CodedError> {
    for _ in 0..cas_attempts.max(1) {
        let current = load_hwm(kv)?;
        if current
            .as_ref()
            .is_some_and(|v| v.value.entry_count >= entry_count)
        {
            return Ok(());
        }
        let expect = current.map_or(Expect::Absent, |v| Expect::Version(v.version));
        match kv.put(
            OPERATOR_AUDIT_HWM,
            KEY_HWM,
            expect,
            &HighWaterMark { entry_count },
        ) {
            Ok(_) => return Ok(()),
            Err(KvError::Mismatch { .. }) => {}
            Err(err) => return Err(audit_kv_error(err)),
        }
    }
    Err(CodedError::new(
        CODE_STORE_IO,
        "The operator audit high-water mark kept conflicting.",
        "Retry the operator request.",
    ))
}
