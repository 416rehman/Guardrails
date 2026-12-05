// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The organisation key a `LakeStore` holds in memory, and how it is given up.

use std::sync::RwLockReadGuard;

use grdr_crypto::AeadKey;
use grdr_model::CodedError;
use grdr_ports::{BlobPort, CODE_LAKE_IO};

use crate::LakeStore;

impl<B: BlobPort> LakeStore<B> {
    pub fn release_key_lease(&self) {
        if let Ok(mut guard) = self.key_lease.lock() {
            guard.take();
        }
    }

    /// Drops the organisation key from memory (zeroised on drop) and its lease, so nothing in
    /// this process can seal or open the organisation's lake data again.
    pub fn retire_key(&self) {
        if let Ok(mut slot) = self.org_kek.write() {
            slot.take();
        }
        self.release_key_lease();
    }

    pub(crate) fn kek_slot(&self) -> Result<RwLockReadGuard<'_, Option<AeadKey>>, CodedError> {
        self.org_kek.read().map_err(|_| {
            CodedError::new(
                CODE_LAKE_IO,
                "Lake key lock poisoned.",
                "Restart storage subsystem.",
            )
        })
    }
}

pub(crate) fn live_kek<'a>(
    slot: &'a RwLockReadGuard<'_, Option<AeadKey>>,
) -> Result<&'a AeadKey, CodedError> {
    slot.as_ref().ok_or_else(|| {
        CodedError::new(
            CODE_LAKE_IO,
            "The organisation's lake key has been retired.",
            "The organisation is being deleted; its lake data can no longer be read or written.",
        )
    })
}
