// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Removes the persistent WFP objects of the product at uninstall. Persistent filters, their
//! sublayer and their provider survive a reboot and the removal of the package, so the uninstall
//! deletes them explicitly.

use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_FILTER0, FwpmFilterCreateEnumHandle0, FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0,
    FwpmFilterEnum0, FwpmFreeMemory0, FwpmProviderDeleteByKey0, FwpmSubLayerDeleteByKey0,
};
use windows_sys::core::GUID;

use crate::WindowsSensorError;
use crate::win_wfp_sys::{WfpCallError, WfpEngineGuard, WfpTxGuard, hresult_to_u32, tier_guids};

const FILTER_ENUM_PAGE: u32 = 256;

struct FilterEnumCursor<'a> {
    engine: &'a WfpEngineGuard,
    handle: HANDLE,
}

impl Drop for FilterEnumCursor<'_> {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            #[allow(unsafe_code, reason = "Close a WFP filter enumeration cursor.")]
            // SAFETY: handle came from FwpmFilterCreateEnumHandle0 on this engine.
            unsafe {
                let _ = FwpmFilterDestroyEnumHandle0(self.engine.handle, self.handle);
            }
        }
    }
}

pub(crate) fn remove_win_persistent_wfp() -> Result<usize, WindowsSensorError> {
    remove_persistent_wfp_inner().map_err(WindowsSensorError::from)
}

fn remove_persistent_wfp_inner() -> Result<usize, WfpCallError> {
    let (provider, sublayer) = tier_guids(true);
    let engine =
        WfpEngineGuard::open().map_err(|rc| WfpCallError::from_status("FwpmEngineOpen0", rc))?;
    let tx = WfpTxGuard::begin(&engine)
        .map_err(|rc| WfpCallError::from_status("FwpmTransactionBegin0", rc))?;
    let ids: Vec<u64> = provider_filters(&engine, &provider)?
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    for id in &ids {
        #[allow(unsafe_code, reason = "Delete a persistent WFP filter by id.")]
        // SAFETY: engine is open and the id was enumerated under the persistent provider.
        let rc = unsafe { FwpmFilterDeleteById0(engine.handle, *id) };
        if rc != 0 {
            return Err(WfpCallError::from_status("FwpmFilterDeleteById0", rc));
        }
    }
    #[allow(unsafe_code, reason = "Delete the persistent WFP sublayer.")]
    // SAFETY: engine is open and sublayer is a GUID that outlives the call.
    let sublayer_rc = unsafe { FwpmSubLayerDeleteByKey0(engine.handle, &sublayer) };
    if sublayer_rc != 0 && sublayer_rc != hresult_to_u32(FWP_E_SUBLAYER_NOT_FOUND) {
        return Err(WfpCallError::from_status(
            "FwpmSubLayerDeleteByKey0",
            sublayer_rc,
        ));
    }
    #[allow(unsafe_code, reason = "Delete the persistent WFP provider.")]
    // SAFETY: engine is open and provider is a GUID that outlives the call.
    let provider_rc = unsafe { FwpmProviderDeleteByKey0(engine.handle, &provider) };
    if provider_rc != 0 && provider_rc != hresult_to_u32(FWP_E_PROVIDER_NOT_FOUND) {
        return Err(WfpCallError::from_status(
            "FwpmProviderDeleteByKey0",
            provider_rc,
        ));
    }
    tx.commit()
        .map_err(|rc| WfpCallError::from_status("FwpmTransactionCommit0", rc))?;
    Ok(ids.len())
}

pub(crate) fn same_guid(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// Ids of the filters in `held` whose key is not in `wanted`.
pub(crate) fn stale_filter_ids(held: &[(u64, GUID)], wanted: &[GUID]) -> Vec<u64> {
    held.iter()
        .filter(|(_, key)| !wanted.iter().any(|w| same_guid(w, key)))
        .map(|(id, _)| *id)
        .collect()
}

/// Deletes every filter under `provider` whose key is not in `wanted`, in the caller's
/// transaction, and returns how many it removed.
pub(crate) fn delete_filters_not_in(
    engine: &WfpEngineGuard,
    provider: &GUID,
    wanted: &[GUID],
) -> Result<usize, WfpCallError> {
    let stale = stale_filter_ids(&provider_filters(engine, provider)?, wanted);
    for id in &stale {
        #[allow(
            unsafe_code,
            reason = "Delete a persistent WFP filter that left the plan."
        )]
        // SAFETY: engine is open and the id was enumerated under the persistent provider.
        let rc = unsafe { FwpmFilterDeleteById0(engine.handle, *id) };
        if rc != 0 {
            return Err(WfpCallError::from_status("FwpmFilterDeleteById0", rc));
        }
    }
    Ok(stale.len())
}

/// Id and key of every filter BFE holds under `provider`, read page by page.
fn provider_filters(
    engine: &WfpEngineGuard,
    provider: &GUID,
) -> Result<Vec<(u64, GUID)>, WfpCallError> {
    let mut raw: HANDLE = null_mut();
    #[allow(unsafe_code, reason = "Open a WFP filter enumeration cursor.")]
    // SAFETY: engine.handle is open; a null template enumerates every filter.
    let rc = unsafe { FwpmFilterCreateEnumHandle0(engine.handle, null(), &mut raw) };
    if rc != 0 {
        return Err(WfpCallError::from_status("FwpmFilterCreateEnumHandle0", rc));
    }
    let cursor = FilterEnumCursor {
        engine,
        handle: raw,
    };
    let mut ids = Vec::new();
    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
        let mut count: u32 = 0;
        #[allow(unsafe_code, reason = "Read one page of WFP filters.")]
        // SAFETY: the cursor is live and entries/count receive a BFE allocation freed below.
        let rc = unsafe {
            FwpmFilterEnum0(
                engine.handle,
                cursor.handle,
                FILTER_ENUM_PAGE,
                &mut entries,
                &mut count,
            )
        };
        if rc == 0 && !entries.is_null() {
            let len = usize::try_from(count).unwrap_or(0);
            #[allow(unsafe_code, reason = "Read the provider key and id of each filter.")]
            // SAFETY: BFE returned `count` filter pointers in `entries`, read before they are freed.
            unsafe {
                for &filter in std::slice::from_raw_parts(entries, len) {
                    if !filter.is_null()
                        && !(*filter).providerKey.is_null()
                        && same_guid(&*(*filter).providerKey, provider)
                    {
                        ids.push(((*filter).filterId, (*filter).filterKey));
                    }
                }
            }
        }
        if !entries.is_null() {
            #[allow(unsafe_code, reason = "Free the page BFE allocated.")]
            // SAFETY: entries came from FwpmFilterEnum0 and is freed once.
            unsafe {
                let mut target = entries.cast::<core::ffi::c_void>();
                FwpmFreeMemory0(&mut target);
            }
        }
        if rc != 0 {
            return Err(WfpCallError::from_status("FwpmFilterEnum0", rc));
        }
        if count < FILTER_ENUM_PAGE {
            return Ok(ids);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guid(n: u32) -> GUID {
        GUID {
            data1: n,
            data2: 0,
            data3: 0,
            data4: [0; 8],
        }
    }

    #[test]
    fn filters_missing_from_the_plan_are_stale() {
        let held = [(1, guid(10)), (2, guid(20)), (3, guid(30))];
        assert_eq!(stale_filter_ids(&held, &[guid(20)]), vec![1, 3]);
        assert_eq!(
            stale_filter_ids(&held, &[guid(10), guid(20), guid(30)]),
            Vec::<u64>::new()
        );
        assert_eq!(stale_filter_ids(&held, &[]), vec![1, 2, 3]);
    }
}
