// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! WFP provider/sublayer tier routing, transactional persistent service-SID sync, and the
//! dynamic-session engine backing `AllowServiceChildEgress` permits.

use std::collections::BTreeSet;
use std::ptr::null_mut;
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{
    FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND,
    FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_DISPLAY_DATA0, FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_PROVIDER0,
    FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_SUBLAYER0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmProviderAdd0, FwpmProviderGetByKey0, FwpmSubLayerAdd0, FwpmSubLayerGetByKey0,
};
use windows_sys::core::GUID;

use crate::WindowsSensorError;
use crate::wfp::{WfpFilterAction, WfpFilterRule, WfpSublayerPlan};
use crate::wfp_fences::WfpFenceEngine;
use crate::win_wfp::AppliedWfpRules;
use crate::win_wfp_filters::{encode_utf16_nul, install_single_filter};
use crate::win_wfp_sys::{
    WfpCallError, WfpEngineGuard, WfpTxGuard, hresult_to_u32, validate_wfp_plan_inputs,
};

pub(crate) const GRDR_WFP_PROVIDER_DYNAMIC_GUID: GUID =
    GUID::from_u128(0x6772_6472_0001_4000_8000_0000_0000_0001);
pub(crate) const GRDR_WFP_SUBLAYER_DYNAMIC_GUID: GUID =
    GUID::from_u128(0x6772_6472_0001_4000_8000_0000_0000_0002);
pub(crate) const GRDR_WFP_PROVIDER_PERSISTENT_GUID: GUID =
    GUID::from_u128(0x6772_6472_0001_4000_8000_0000_0000_0003);
pub(crate) const GRDR_WFP_SUBLAYER_PERSISTENT_GUID: GUID =
    GUID::from_u128(0x6772_6472_0001_4000_8000_0000_0000_0004);
pub(crate) const GRDR_WFP_PROVIDER_CHILD_PERMIT_GUID: GUID =
    GUID::from_u128(0x6772_6472_0001_4000_8000_0000_0000_0005);

/// Dynamic-session WFP engine for daemon child egress permits.
///
/// Permits use a dedicated provider GUID (`GRDR_WFP_PROVIDER_CHILD_PERMIT_GUID`) inside the
/// persistent daemon sublayer (`GRDR_WFP_SUBLAYER_PERSISTENT_GUID`) on a
/// `FWPM_SESSION_FLAG_DYNAMIC` session handle so they never overlap session sandbox fences and
/// vanish automatically if the daemon exits abruptly.
pub struct ChildPermitWfpEngine {
    session: Mutex<Option<WfpEngineGuard>>,
}

impl Default for ChildPermitWfpEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ChildPermitWfpEngine {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            session: Mutex::new(None),
        }
    }

    /// Drops the current dynamic session handle and opens a fresh `FWPM_SESSION_FLAG_DYNAMIC`
    /// session, used at startup and after a BFE restart.
    pub fn reset_dynamic_session(&self) -> Result<(), WindowsSensorError> {
        let mut slot = self.session.lock().map_err(|_| {
            WindowsSensorError::Wfp("child permit WFP session lock poisoned".into())
        })?;
        *slot = None;
        let fresh = WfpEngineGuard::open_dynamic_session().map_err(|rc| {
            WindowsSensorError::from(WfpCallError::from_status("FwpmEngineOpen0", rc))
        })?;
        *slot = Some(fresh);
        Ok(())
    }

    /// Removes any orphaned filters under `GRDR_WFP_PROVIDER_CHILD_PERMIT_GUID` inside
    /// `GRDR_WFP_SUBLAYER_PERSISTENT_GUID`.
    pub fn scrub_stale_child_permits(&self) -> Result<usize, WindowsSensorError> {
        let guard = WfpEngineGuard::open().map_err(|rc| {
            WindowsSensorError::from(WfpCallError::from_status("FwpmEngineOpen0", rc))
        })?;
        let stale = crate::win_wfp_bfe::provider_filter_ids(
            guard.handle,
            &GRDR_WFP_PROVIDER_CHILD_PERMIT_GUID,
            Some(&GRDR_WFP_SUBLAYER_PERSISTENT_GUID),
        )
        .map_err(WindowsSensorError::from)?;
        if stale.is_empty() {
            return Ok(0);
        }
        let ids: Vec<u64> = stale.into_iter().collect();
        remove_filter_ids_on_engine(&guard, &ids).map_err(WindowsSensorError::from)
    }
}

impl WfpFenceEngine for ChildPermitWfpEngine {
    fn session_filter_ids(&self) -> Result<BTreeSet<u64>, WindowsSensorError> {
        let guard = WfpEngineGuard::open().map_err(|rc| {
            WindowsSensorError::from(WfpCallError::from_status("FwpmEngineOpen0", rc))
        })?;
        crate::win_wfp_bfe::provider_filter_ids(
            guard.handle,
            &GRDR_WFP_PROVIDER_CHILD_PERMIT_GUID,
            Some(&GRDR_WFP_SUBLAYER_PERSISTENT_GUID),
        )
        .map_err(WindowsSensorError::from)
    }

    fn apply(&self, plan: &WfpSublayerPlan) -> Result<AppliedWfpRules, WindowsSensorError> {
        if plan
            .rules
            .iter()
            .any(|r| r.persistent || r.action != WfpFilterAction::AllowServiceChildEgress)
        {
            return Err(WindowsSensorError::Wfp(
                "ChildPermitWfpEngine accepts only non-persistent AllowServiceChildEgress rules"
                    .into(),
            ));
        }
        validate_wfp_plan_inputs(plan).map_err(WindowsSensorError::from)?;
        let mut slot = self.session.lock().map_err(|_| {
            WindowsSensorError::Wfp("child permit WFP session lock poisoned".into())
        })?;
        if slot.is_none() {
            match WfpEngineGuard::open_dynamic_session() {
                Ok(opened) => *slot = Some(opened),
                Err(rc) => {
                    let err = WfpCallError::from_status("FwpmEngineOpen0", rc);
                    return match err {
                        WfpCallError::AccessDenied { op, code } => Ok(AppliedWfpRules {
                            applied: false,
                            filter_ids: Vec::new(),
                            detail: format!("{op} denied (0x{code:08x})"),
                        }),
                        other => Err(other.into()),
                    };
                }
            }
        }
        let Some(guard) = slot.as_ref() else {
            return Err(WindowsSensorError::Wfp(
                "child permit WFP dynamic session unavailable".into(),
            ));
        };
        apply_child_permits_on_guard(guard, plan).map_err(WindowsSensorError::from)
    }

    fn remove(&self, filter_ids: &[u64]) -> Result<usize, WindowsSensorError> {
        if filter_ids.is_empty() {
            return Ok(0);
        }
        let slot = self.session.lock().map_err(|_| {
            WindowsSensorError::Wfp("child permit WFP session lock poisoned".into())
        })?;
        if let Some(guard) = slot.as_ref() {
            remove_filter_ids_on_engine(guard, filter_ids).map_err(WindowsSensorError::from)
        } else {
            drop(slot);
            let guard = WfpEngineGuard::open().map_err(|rc| {
                WindowsSensorError::from(WfpCallError::from_status("FwpmEngineOpen0", rc))
            })?;
            remove_filter_ids_on_engine(&guard, filter_ids).map_err(WindowsSensorError::from)
        }
    }
}

fn apply_child_permits_on_guard(
    guard: &WfpEngineGuard,
    plan: &WfpSublayerPlan,
) -> Result<AppliedWfpRules, WfpCallError> {
    let tx = WfpTxGuard::begin(guard)
        .map_err(|rc| WfpCallError::from_status("FwpmTransactionBegin0", rc))?;
    if !check_sublayer_present(guard.handle, &GRDR_WFP_SUBLAYER_PERSISTENT_GUID)? {
        return Err(WfpCallError::InvalidInput(
            "persistent daemon WFP sublayer must exist before adding child egress permits".into(),
        ));
    }
    ensure_provider(guard.handle, &GRDR_WFP_PROVIDER_CHILD_PERMIT_GUID, false)?;
    let mut filter_ids = Vec::with_capacity(plan.rules.len());
    for rule in &plan.rules {
        filter_ids.push(install_single_filter(
            guard.handle,
            rule,
            GRDR_WFP_PROVIDER_CHILD_PERMIT_GUID,
            GRDR_WFP_SUBLAYER_PERSISTENT_GUID,
        )?);
    }
    tx.commit()
        .map_err(|rc| WfpCallError::from_status("FwpmTransactionCommit0", rc))?;
    Ok(AppliedWfpRules {
        applied: true,
        filter_ids,
        detail: format!(
            "installed {} dynamic-session child egress filters",
            plan.rules.len()
        ),
    })
}

fn remove_filter_ids_on_engine(
    guard: &WfpEngineGuard,
    filter_ids: &[u64],
) -> Result<usize, WfpCallError> {
    let tx = WfpTxGuard::begin(guard)
        .map_err(|rc| WfpCallError::from_status("FwpmTransactionBegin0", rc))?;
    let mut removed = 0usize;
    let not_found = hresult_to_u32(FWP_E_FILTER_NOT_FOUND);
    for &id in filter_ids {
        #[allow(unsafe_code, reason = "Delete child permit WFP filter by ID.")]
        // SAFETY: guard.handle is open in a transaction and id came from FwpmFilterAdd0 or enumeration.
        let rc = unsafe { FwpmFilterDeleteById0(guard.handle, id) };
        if rc == 0 {
            removed = removed.saturating_add(1);
        } else if rc != not_found {
            return Err(WfpCallError::from_status("FwpmFilterDeleteById0", rc));
        }
    }
    tx.commit()
        .map_err(|rc| WfpCallError::from_status("FwpmTransactionCommit0", rc))?;
    Ok(removed)
}

pub(crate) fn sync_persistent_win_wfp_plan(
    plan: &WfpSublayerPlan,
) -> Result<AppliedWfpRules, WindowsSensorError> {
    match sync_persistent_win_wfp_plan_tx(plan) {
        Ok(applied) => Ok(applied),
        Err(WfpCallError::AccessDenied { op, code }) => Ok(AppliedWfpRules {
            applied: false,
            filter_ids: Vec::new(),
            detail: format!("{op} denied (0x{code:08x})"),
        }),
        Err(err) => Err(err.into()),
    }
}

pub(crate) fn sync_persistent_win_wfp_plan_tx(
    plan: &WfpSublayerPlan,
) -> Result<AppliedWfpRules, WfpCallError> {
    if plan.rules.iter().any(|r| !r.persistent) {
        return Err(WfpCallError::InvalidInput(
            "persistent service WFP sync refuses non-persistent rules".to_string(),
        ));
    }
    validate_wfp_plan_inputs(plan)?;
    let guard =
        WfpEngineGuard::open().map_err(|rc| WfpCallError::from_status("FwpmEngineOpen0", rc))?;
    let tx = WfpTxGuard::begin(&guard)
        .map_err(|rc| WfpCallError::from_status("FwpmTransactionBegin0", rc))?;
    ensure_tier_provider_and_sublayer(guard.handle, plan.sublayer_weight, true)?;
    let existing = crate::win_wfp_bfe::provider_filter_ids(
        guard.handle,
        &GRDR_WFP_PROVIDER_PERSISTENT_GUID,
        Some(&GRDR_WFP_SUBLAYER_PERSISTENT_GUID),
    )?;
    for id in existing {
        #[allow(
            unsafe_code,
            reason = "Delete stale persistent WFP filter in sync transaction."
        )]
        // SAFETY: guard.handle is open in a transaction and id came from our persistent provider.
        let rc = unsafe { FwpmFilterDeleteById0(guard.handle, id) };
        if rc != 0 {
            return Err(WfpCallError::from_status("FwpmFilterDeleteById0", rc));
        }
    }
    let mut filter_ids = Vec::with_capacity(plan.rules.len());
    for rule in &plan.rules {
        filter_ids.push(install_single_filter(
            guard.handle,
            rule,
            GRDR_WFP_PROVIDER_PERSISTENT_GUID,
            GRDR_WFP_SUBLAYER_PERSISTENT_GUID,
        )?);
    }
    tx.commit()
        .map_err(|rc| WfpCallError::from_status("FwpmTransactionCommit0", rc))?;
    Ok(AppliedWfpRules {
        applied: true,
        filter_ids,
        detail: format!("synced {} persistent WFP filters", plan.rules.len()),
    })
}

pub(crate) fn ensure_provider(
    engine: HANDLE,
    prov_guid: &GUID,
    persistent: bool,
) -> Result<(), WfpCallError> {
    let mut existing_prov: *mut FWPM_PROVIDER0 = null_mut();
    #[allow(unsafe_code, reason = "Check WFP provider registration.")]
    // SAFETY: engine is open and existing_prov receives optional BFE allocation.
    let prov_rc = unsafe { FwpmProviderGetByKey0(engine, prov_guid, &mut existing_prov) };
    if !existing_prov.is_null() {
        #[allow(unsafe_code, reason = "Free FWPM_PROVIDER0 allocated by BFE.")]
        // SAFETY: existing_prov was returned by BFE and freed once unconditionally.
        unsafe {
            let mut free_target = existing_prov as *mut core::ffi::c_void;
            FwpmFreeMemory0(&mut free_target);
        }
    }
    if prov_rc == 0 {
        return Ok(());
    }
    if prov_rc != hresult_to_u32(FWP_E_PROVIDER_NOT_FOUND) {
        return Err(WfpCallError::from_status("FwpmProviderGetByKey0", prov_rc));
    }
    let brand = crate::brand_config::load_windows_brand_config()
        .map_err(|err| WfpCallError::InvalidInput(err.to_string()))?;
    let mut name = encode_utf16_nul(&brand.wfp_provider_name)?;
    let mut desc = encode_utf16_nul(&brand.wfp_provider_description)?;
    #[allow(unsafe_code, reason = "Register WFP provider.")]
    // SAFETY: name and desc UTF-16 buffers outlive FwpmProviderAdd0.
    let add_rc = unsafe {
        let mut prov: FWPM_PROVIDER0 = std::mem::zeroed();
        prov.providerKey = *prov_guid;
        prov.flags = if persistent {
            FWPM_PROVIDER_FLAG_PERSISTENT
        } else {
            0
        };
        prov.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: desc.as_mut_ptr(),
        };
        FwpmProviderAdd0(engine, &prov, null_mut())
    };
    if add_rc != 0 && add_rc != hresult_to_u32(FWP_E_ALREADY_EXISTS) {
        return Err(WfpCallError::from_status("FwpmProviderAdd0", add_rc));
    }
    Ok(())
}

pub(crate) fn ensure_tier_provider_and_sublayer(
    engine: HANDLE,
    weight: u16,
    persistent: bool,
) -> Result<(), WfpCallError> {
    let (prov_guid, sub_guid) = tier_guids(persistent);
    ensure_provider(engine, &prov_guid, persistent)?;
    if !check_sublayer_present(engine, &sub_guid)? {
        let brand = crate::brand_config::load_windows_brand_config()
            .map_err(|err| WfpCallError::InvalidInput(err.to_string()))?;
        let mut name = encode_utf16_nul(&brand.wfp_sublayer_name)?;
        let mut desc = encode_utf16_nul(&brand.wfp_sublayer_description)?;
        let mut prov_key = prov_guid;
        #[allow(unsafe_code, reason = "Register WFP sublayer.")]
        // SAFETY: name, desc, and prov_key outlive FwpmSubLayerAdd0.
        let add_rc = unsafe {
            let mut sub: FWPM_SUBLAYER0 = std::mem::zeroed();
            sub.subLayerKey = sub_guid;
            sub.flags = if persistent {
                FWPM_SUBLAYER_FLAG_PERSISTENT
            } else {
                0
            };
            sub.displayData = FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: desc.as_mut_ptr(),
            };
            sub.providerKey = &mut prov_key;
            sub.weight = weight;
            FwpmSubLayerAdd0(engine, &sub, null_mut())
        };
        if add_rc != 0 && add_rc != hresult_to_u32(FWP_E_ALREADY_EXISTS) {
            return Err(WfpCallError::from_status("FwpmSubLayerAdd0", add_rc));
        }
    }
    Ok(())
}

pub(crate) fn check_sublayer_present(
    engine: HANDLE,
    sub_guid: &GUID,
) -> Result<bool, WfpCallError> {
    let mut sublayer_ptr: *mut FWPM_SUBLAYER0 = null_mut();
    #[allow(unsafe_code, reason = "Check whether WFP sublayer is present.")]
    // SAFETY: engine is open and sublayer_ptr receives optional BFE allocation freed below.
    let sub_rc = unsafe { FwpmSubLayerGetByKey0(engine, sub_guid, &mut sublayer_ptr) };
    let non_null = !sublayer_ptr.is_null();
    if non_null {
        #[allow(
            unsafe_code,
            reason = "Free FWPM_SUBLAYER0 structure allocated by BFE."
        )]
        // SAFETY: sublayer_ptr was allocated by FwpmSubLayerGetByKey0 and is freed once unconditionally.
        unsafe {
            let mut free_target = sublayer_ptr as *mut core::ffi::c_void;
            FwpmFreeMemory0(&mut free_target);
        }
    }
    if sub_rc == 0 {
        return Ok(non_null);
    }
    if sub_rc == hresult_to_u32(FWP_E_SUBLAYER_NOT_FOUND) {
        return Ok(false);
    }
    Err(WfpCallError::from_status("FwpmSubLayerGetByKey0", sub_rc))
}

/// Returns `(provider_guid, sublayer_guid)` for a filter rule. Non-persistent child egress
/// permits use a dedicated provider inside the persistent sublayer so they never collide with
/// session sandbox fences and override the daemon block by weight (`docs/design/08`).
pub(crate) const fn rule_tier_guids(rule: &WfpFilterRule) -> (GUID, GUID) {
    match rule.action {
        WfpFilterAction::AllowServiceChildEgress => (
            GRDR_WFP_PROVIDER_CHILD_PERMIT_GUID,
            GRDR_WFP_SUBLAYER_PERSISTENT_GUID,
        ),
        WfpFilterAction::HardBlock | WfpFilterAction::AllowLoopbackProxyOnly => {
            tier_guids(rule.persistent)
        }
    }
}

pub(crate) const fn tier_guids(persistent: bool) -> (GUID, GUID) {
    if persistent {
        (
            GRDR_WFP_PROVIDER_PERSISTENT_GUID,
            GRDR_WFP_SUBLAYER_PERSISTENT_GUID,
        )
    } else {
        (
            GRDR_WFP_PROVIDER_DYNAMIC_GUID,
            GRDR_WFP_SUBLAYER_DYNAMIC_GUID,
        )
    }
}
