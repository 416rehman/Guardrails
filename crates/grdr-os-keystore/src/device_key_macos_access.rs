// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The keychain access group a Secure Enclave key lives in: the first group the signed program
//! declares in its own `keychain-access-groups` entitlement. Each Guardrails program is signed
//! with its own group, so the daemon cannot use the updater's journal key and the reverse.

use std::ffi::c_void;

use core_foundation::array::CFArray;
use core_foundation::base::{
    CFAllocatorRef, CFGetTypeID, CFType, CFTypeRef, TCFType as _, ToVoid as _, kCFAllocatorDefault,
};
use core_foundation::dictionary::{CFDictionary, CFMutableDictionary};
use core_foundation::error::CFErrorRef;
use core_foundation::string::{CFString, CFStringRef};
use security_framework_sys::item::kSecAttrAccessGroup;

use crate::device_keystore::{
    DeviceKeyBackendKind, DeviceKeyError, PRECONDITION_KEYCHAIN_ENTITLEMENT,
};

const KEYCHAIN_ACCESS_GROUPS: &str = "keychain-access-groups";

#[allow(
    unsafe_code,
    reason = "Security.framework SecTask entitlement lookup has no safe wrapper."
)]
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecTaskCreateFromSelf(allocator: CFAllocatorRef) -> CFTypeRef;
    fn SecTaskCopyValueForEntitlement(
        task: CFTypeRef,
        entitlement: CFStringRef,
        error: *mut CFErrorRef,
    ) -> CFTypeRef;
}

/// The first keychain access group this program's code signature declares.
pub(crate) fn own_keychain_access_group() -> Option<String> {
    let entitlement = CFString::from_static_string(KEYCHAIN_ACCESS_GROUPS);
    let value = copy_own_entitlement(&entitlement)?;
    let groups = value.downcast_into::<CFArray>()?;
    let first: *const c_void = groups.get_all_values().first().copied()?;
    let group = cf_string_value(first)?;
    (!group.trim().is_empty()).then_some(group)
}

/// The precondition error for a program signed without its own access group.
pub(crate) fn missing_access_group() -> DeviceKeyError {
    DeviceKeyError::PreconditionUnmet {
        backend: DeviceKeyBackendKind::MacOsSecureEnclave,
        precondition: PRECONDITION_KEYCHAIN_ENTITLEMENT.into(),
        detail: "the program's code signature declares no keychain access group".into(),
    }
}

/// `attributes` with the key placed in `group`.
pub(crate) fn with_access_group(attributes: &CFDictionary, group: &CFString) -> CFDictionary {
    let mut scoped = CFMutableDictionary::from(attributes);
    #[allow(unsafe_code, reason = "Read Apple kSecAttrAccessGroup constant.")]
    // SAFETY: kSecAttrAccessGroup is an immutable CFString constant exported by Security.framework.
    let key = unsafe { kSecAttrAccessGroup };
    scoped.set(key.to_void(), group.to_void());
    scoped.to_immutable()
}

fn copy_own_entitlement(entitlement: &CFString) -> Option<CFType> {
    #[allow(
        unsafe_code,
        reason = "Call SecTaskCreateFromSelf and SecTaskCopyValueForEntitlement."
    )]
    // SAFETY: both calls follow the Create rule; each non-null result is wrapped exactly once
    // under the create rule, so it is released on drop. A null error out-pointer is allowed.
    unsafe {
        let task = SecTaskCreateFromSelf(kCFAllocatorDefault);
        if task.is_null() {
            return None;
        }
        let task = CFType::wrap_under_create_rule(task);
        let value = SecTaskCopyValueForEntitlement(
            task.as_CFTypeRef(),
            entitlement.as_concrete_TypeRef(),
            std::ptr::null_mut(),
        );
        if value.is_null() {
            return None;
        }
        Some(CFType::wrap_under_create_rule(value))
    }
}

fn cf_string_value(raw: *const c_void) -> Option<String> {
    #[allow(
        unsafe_code,
        reason = "Read a CFString element of an entitlement array."
    )]
    // SAFETY: `raw` comes from a live CFArray; its type is checked with CFGetTypeID before it is
    // wrapped under the get rule, which retains it for the wrapper's lifetime.
    unsafe {
        if raw.is_null() || CFGetTypeID(raw) != CFString::type_id() {
            return None;
        }
        Some(CFString::wrap_under_get_rule(raw.cast()).to_string())
    }
}
