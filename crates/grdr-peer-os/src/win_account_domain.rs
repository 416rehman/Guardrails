// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The Administrator account SIDs this machine trusts: RID 500 of the local account domain and,
//! when the machine is joined to one, of its primary domain. A SID that only ends in `-500`
//! under any other authority is not an administrator here.

use std::ffi::c_void;
use std::mem::MaybeUninit;
use std::ptr::NonNull;

use windows_sys::Win32::Security::Authentication::Identity::{
    LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LsaClose, LsaFreeMemory, LsaOpenPolicy,
    LsaQueryInformationPolicy, POLICY_ACCOUNT_DOMAIN_INFO, POLICY_INFORMATION_CLASS,
    POLICY_PRIMARY_DOMAIN_INFO, POLICY_VIEW_LOCAL_INFORMATION, PolicyAccountDomainInformation,
    PolicyPrimaryDomainInformation,
};
use windows_sys::Win32::Security::PSID;

use crate::PeerError;
use crate::win_token::psid_to_string;

const ADMINISTRATOR_RID: &str = "500";

struct PolicyHandle(LSA_HANDLE);

impl Drop for PolicyHandle {
    #[allow(unsafe_code, reason = "LsaClose on a handle LsaOpenPolicy returned")]
    fn drop(&mut self) {
        // SAFETY: `self.0` is a live policy handle owned by this guard.
        let _ = unsafe { LsaClose(self.0) };
    }
}

struct LsaBuffer(NonNull<c_void>);

impl Drop for LsaBuffer {
    #[allow(
        unsafe_code,
        reason = "LsaFreeMemory on a buffer LsaQueryInformationPolicy returned"
    )]
    fn drop(&mut self) {
        // SAFETY: `self.0` was allocated by LSA and is freed exactly once here.
        let _ = unsafe { LsaFreeMemory(self.0.as_ptr()) };
    }
}

/// The SIDs of the built-in Administrator accounts this machine trusts.
pub fn administrator_account_sids() -> Result<Vec<String>, PeerError> {
    let policy = open_local_policy()?;
    let mut sids = Vec::with_capacity(2);
    if let Some(account) = query_policy(&policy, PolicyAccountDomainInformation)?
        && let Some(domain) =
            domain_sid(&account, |info: &POLICY_ACCOUNT_DOMAIN_INFO| info.DomainSid)?
    {
        sids.push(administrator_of(&domain));
    }
    if let Some(primary) = query_policy(&policy, PolicyPrimaryDomainInformation)?
        && let Some(domain) = domain_sid(&primary, |info: &POLICY_PRIMARY_DOMAIN_INFO| info.Sid)?
    {
        sids.push(administrator_of(&domain));
    }
    if sids.is_empty() {
        return Err(PeerError::Unverifiable(
            "the local account domain SID is unavailable".to_string(),
        ));
    }
    Ok(sids)
}

fn administrator_of(domain_sid: &str) -> String {
    format!("{domain_sid}-{ADMINISTRATOR_RID}")
}

#[allow(unsafe_code, reason = "LsaOpenPolicy on the local machine")]
fn open_local_policy() -> Result<PolicyHandle, PeerError> {
    let attributes = LSA_OBJECT_ATTRIBUTES {
        Length: u32::try_from(std::mem::size_of::<LSA_OBJECT_ATTRIBUTES>()).unwrap_or(0),
        ..LSA_OBJECT_ATTRIBUTES::default()
    };
    let mut handle: LSA_HANDLE = 0;
    // SAFETY: a null system name opens the local policy; `attributes` and `handle` are valid.
    let status = unsafe {
        LsaOpenPolicy(
            std::ptr::null(),
            &attributes,
            u32::try_from(POLICY_VIEW_LOCAL_INFORMATION).unwrap_or(0),
            &mut handle,
        )
    };
    if status != 0 || handle == 0 {
        return Err(PeerError::Unverifiable(format!(
            "LsaOpenPolicy failed with NTSTATUS {status:#x}"
        )));
    }
    Ok(PolicyHandle(handle))
}

#[allow(
    unsafe_code,
    reason = "LsaQueryInformationPolicy into an LSA-owned buffer"
)]
fn query_policy(
    policy: &PolicyHandle,
    class: POLICY_INFORMATION_CLASS,
) -> Result<Option<LsaBuffer>, PeerError> {
    let mut buffer = MaybeUninit::<*mut c_void>::uninit();
    // SAFETY: `policy.0` is live and LSA writes one buffer pointer that `LsaBuffer` frees.
    let status = unsafe { LsaQueryInformationPolicy(policy.0, class, buffer.as_mut_ptr()) };
    if status != 0 {
        return Err(PeerError::Unverifiable(format!(
            "LsaQueryInformationPolicy({class}) failed with NTSTATUS {status:#x}"
        )));
    }
    // SAFETY: a successful call wrote the buffer pointer.
    Ok(NonNull::new(unsafe { buffer.assume_init() }).map(LsaBuffer))
}

#[allow(
    unsafe_code,
    reason = "reads the LSA policy struct the query class names"
)]
fn domain_sid<T>(
    buffer: &LsaBuffer,
    sid_of: impl Fn(&T) -> PSID,
) -> Result<Option<String>, PeerError> {
    // SAFETY: the caller pairs `T` with the information class LSA filled this buffer for.
    let info = unsafe { buffer.0.cast::<T>().as_ref() };
    let sid = sid_of(info);
    if sid.is_null() {
        return Ok(None);
    }
    psid_to_string(sid).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_administrator_lives_under_the_machine_account_domain() {
        let trusted = administrator_account_sids().expect("local account domain");
        let local = trusted.first().expect("local administrator");
        assert!(
            local.starts_with("S-1-5-21-") && local.ends_with("-500"),
            "{local}"
        );
        assert!(!trusted.iter().any(|sid| sid == "S-1-5-21-1-2-3-500"));
    }
}
