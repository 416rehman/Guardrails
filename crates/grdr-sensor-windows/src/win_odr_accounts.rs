// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, LocalFree};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    FILTER_NORMAL_ACCOUNT, MAX_PREFERRED_LENGTH, NetApiBufferFree, NetUserEnum, USER_INFO_0,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{LookupAccountNameW, PSID};

use crate::win_odr::{AgentOsPrincipal, is_dollar_agent_account};

const ODR_MAX_USER_PAGES: usize = 64;
const MAX_ACCOUNT_SID_BYTES: u32 = 256;
const MAX_WIDE_NAME_CHARS: usize = 512;

struct NetApiBufferGuard(*mut c_void);

struct LocalAllocGuard(*mut c_void);

impl Drop for NetApiBufferGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            #[allow(
                unsafe_code,
                reason = "Release NetUserEnum allocation via NetApiBufferFree."
            )]
            // SAFETY: self.0 came from NetUserEnum and is freed once on Drop.
            unsafe {
                let _ = NetApiBufferFree(self.0);
            }
            self.0 = null_mut();
        }
    }
}

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            #[allow(unsafe_code, reason = "Free LocalAlloc SID string buffer.")]
            // SAFETY: self.0 came from ConvertSidToStringSidW and is freed once on Drop.
            unsafe {
                let _ = LocalFree(self.0);
            }
            self.0 = null_mut();
        }
    }
}

pub(crate) fn win32_enumerate_dollar_accounts(max_accounts: usize) -> Vec<AgentOsPrincipal> {
    let mut resume: u32 = 0;
    let mut principals = Vec::new();
    let computer = std::env::var("COMPUTERNAME").ok();

    for _ in 0..ODR_MAX_USER_PAGES {
        let mut raw_buf: *mut u8 = null_mut();
        let mut entries_read: u32 = 0;
        let mut total_entries: u32 = 0;
        #[allow(
            unsafe_code,
            reason = "Enumerate local Windows user accounts via NetUserEnum for $-agent discovery."
        )]
        // SAFETY: local null servername allocates USER_INFO_0 slice guarded by NetApiBufferGuard.
        let rc = unsafe {
            NetUserEnum(
                null(),
                0,
                FILTER_NORMAL_ACCOUNT,
                &mut raw_buf,
                MAX_PREFERRED_LENGTH,
                &mut entries_read,
                &mut total_entries,
                &mut resume,
            )
        };
        let _guard = NetApiBufferGuard(raw_buf.cast());
        if (rc != 0 && rc != ERROR_MORE_DATA) || raw_buf.is_null() {
            break;
        }
        let remaining = max_accounts.saturating_sub(principals.len());
        let count = usize::try_from(entries_read).unwrap_or(0).min(remaining);
        #[allow(
            unsafe_code,
            reason = "Slice USER_INFO_0 entries allocated by NetUserEnum."
        )]
        // SAFETY: NetUserEnum guarantees raw_buf points to entries_read initialized USER_INFO_0 items.
        let users = unsafe { std::slice::from_raw_parts(raw_buf as *const USER_INFO_0, count) };
        for user in users {
            if user.usri0_name.is_null() {
                continue;
            }
            let name = read_wide_z(user.usri0_name);
            if is_dollar_agent_account(&name, computer.as_deref())
                && let Some(sid) = lookup_account_sid_string(&name)
            {
                principals.push(AgentOsPrincipal {
                    account_name: name,
                    sid,
                    session_id: None,
                    evidence_tag: "os-principal".to_string(),
                });
            }
        }
        if rc != ERROR_MORE_DATA || principals.len() >= max_accounts {
            break;
        }
    }
    principals
}

fn lookup_account_sid_string(account_name: &str) -> Option<String> {
    let acct_w: Vec<u16> = account_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut sid_size: u32 = 0;
    let mut domain_len: u32 = 0;
    let mut sid_use: i32 = 0;
    #[allow(
        unsafe_code,
        reason = "Query required SID and domain buffer sizes via LookupAccountNameW."
    )]
    // SAFETY: acct_w is NUL-terminated UTF-16 and out-sizes point to stack locals.
    let _ = unsafe {
        LookupAccountNameW(
            null(),
            acct_w.as_ptr(),
            null_mut(),
            &mut sid_size,
            null_mut(),
            &mut domain_len,
            &mut sid_use,
        )
    };
    if sid_size == 0 || sid_size > MAX_ACCOUNT_SID_BYTES {
        return None;
    }
    let mut sid_buf = vec![0u8; usize::try_from(sid_size).ok()?];
    let mut dom_buf = vec![0u16; usize::try_from(domain_len).unwrap_or(1).max(1)];
    #[allow(
        unsafe_code,
        reason = "Resolve Windows account SID via LookupAccountNameW."
    )]
    // SAFETY: sid_buf and dom_buf match sizes returned by LookupAccountNameW.
    let ok = unsafe {
        LookupAccountNameW(
            null(),
            acct_w.as_ptr(),
            sid_buf.as_mut_ptr().cast(),
            &mut sid_size,
            dom_buf.as_mut_ptr(),
            &mut domain_len,
            &mut sid_use,
        )
    };
    if ok == 0 {
        return None;
    }
    let mut sid_str_ptr: windows_sys::core::PWSTR = null_mut();
    #[allow(
        unsafe_code,
        reason = "Format looked-up PSID via ConvertSidToStringSidW."
    )]
    // SAFETY: sid_buf holds initialized binary SID and sid_str_ptr is owned by LocalAllocGuard.
    let fmt_ok = unsafe { ConvertSidToStringSidW(sid_buf.as_mut_ptr() as PSID, &mut sid_str_ptr) };
    if fmt_ok == 0 || sid_str_ptr.is_null() {
        return None;
    }
    let _guard = LocalAllocGuard(sid_str_ptr.cast());
    Some(read_wide_z(sid_str_ptr))
}

fn read_wide_z(ptr: *const u16) -> String {
    let mut len = 0usize;
    while len < MAX_WIDE_NAME_CHARS {
        #[allow(
            unsafe_code,
            reason = "Scan NUL-terminated UTF-16 Win32 name up to MAX_WIDE_NAME_CHARS WCHARs."
        )]
        // SAFETY: ptr points to NUL-terminated UTF-16 buffer from Win32 API.
        let ch = unsafe { *ptr.add(len) };
        if ch == 0 {
            break;
        }
        len = len.saturating_add(1);
    }
    #[allow(unsafe_code, reason = "Copy bounded UTF-16 Win32 string slice.")]
    // SAFETY: Verified NUL-terminated length <= MAX_WIDE_NAME_CHARS WCHARs.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}
