// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::ffi::{CString, c_long, c_void};
use std::sync::Mutex;

use zeroize::Zeroizing;

use crate::IdentityError;

const KEY_TYPE_USER: &[u8] = b"user\0";
const KEY_SPEC_SESSION_KEYRING: libc::c_int = -3;
const KEY_SPEC_USER_KEYRING: libc::c_int = -4;
const DEST_UNLINKED: libc::c_int = 0;
const KEYCTL_GET_KEYRING_ID: c_long = 0;
const KEYCTL_REVOKE: c_long = 3;
const KEYCTL_SETPERM: c_long = 5;
const KEYCTL_LINK: c_long = 8;
const KEYCTL_UNLINK: c_long = 9;
const KEYCTL_SEARCH: c_long = 10;
const KEYCTL_READ: c_long = 11;
const KEY_POS_ALL: c_long = 0x3f00_0000;
const KEY_USR_ALL: c_long = 0x003f_0000;
const USER_KEY_PERMS: c_long = KEY_POS_ALL | KEY_USR_ALL;
const MAX_KEYRING_BYTES: usize = 65_536;
const MAX_SESSION_LINKS: usize = 256;

static SESSION_LINK_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn add_user_key(description: &str, payload: &[u8]) -> Result<i32, IdentityError> {
    if payload.is_empty() || payload.len() > MAX_KEYRING_BYTES {
        return Err(IdentityError::SecretStore(
            "Linux keyring payload must be 1..=64KiB".to_string(),
        ));
    }
    let desc = CString::new(description).map_err(|_| {
        IdentityError::SecretStore("Linux keyring description contains NUL byte".to_string())
    })?;
    #[allow(
        unsafe_code,
        reason = "Insert secret payload into Linux user kernel keyring via SYS_add_key."
    )]
    // SAFETY: Static KEY_TYPE_USER, CString desc, and payload pointer remain valid during SYS_add_key.
    let serial = unsafe {
        libc::syscall(
            libc::SYS_add_key,
            KEY_TYPE_USER.as_ptr().cast::<libc::c_char>(),
            desc.as_ptr(),
            payload.as_ptr().cast::<c_void>(),
            payload.len(),
            KEY_SPEC_USER_KEYRING,
        )
    };
    if serial < 0 {
        return Err(IdentityError::SecretStore(format!(
            "Linux add_key failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    let key_id = i32::try_from(serial)
        .map_err(|_| IdentityError::SecretStore("key serial out of range".to_string()))?;
    if let Err(err) = grant_owner_perms(key_id) {
        let _ = revoke_user_key(key_id);
        return Err(err);
    }
    Ok(key_id)
}

// Linux defaults add_key permissions to KEY_POS_ALL | KEY_USR_VIEW (0x3f010000), which denies
// KEYCTL_READ to same-UID processes whose session keyring does not link KEY_SPEC_USER_KEYRING.
// Mirror possessor rights to the owning UID only (group and other stay 0).
fn grant_owner_perms(serial: i32) -> Result<(), IdentityError> {
    let first_err = match set_key_perms(serial) {
        Ok(()) => return Ok(()),
        Err(err) if err.raw_os_error() == Some(libc::EACCES) => err,
        Err(err) => {
            return Err(IdentityError::SecretStore(format!(
                "Linux keyctl KEYCTL_SETPERM failed ({err})"
            )));
        }
    };
    let _link_lock = SESSION_LINK_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if session_links_user_keyring()? {
        if set_key_perms(serial).is_ok() {
            return Ok(());
        }
        return Err(IdentityError::SecretStore(format!(
            "Linux keyctl KEYCTL_SETPERM failed ({first_err})"
        )));
    }
    #[allow(
        unsafe_code,
        reason = "Temporarily link KEY_SPEC_USER_KEYRING into session keyring so the creator possesses the new key for KEYCTL_SETPERM."
    )]
    // SAFETY: KEYCTL_LINK takes only keyring constants and no pointers.
    let link_rc = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_LINK,
            KEY_SPEC_USER_KEYRING,
            KEY_SPEC_SESSION_KEYRING,
        )
    };
    if link_rc < 0 {
        return Err(IdentityError::SecretStore(format!(
            "Linux keyctl KEYCTL_LINK failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    let retry = set_key_perms(serial);
    #[allow(
        unsafe_code,
        reason = "Remove the temporary KEY_SPEC_USER_KEYRING link from the session keyring."
    )]
    // SAFETY: KEYCTL_UNLINK takes only keyring constants and no pointers.
    let unlink_rc = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_UNLINK,
            KEY_SPEC_USER_KEYRING,
            KEY_SPEC_SESSION_KEYRING,
        )
    };
    let unlink_err = if unlink_rc < 0 {
        let err = std::io::Error::last_os_error();
        let raw = err.raw_os_error();
        (raw != Some(libc::ENOKEY) && raw != Some(libc::ENOENT)).then_some(err)
    } else {
        None
    };
    match (retry, unlink_err) {
        (Ok(()), None) => Ok(()),
        (Err(err), None) => Err(IdentityError::SecretStore(format!(
            "Linux keyctl KEYCTL_SETPERM failed ({err})"
        ))),
        (Ok(()), Some(err)) => Err(IdentityError::SecretStore(format!(
            "Linux keyctl KEYCTL_UNLINK failed ({err})"
        ))),
        (Err(setperm_err), Some(unlink_err)) => Err(IdentityError::SecretStore(format!(
            "Linux keyctl KEYCTL_SETPERM failed ({setperm_err}); KEYCTL_UNLINK failed ({unlink_err})"
        ))),
    }
}

fn set_key_perms(serial: i32) -> Result<(), std::io::Error> {
    #[allow(
        unsafe_code,
        reason = "Grant owner UID access on user-keyring key via SYS_keyctl KEYCTL_SETPERM."
    )]
    // SAFETY: KEYCTL_SETPERM takes only integer key serial and permission mask.
    let rc = unsafe { libc::syscall(libc::SYS_keyctl, KEYCTL_SETPERM, serial, USER_KEY_PERMS) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn session_links_user_keyring() -> Result<bool, IdentityError> {
    #[allow(
        unsafe_code,
        reason = "Resolve numeric serial of KEY_SPEC_USER_KEYRING via KEYCTL_GET_KEYRING_ID."
    )]
    // SAFETY: KEYCTL_GET_KEYRING_ID takes only integer keyring id and create flag.
    let user_ring = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_GET_KEYRING_ID,
            KEY_SPEC_USER_KEYRING,
            0_i32,
        )
    };
    if user_ring < 0 {
        return Err(IdentityError::SecretStore(format!(
            "Linux keyctl KEYCTL_GET_KEYRING_ID failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    let user_ring_id = i32::try_from(user_ring)
        .map_err(|_| IdentityError::SecretStore("user keyring serial out of range".to_string()))?;
    let mut links = vec![0_i32; MAX_SESSION_LINKS];
    let byte_len = links.len().saturating_mul(std::mem::size_of::<i32>());
    #[allow(
        unsafe_code,
        reason = "Inspect direct serial links in KEY_SPEC_SESSION_KEYRING via KEYCTL_READ."
    )]
    // SAFETY: links buffer is writable for byte_len bytes during KEYCTL_READ.
    let read_len = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_READ,
            KEY_SPEC_SESSION_KEYRING,
            links.as_mut_ptr().cast::<c_void>(),
            byte_len,
        )
    };
    if read_len < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOKEY) {
            return Ok(false);
        }
        return Err(IdentityError::SecretStore(format!(
            "Linux keyctl KEYCTL_READ on session keyring failed ({err})"
        )));
    }
    let used_bytes = usize::try_from(read_len)
        .map_err(|_| IdentityError::SecretStore("negative keyring read length".to_string()))?;
    if used_bytes > byte_len {
        return Err(IdentityError::SecretStore(
            "session keyring link list exceeds cap".to_string(),
        ));
    }
    let count = used_bytes
        .checked_div(std::mem::size_of::<i32>())
        .unwrap_or(0);
    Ok(links
        .get(..count)
        .is_some_and(|slice| slice.contains(&user_ring_id)))
}

pub(crate) fn lookup_user_key_serial(description: &str) -> Result<Option<i32>, IdentityError> {
    let desc = CString::new(description).map_err(|_| {
        IdentityError::SecretStore("Linux keyring description contains NUL byte".to_string())
    })?;
    #[allow(
        unsafe_code,
        reason = "Locate secret key serial in Linux kernel keyring via SYS_request_key."
    )]
    // SAFETY: Static KEY_TYPE_USER and CString desc are NUL-terminated for SYS_request_key.
    let mut serial = unsafe {
        libc::syscall(
            libc::SYS_request_key,
            KEY_TYPE_USER.as_ptr().cast::<libc::c_char>(),
            desc.as_ptr(),
            std::ptr::null::<libc::c_char>(),
            DEST_UNLINKED,
        )
    };
    if serial < 0 {
        let req_err = std::io::Error::last_os_error();
        let req_raw = req_err.raw_os_error();
        if req_raw == Some(libc::EKEYREVOKED) {
            return Ok(None);
        }
        if req_raw != Some(libc::ENOKEY) {
            return Err(IdentityError::SecretStore(format!(
                "Linux request_key failed ({req_err})"
            )));
        }
        #[allow(
            unsafe_code,
            reason = "Fallback key search in KEY_SPEC_USER_KEYRING via KEYCTL_SEARCH."
        )]
        // SAFETY: KEY_TYPE_USER and CString desc are NUL-terminated for SYS_keyctl KEYCTL_SEARCH.
        let fallback_serial = unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                KEYCTL_SEARCH,
                KEY_SPEC_USER_KEYRING,
                KEY_TYPE_USER.as_ptr().cast::<libc::c_char>(),
                desc.as_ptr(),
                DEST_UNLINKED,
            )
        };
        serial = fallback_serial;
        if serial < 0 {
            let search_err = std::io::Error::last_os_error();
            let search_raw = search_err.raw_os_error();
            if search_raw == Some(libc::ENOKEY) || search_raw == Some(libc::EKEYREVOKED) {
                return Ok(None);
            }
            return Err(IdentityError::SecretStore(format!(
                "Linux keyctl KEYCTL_SEARCH failed ({search_err})"
            )));
        }
    }

    let key_id = i32::try_from(serial)
        .map_err(|_| IdentityError::SecretStore("key serial out of range".to_string()))?;
    Ok(Some(key_id))
}

pub(crate) fn request_user_key(
    description: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
    let Some(key_id) = lookup_user_key_serial(description)? else {
        return Ok(None);
    };
    let mut buf = Zeroizing::new(vec![0u8; MAX_KEYRING_BYTES]);
    #[allow(
        unsafe_code,
        reason = "Read secret payload bytes from Linux kernel keyring via SYS_keyctl."
    )]
    // SAFETY: buf is writable for MAX_KEYRING_BYTES bytes during KEYCTL_READ.
    let read_len = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_READ,
            key_id,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len(),
        )
    };
    if read_len < 0 {
        return Err(IdentityError::SecretStore(format!(
            "Linux keyctl KEYCTL_READ failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    let used = usize::try_from(read_len)
        .map_err(|_| IdentityError::SecretStore("negative keyring read length".to_string()))?;
    if used > buf.len() {
        return Err(IdentityError::SecretStore(format!(
            "Linux keyring payload size {used} exceeds 64KiB cap"
        )));
    }
    buf.truncate(used);
    Ok(Some(buf))
}

pub(crate) fn revoke_user_key(serial: i32) -> Result<(), IdentityError> {
    #[allow(
        unsafe_code,
        reason = "Revoke key and unlink from Linux user kernel keyring via SYS_keyctl."
    )]
    // SAFETY: KEYCTL_REVOKE and KEYCTL_UNLINK take no pointers, only kernel key serial and keyring constant.
    let (revoke_rc, unlink_rc) = unsafe {
        let r = libc::syscall(libc::SYS_keyctl, KEYCTL_REVOKE, serial);
        let u = libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_UNLINK,
            serial,
            KEY_SPEC_USER_KEYRING,
        );
        (r, u)
    };
    if revoke_rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOKEY) && err.raw_os_error() != Some(libc::EKEYREVOKED)
        {
            return Err(IdentityError::SecretStore(format!(
                "Linux keyctl KEYCTL_REVOKE failed ({err})"
            )));
        }
    }
    if unlink_rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOKEY) {
            return Err(IdentityError::SecretStore(format!(
                "Linux keyctl KEYCTL_UNLINK failed ({err})"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEYCTL_DESCRIBE: c_long = 6;

    #[test]
    fn added_user_key_grants_owner_uid_permissions_without_group_or_other() {
        let desc = format!("grdr-test:perm-{}", uuid::Uuid::now_v7().simple());
        let serial = add_user_key(&desc, b"secret-bytes").expect("add_user_key");
        let mut buf = vec![0_u8; 256];
        #[allow(
            unsafe_code,
            reason = "Read key permission mask in unit test via KEYCTL_DESCRIBE."
        )]
        // SAFETY: buf is writable for 256 bytes during KEYCTL_DESCRIBE.
        let n = unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                KEYCTL_DESCRIBE,
                serial,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len(),
            )
        };
        let _ = revoke_user_key(serial);
        assert!(n > 0, "KEYCTL_DESCRIBE failed");
        let used = usize::try_from(n).expect("len").min(buf.len());
        buf.truncate(used);
        let text = String::from_utf8_lossy(&buf);
        let perm = text.split(';').nth(3).expect("perm field");
        assert_eq!(perm, "3f3f0000");
    }
}
