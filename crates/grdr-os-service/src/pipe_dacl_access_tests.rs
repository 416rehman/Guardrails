// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![cfg(all(test, windows))]
#![allow(
    clippy::expect_used,
    reason = "test helpers fail the test on a setup error"
)]
#![allow(
    unsafe_code,
    reason = "Authz effective-access checks of built pipe security descriptors against this process's token"
)]

//! What the pipe security descriptors grant in effect, checked by Windows' own access check
//! (`AuthzAccessCheck`) against this process's token, as is and as an AppContainer.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LUID, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    AUTHZ_ACCESS_REPLY, AUTHZ_ACCESS_REQUEST, AUTHZ_CLIENT_CONTEXT_HANDLE,
    AUTHZ_RESOURCE_MANAGER_HANDLE, AUTHZ_RM_FLAG_NO_AUDIT, AuthzAccessCheck, AuthzFreeContext,
    AuthzFreeResourceManager, AuthzInitializeContextFromToken, AuthzInitializeResourceManager,
    AuthzSetAppContainerInformation, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::pipe_dacl::{
    AppContainerClients, NamedPipeAccessRight, PipeMandatoryLabel, PipeSecurityProfile,
    build_embedded_protected_pipe_dacl, build_named_pipe_dacl,
};

const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const WRITE_DAC_OR_OWNER: u32 = 0x000c_0000;
const CLIENT_READ_WRITE: u32 = 0x0000_0003;
/// A package SID in the AppContainer authority (`S-1-15-2`), as an installed package would have.
const TEST_PACKAGE_SID: &str = "S-1-15-2-1111-2222-3333-4444-5555-6666-7777";
const SERVICE_SID: &str = "S-1-5-80-12345";

struct Authz {
    manager: AUTHZ_RESOURCE_MANAGER_HANDLE,
    context: AUTHZ_CLIENT_CONTEXT_HANDLE,
    token: HANDLE,
}

enum Caller {
    Token,
    AppContainer,
}

impl Drop for Authz {
    fn drop(&mut self) {
        // SAFETY: each handle was produced by its Authz or kernel constructor and is freed once.
        unsafe {
            if !self.context.is_null() {
                AuthzFreeContext(self.context);
            }
            if !self.manager.is_null() {
                AuthzFreeResourceManager(self.manager);
            }
            if !self.token.is_null() {
                CloseHandle(self.token);
            }
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn client_context(caller: &Caller) -> Authz {
    let mut authz = Authz {
        manager: null_mut(),
        context: null_mut(),
        token: null_mut(),
    };
    // SAFETY: out pointers are valid locals; the process pseudo-handle needs no closing.
    unsafe {
        assert_ne!(
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut authz.token),
            0
        );
        assert_ne!(
            AuthzInitializeResourceManager(
                AUTHZ_RM_FLAG_NO_AUDIT,
                None,
                None,
                None,
                null(),
                &mut authz.manager,
            ),
            0
        );
        assert_ne!(
            AuthzInitializeContextFromToken(
                0,
                authz.token,
                authz.manager,
                null(),
                LUID {
                    LowPart: 0,
                    HighPart: 0,
                },
                null(),
                &mut authz.context,
            ),
            0
        );
    }
    if matches!(caller, Caller::AppContainer) {
        let sid_w = wide(TEST_PACKAGE_SID);
        let mut sid: PSID = null_mut();
        // SAFETY: `sid_w` is NUL-terminated; the SID is freed with LocalFree after Authz copies it.
        unsafe {
            assert_ne!(ConvertStringSidToSidW(sid_w.as_ptr(), &mut sid), 0);
            let set = AuthzSetAppContainerInformation(authz.context, sid, 0, null());
            LocalFree(sid.cast());
            assert_ne!(set, 0, "AuthzSetAppContainerInformation");
        }
    }
    authz
}

/// The access Windows grants `caller` to an object with this SDDL.
fn granted(sddl: &str, caller: &Caller) -> u32 {
    let authz = client_context(caller);
    let sddl_w = wide(sddl);
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    let mut mask = 0u32;
    let mut error = 0u32;
    // SAFETY: `sddl_w` is NUL-terminated; the reply points at live locals for one result.
    unsafe {
        assert_ne!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            ),
            0,
            "{sddl}"
        );
        let request = AUTHZ_ACCESS_REQUEST {
            DesiredAccess: MAXIMUM_ALLOWED,
            PrincipalSelfSid: null_mut(),
            ObjectTypeList: null_mut(),
            ObjectTypeListLength: 0,
            OptionalArguments: null_mut(),
        };
        let mut reply = AUTHZ_ACCESS_REPLY {
            ResultListLength: 1,
            GrantedAccessMask: &mut mask,
            SaclEvaluationResults: null_mut(),
            Error: &mut error,
        };
        let checked = AuthzAccessCheck(
            0,
            authz.context,
            &request,
            null_mut(),
            descriptor,
            null(),
            0,
            &mut reply,
            null_mut(),
        );
        LocalFree(descriptor.cast::<c_void>());
        assert_ne!(checked, 0, "AuthzAccessCheck");
    }
    if error == 0 { mask } else { 0 }
}

fn current_user_sid() -> String {
    let authz = client_context(&Caller::Token);
    let mut buffer = vec![0u64; 64];
    let size = u32::try_from(buffer.len().saturating_mul(8)).expect("size");
    let mut needed = 0u32;
    let mut text: *mut u16 = null_mut();
    // SAFETY: `buffer` is 8-byte aligned and `size` bytes long; the string is freed with LocalFree.
    unsafe {
        assert_ne!(
            GetTokenInformation(
                authz.token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                size,
                &mut needed,
            ),
            0
        );
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        assert_ne!(ConvertSidToStringSidW(user.User.Sid, &mut text), 0);
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        sid
    }
}

fn client_rights() -> [NamedPipeAccessRight; 5] {
    [
        NamedPipeAccessRight::FileReadData,
        NamedPipeAccessRight::FileWriteData,
        NamedPipeAccessRight::FileReadAttributes,
        NamedPipeAccessRight::ReadControl,
        NamedPipeAccessRight::Synchronize,
    ]
}

fn protected_sddl(label: PipeMandatoryLabel, app_containers: AppContainerClients) -> String {
    let profile = PipeSecurityProfile::ProtectedService {
        service_sid: SERVICE_SID.into(),
        mandatory_label: label,
        app_container_clients: app_containers,
    };
    build_named_pipe_dacl(r"\\.\pipe\grdr-test", &profile, &client_rights())
        .expect("dacl")
        .sddl
}

#[test]
fn an_app_container_opens_decide_and_nothing_else() {
    let decide = protected_sddl(PipeMandatoryLabel::Low, AppContainerClients::AllPackages);
    let local = protected_sddl(PipeMandatoryLabel::Medium, AppContainerClients::Refused);

    let contained = granted(&decide, &Caller::AppContainer);
    assert_eq!(
        contained & CLIENT_READ_WRITE,
        CLIENT_READ_WRITE,
        "{contained:#x}"
    );
    assert_eq!(contained & WRITE_DAC_OR_OWNER, 0);
    assert_eq!(granted(&local, &Caller::AppContainer), 0);

    for sddl in [&decide, &local] {
        let plain = granted(sddl, &Caller::Token);
        assert_eq!(plain & CLIENT_READ_WRITE, CLIENT_READ_WRITE, "{plain:#x}");
        assert_eq!(plain & WRITE_DAC_OR_OWNER, 0);
    }
}

#[test]
fn a_same_user_process_keeps_pipe_instance_creation_but_not_the_dacl() {
    let user_sid = current_user_sid();
    let profile = PipeSecurityProfile::UserSession {
        user_sid: user_sid.clone(),
    };
    let sddl = build_named_pipe_dacl(r"\\.\pipe\grdr-test", &profile, &client_rights())
        .expect("dacl")
        .sddl;
    let mask = granted(&sddl, &Caller::Token);
    let create_instance = NamedPipeAccessRight::FileCreatePipeInstance.access_mask_bit();
    assert_ne!(
        mask & create_instance,
        0,
        "Owner Rights grants it: {mask:#x}"
    );
    assert_eq!(mask & CLIENT_READ_WRITE, CLIENT_READ_WRITE);
    assert_eq!(mask & WRITE_DAC_OR_OWNER, 0, "{mask:#x}");

    let implicit_owner = sddl.replace("(A;;0x0012019f;;;OW)", "");
    assert_ne!(
        granted(&implicit_owner, &Caller::Token) & WRITE_DAC_OR_OWNER,
        0,
        "without Owner Rights the owner may rewrite the DACL"
    );
}

#[test]
fn embedded_protected_pipe_dacl_exposes_only_declared_service_and_authenticated_client_sids() {
    let ids = grdr_wire::windows_identity::DeclaredWindowsIdentities::embedded()
        .expect("embedded identities");
    let owner = ids
        .daemon_pipe_owner_sids()
        .into_iter()
        .next()
        .expect("daemon owner");
    let spec = build_embedded_protected_pipe_dacl(
        r"\\.\pipe\grdr-protected-decide",
        &owner,
        PipeMandatoryLabel::Low,
        AppContainerClients::AllPackages,
        &client_rights(),
    )
    .expect("protected decide DACL");
    assert_eq!(spec.owner_sid, owner);
    let plain = granted(&spec.sddl, &Caller::Token);
    assert_eq!(plain & CLIENT_READ_WRITE, CLIENT_READ_WRITE);
    assert_eq!(plain & WRITE_DAC_OR_OWNER, 0);
    let app = granted(&spec.sddl, &Caller::AppContainer);
    assert_eq!(app & CLIENT_READ_WRITE, CLIENT_READ_WRITE);
    assert!(!spec.sddl.contains(";;;LS)"));
    assert!(!spec.sddl.contains(";;;NS)"));
    assert!(!spec.sddl.contains(";;;BA)"));
}
