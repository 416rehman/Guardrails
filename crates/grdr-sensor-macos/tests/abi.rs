// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The C ABI the Swift extensions call, against `contracts/abi/grdr_sensor_macos.*`. The Swift
//! package imports the generated header through `platform/macos/Bridge/module.modulemap`, so
//! the header cannot drift from the exported functions and `#[repr(C)]` layouts.

#![cfg(target_pointer_width = "64")]

use std::path::Path;

use grdr_cabi_testkit::{Abi, ConstDesc, abi_enum, abi_fn, abi_struct};
use grdr_sensor_macos::ffi::{
    grdr_macos_abi_version, grdr_macos_eval_es_event_bin_c, grdr_macos_eval_es_event_c,
    grdr_macos_follower_add_protected_path, grdr_macos_follower_add_self_path,
    grdr_macos_follower_free, grdr_macos_follower_lookup_token, grdr_macos_follower_mute_team,
    grdr_macos_follower_new, grdr_macos_follower_register_self_pid, grdr_macos_get_brand_info,
    grdr_macos_probe_capabilities_c, grdr_macos_probe_capabilities_with_follower_c,
    grdr_macos_self_signing_info_c,
};
use grdr_sensor_macos::ffi_net::{
    grdr_macos_eval_ne_flow_bin_c, grdr_macos_eval_ne_flow_c, grdr_macos_match_model_host_c,
    grdr_macos_parse_dns_packet_c, grdr_macos_peek_tls_sni_c, grdr_macos_plan_seatbelt_c,
};
use grdr_sensor_macos::ffi_types::{
    GRDR_MAC_ES_FLAG_IMMUTABLE_CDHASH, GRDR_MACOS_ABI_VERSION, GrdrMacAuditTokenC,
    GrdrMacBrandInfoC, GrdrMacCapabilitiesC, GrdrMacDnsParseOutC, GrdrMacEsConcernCode,
    GrdrMacEsEventC, GrdrMacEsEventKind, GrdrMacEsFollower, GrdrMacEsVerdictC, GrdrMacFfiStatus,
    GrdrMacFloorRuleC, GrdrMacNeFlowC, GrdrMacNeVerdictC, GrdrMacProcessKeyC, GrdrMacSeatbeltPlanC,
    GrdrMacSeatbeltRequestC, GrdrMacStrSliceC, GrdrMacTlsSniOutC, GrdrMacTlsSniStatusCode,
    GrdrMacTokenLookupOutC, GrdrMacVerdictCode,
};

fn declared_abi() -> Abi {
    Abi {
        crate_name: "grdr-sensor-macos",
        header_file: "grdr_sensor_macos.h",
        guard: "GRDR_SENSOR_MACOS_H",
        constants: vec![
            ConstDesc {
                name: "GRDR_MACOS_ABI_VERSION",
                value: u64::from(GRDR_MACOS_ABI_VERSION),
            },
            ConstDesc {
                name: "GRDR_MAC_ES_FLAG_IMMUTABLE_CDHASH",
                value: u64::from(GRDR_MAC_ES_FLAG_IMMUTABLE_CDHASH),
            },
        ],
        enums: vec![
            abi_enum!(GrdrMacFfiStatus: i32 {
                Ok => "GRDR_MAC_FFI_OK",
                ErrNullPtr => "GRDR_MAC_FFI_ERR_NULL_PTR",
                ErrInvalidArg => "GRDR_MAC_FFI_ERR_INVALID_ARG",
                ErrInvalidUtf8 => "GRDR_MAC_FFI_ERR_INVALID_UTF8",
                ErrBufferTooSmall => "GRDR_MAC_FFI_ERR_BUFFER_TOO_SMALL",
                ErrLockPoisoned => "GRDR_MAC_FFI_ERR_LOCK_POISONED",
                ErrPanic => "GRDR_MAC_FFI_ERR_PANIC",
                ErrInternal => "GRDR_MAC_FFI_ERR_INTERNAL",
            }),
            abi_enum!(GrdrMacVerdictCode: u8 {
                Allow => "GRDR_MAC_VERDICT_ALLOW",
                AllowOpaqueWithFinding => "GRDR_MAC_VERDICT_ALLOW_OPAQUE",
                StepUp => "GRDR_MAC_VERDICT_STEP_UP",
                Deny => "GRDR_MAC_VERDICT_DENY",
            }),
            abi_enum!(GrdrMacEsEventKind: u8 {
                RegisterRoot => "GRDR_MAC_ES_REGISTER_ROOT",
                NotifyFork => "GRDR_MAC_ES_NOTIFY_FORK",
                AuthExec => "GRDR_MAC_ES_AUTH_EXEC",
                NotifyExec => "GRDR_MAC_ES_NOTIFY_EXEC",
                NotifyExit => "GRDR_MAC_ES_NOTIFY_EXIT",
                AuthOpen => "GRDR_MAC_ES_AUTH_OPEN",
                AuthUnlink => "GRDR_MAC_ES_AUTH_UNLINK",
                AuthRename => "GRDR_MAC_ES_AUTH_RENAME",
                AuthSignal => "GRDR_MAC_ES_AUTH_SIGNAL",
                AuthGetTask => "GRDR_MAC_ES_AUTH_GET_TASK",
                AuthProcSuspendResume => "GRDR_MAC_ES_AUTH_PROC_SUSPEND_RESUME",
                NotifyUipcConnect => "GRDR_MAC_ES_NOTIFY_UIPC_CONNECT",
                NotifyXpcConnect => "GRDR_MAC_ES_NOTIFY_XPC_CONNECT",
                NotifySudo => "GRDR_MAC_ES_NOTIFY_SUDO",
                NotifySu => "GRDR_MAC_ES_NOTIFY_SU",
                NotifyAuthPetition => "GRDR_MAC_ES_NOTIFY_AUTH_PETITION",
                NotifyAuthJudgement => "GRDR_MAC_ES_NOTIFY_AUTH_JUDGEMENT",
                NotifyTccModify => "GRDR_MAC_ES_NOTIFY_TCC_MODIFY",
                NotifyBtmLaunchItemAdd => "GRDR_MAC_ES_NOTIFY_BTM_LAUNCH_ITEM_ADD",
                AuthCreate => "GRDR_MAC_ES_AUTH_CREATE",
                AuthTruncate => "GRDR_MAC_ES_AUTH_TRUNCATE",
                AuthLink => "GRDR_MAC_ES_AUTH_LINK",
                AuthClone => "GRDR_MAC_ES_AUTH_CLONE",
                AuthUipcConnect => "GRDR_MAC_ES_AUTH_UIPC_CONNECT",
                NotifyCreate => "GRDR_MAC_ES_NOTIFY_CREATE",
                NotifyRename => "GRDR_MAC_ES_NOTIFY_RENAME",
                NotifyUnlink => "GRDR_MAC_ES_NOTIFY_UNLINK",
                NotifyBootstrapLookup => "GRDR_MAC_ES_NOTIFY_BOOTSTRAP_LOOKUP",
                AuthSetMode => "GRDR_MAC_ES_AUTH_SETMODE",
                AuthExchangeData => "GRDR_MAC_ES_AUTH_EXCHANGEDATA",
                NotifyCsInvalidated => "GRDR_MAC_ES_NOTIFY_CS_INVALIDATED",
                NotifyMmap => "GRDR_MAC_ES_NOTIFY_MMAP",
            }),
            abi_enum!(GrdrMacEsConcernCode: u8 {
                Recorder => "GRDR_MAC_ES_CONCERN_RECORDER",
                ExecAuthorizer => "GRDR_MAC_ES_CONCERN_EXEC_AUTHORIZER",
                ProtectedPathGuard => "GRDR_MAC_ES_CONCERN_PROTECTED_PATH_GUARD",
                SelfProtection => "GRDR_MAC_ES_CONCERN_SELF_PROTECTION",
            }),
            abi_enum!(GrdrMacTlsSniStatusCode: u8 {
                Found => "GRDR_MAC_TLS_SNI_FOUND",
                NeedMoreBytes => "GRDR_MAC_TLS_SNI_NEED_MORE_BYTES",
                NotTls => "GRDR_MAC_TLS_SNI_NOT_TLS",
                NoSni => "GRDR_MAC_TLS_SNI_NO_SNI",
                Malformed => "GRDR_MAC_TLS_SNI_MALFORMED",
            }),
        ],
        opaque_types: vec!["GrdrMacEsFollower"],
        structs: vec![
            abi_struct!(GrdrMacProcessKeyC {
                pid: u32,
                pidversion: u32,
            }),
            abi_struct!(GrdrMacAuditTokenC {
                key: GrdrMacProcessKeyC,
                uid: u32,
                reserved: u32,
                team_id_ptr: *const u8,
                team_id_len: usize,
            }),
            abi_struct!(GrdrMacBrandInfoC {
                abi_version: u32,
                bundle_id_len: u16,
                own_prefix_len: u16,
                netext_bundle_id_len: u16,
                esext_bundle_id_len: u16,
                product_name_len: u16,
                daemon_label_len: u16,
                app_group_id_len: u16,
                reserved_align: u16,
                bundle_id: [u8; 128],
                own_prefix: [u8; 128],
                netext_bundle_id: [u8; 128],
                esext_bundle_id: [u8; 128],
                product_name: [u8; 128],
                daemon_label: [u8; 128],
                app_group_id: [u8; 128],
            }),
            abi_struct!(GrdrMacTokenLookupOutC {
                governed: u8,
                reserved: [u8; 3],
                root_pid: u32,
                session_id_len: u16,
                agent_name_len: u16,
                session_id: [u8; 128],
                agent_name: [u8; 64],
            }),
            abi_struct!(GrdrMacEsEventC {
                kind_code: u8,
                concern_code: u8,
                default_deny: u8,
                reserved0: u8,
                access_flags: u32,
                event_flags: u32,
                reserved1: u32,
                seq_num: u64,
                timestamp_ns: i64,
                elapsed_ms: u64,
                kernel_deadline_ms: u64,
                actor: GrdrMacAuditTokenC,
                target: GrdrMacAuditTokenC,
                path_ptr: *const u8,
                path_len: usize,
                secondary_path_ptr: *const u8,
                secondary_path_len: usize,
                session_id_ptr: *const u8,
                session_id_len: usize,
                agent_name_ptr: *const u8,
                agent_name_len: usize,
            }),
            abi_struct!(GrdrMacEsVerdictC {
                verdict_code: u8,
                should_cache: u8,
                tamper_alert: u8,
                governed_member: u8,
                action_class_code: u8,
                synthesized_denied_exec: u8,
                reserved: [u8; 2],
                member_count: usize,
                unmuted_pid: u32,
                unmuted_pidversion: u32,
                session_id_len: u16,
                matched_rule_id_len: u16,
                session_id: [u8; 128],
                matched_rule_id: [u8; 128],
            }),
            abi_struct!(GrdrMacFloorRuleC {
                rule_id_ptr: *const u8,
                rule_id_len: usize,
                action_mask: u32,
                verdict_code: u8,
                reserved: [u8; 3],
                prefix_ptr: *const u8,
                prefix_len: usize,
                contains_ptr: *const u8,
                contains_len: usize,
                agent_ptr: *const u8,
                agent_len: usize,
            }),
            abi_struct!(GrdrMacNeFlowC {
                flow_id: u64,
                pid: u32,
                pidversion: u32,
                governed_process: u8,
                transport_code: u8,
                remote_port: u16,
                default_deny: u8,
                reserved: [u8; 3],
                agent_name_ptr: *const u8,
                agent_name_len: usize,
                host_name_ptr: *const u8,
                host_name_len: usize,
                tls_sni_ptr: *const u8,
                tls_sni_len: usize,
            }),
            abi_struct!(GrdrMacNeVerdictC {
                verdict_code: u8,
                reserved: u8,
                rule_id_len: u16,
                rule_id: [u8; 128],
            }),
            abi_struct!(GrdrMacTlsSniOutC {
                status_code: u8,
                reserved: u8,
                sni_len: u16,
                sni: [u8; 256],
            }),
            abi_struct!(GrdrMacDnsParseOutC {
                tx_id: u16,
                is_response: u8,
                rcode: u8,
                qtype: u16,
                ip_count: u8,
                reserved: u8,
                min_ttl_secs: u32,
                qname_len: u16,
                ip_families: [u8; 8],
                qname: [u8; 256],
                ips: [[u8; 16]; 8],
            }),
            abi_struct!(GrdrMacCapabilitiesC {
                process_probe_available: u8,
                developer_program_held: u8,
                signing_status_code: u8,
                content_filter_rung: u8,
                dns_proxy_rung: u8,
                transparent_proxy_rung: u8,
                es_status_code: u8,
                own_extension_count: u8,
                foreign_extension_count: u8,
                vpn_proxy_count: u8,
            }),
            abi_struct!(GrdrMacStrSliceC {
                ptr: *const u8,
                len: usize,
            }),
            abi_struct!(GrdrMacSeatbeltRequestC {
                agent_ptr: *const u8,
                agent_len: usize,
                session_id_ptr: *const u8,
                session_id_len: usize,
                workspace_ptr: *const u8,
                workspace_len: usize,
                decide_socket_ptr: *const u8,
                decide_socket_len: usize,
                state_dirs_ptr: *const GrdrMacStrSliceC,
                state_dirs_len: usize,
                protected_paths_ptr: *const GrdrMacStrSliceC,
                protected_paths_len: usize,
                proxy_port: u16,
                agent_has_own_seatbelt: u8,
                deny_elevation_binaries: u8,
            }),
            abi_struct!(GrdrMacSeatbeltPlanC {
                containment_code: u8,
                visibility_is_claimed: u8,
                on_failure_closed: u8,
                has_profile: u8,
                reserved: u32,
                profile_len: usize,
                profile_buf: *mut u8,
                profile_buf_cap: usize,
            }),
        ],
        functions: vec![
            abi_fn!(grdr_macos_abi_version() -> u32),
            abi_fn!(grdr_macos_get_brand_info(out_info: *mut GrdrMacBrandInfoC) -> i32),
            abi_fn!(grdr_macos_follower_new() -> *mut GrdrMacEsFollower),
            abi_fn!(grdr_macos_follower_free(ptr: *mut GrdrMacEsFollower) -> ()),
            abi_fn!(
                grdr_macos_follower_mute_team(
                    follower: *mut GrdrMacEsFollower,
                    team_id_ptr: *const u8,
                    team_id_len: usize,
                ) -> i32
            ),
            abi_fn!(
                grdr_macos_follower_register_self_pid(
                    follower: *mut GrdrMacEsFollower,
                    pid: u32,
                ) -> i32
            ),
            abi_fn!(
                grdr_macos_follower_add_protected_path(
                    follower: *mut GrdrMacEsFollower,
                    path_ptr: *const u8,
                    path_len: usize,
                ) -> i32
            ),
            abi_fn!(
                grdr_macos_follower_add_self_path(
                    follower: *mut GrdrMacEsFollower,
                    path_ptr: *const u8,
                    path_len: usize,
                ) -> i32
            ),
            abi_fn!(
                grdr_macos_follower_lookup_token(
                    follower: *const GrdrMacEsFollower,
                    pid: u32,
                    pidversion: u32,
                    out_info: *mut GrdrMacTokenLookupOutC,
                ) -> i32
            ),
            abi_fn!(
                grdr_macos_eval_es_event_c(
                    follower: *mut GrdrMacEsFollower,
                    event: *const GrdrMacEsEventC,
                    floor_rules: *const GrdrMacFloorRuleC,
                    floor_len: usize,
                    out_verdict: *mut GrdrMacEsVerdictC,
                ) -> i32
            ),
            abi_fn!(
                grdr_macos_eval_es_event_bin_c(
                    follower: *mut GrdrMacEsFollower,
                    event: *const GrdrMacEsEventC,
                    floor_bin_ptr: *const u8,
                    floor_bin_len: usize,
                    out_verdict: *mut GrdrMacEsVerdictC,
                ) -> i32
            ),
            abi_fn!(grdr_macos_probe_capabilities_c(out_caps: *mut GrdrMacCapabilitiesC) -> i32),
            abi_fn!(
                grdr_macos_probe_capabilities_with_follower_c(
                    follower: *const GrdrMacEsFollower,
                    out_caps: *mut GrdrMacCapabilitiesC,
                ) -> i32
            ),
            abi_fn!(
                grdr_macos_self_signing_info_c(
                    out_team_ptr: *mut u8,
                    team_cap: usize,
                    out_team_len: *mut usize,
                    out_es_entitled: *mut u8,
                ) -> i32
            ),
            abi_fn!(
                grdr_macos_eval_ne_flow_c(
                    flow: *const GrdrMacNeFlowC,
                    floor_rules: *const GrdrMacFloorRuleC,
                    floor_len: usize,
                    out_verdict: *mut GrdrMacNeVerdictC,
                ) -> i32
            ),
            abi_fn!(
                grdr_macos_eval_ne_flow_bin_c(
                    flow: *const GrdrMacNeFlowC,
                    floor_bin_ptr: *const u8,
                    floor_bin_len: usize,
                    out_verdict: *mut GrdrMacNeVerdictC,
                ) -> i32
            ),
            abi_fn!(
                grdr_macos_peek_tls_sni_c(
                    bytes_ptr: *const u8,
                    bytes_len: usize,
                    out_sni: *mut GrdrMacTlsSniOutC,
                ) -> i32
            ),
            abi_fn!(
                grdr_macos_parse_dns_packet_c(
                    pkt_ptr: *const u8,
                    pkt_len: usize,
                    out_dns: *mut GrdrMacDnsParseOutC,
                ) -> i32
            ),
            abi_fn!(
                grdr_macos_match_model_host_c(
                    host_ptr: *const u8,
                    host_len: usize,
                    out_matched: *mut u8,
                ) -> i32
            ),
            abi_fn!(
                grdr_macos_plan_seatbelt_c(
                    req: *const GrdrMacSeatbeltRequestC,
                    out_plan: *mut GrdrMacSeatbeltPlanC,
                ) -> i32
            ),
        ],
    }
}

#[test]
fn the_checked_in_abi_files_match_the_exported_surface() {
    let abi_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/abi");
    declared_abi()
        .check_files(&abi_dir, "grdr_sensor_macos")
        .unwrap();
}

/// An export added to the crate without a declaration in `declared_abi` would never reach the
/// header the Swift package imports; count the unmangled symbols in the sources and compare.
#[test]
fn every_unmangled_export_in_the_crate_is_declared() {
    let exported: usize = [
        include_str!("../src/ffi.rs"),
        include_str!("../src/ffi_net.rs"),
    ]
    .iter()
    .map(|source| source.matches("#[unsafe(no_mangle)]").count())
    .sum();
    assert_eq!(exported, declared_abi().functions.len());
}
