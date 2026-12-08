// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The exported fastpath C ABI against `contracts/abi/grdr_fastpath.*`.

#![cfg(target_pointer_width = "64")]

use std::path::Path;

use grdr_cabi_testkit::{Abi, ConstDesc, abi_enum, abi_fn, abi_struct};
use grdr_fastpath_ffi::{
    GrdrFastRuleC, GrdrFastStatus, GrdrFastVerdict, GrdrFpHostProfileC, GrdrFpInterestC,
    MAX_FASTPATH_RULES, MAX_FASTPATH_STR_BYTES, grdr_fastpath_assess_host_profile,
    grdr_fastpath_eval_rules,
};

fn mask(name: &'static str, value: u8) -> ConstDesc {
    ConstDesc {
        name,
        value: u64::from(value),
    }
}

fn declared_abi() -> Abi {
    Abi {
        crate_name: "grdr-fastpath-ffi",
        header_file: "grdr_fastpath.h",
        guard: "GRDR_FASTPATH_H",
        constants: vec![
            ConstDesc {
                name: "GRDR_FAST_MAX_RULES",
                value: MAX_FASTPATH_RULES as u64,
            },
            ConstDesc {
                name: "GRDR_FAST_MAX_STR_BYTES",
                value: MAX_FASTPATH_STR_BYTES as u64,
            },
            mask(
                "GRDR_FP_REQ_USER_IDENTITY",
                grdr_fastpath::REQ_USER_IDENTITY,
            ),
            mask(
                "GRDR_FP_REQ_OS_FILE_SENSOR",
                grdr_fastpath::REQ_OS_FILE_SENSOR,
            ),
            mask(
                "GRDR_FP_REQ_NET_EGRESS_SENSOR",
                grdr_fastpath::REQ_NET_EGRESS_SENSOR,
            ),
            mask(
                "GRDR_FP_REQ_COMMAND_PARSER",
                grdr_fastpath::REQ_COMMAND_PARSER,
            ),
            mask(
                "GRDR_FP_REQ_SESSION_STORE",
                grdr_fastpath::REQ_SESSION_STORE,
            ),
        ],
        enums: vec![
            abi_enum!(GrdrFastStatus: i32 {
                Ok => "GRDR_FAST_OK",
                ErrNullPtr => "GRDR_FAST_ERR_NULL_PTR",
                ErrInvalidArg => "GRDR_FAST_ERR_INVALID_ARG",
                ErrInvalidUtf8 => "GRDR_FAST_ERR_INVALID_UTF8",
                ErrLimitExceeded => "GRDR_FAST_ERR_LIMIT_EXCEEDED",
                ErrNotEvaluable => "GRDR_FAST_ERR_NOT_EVALUABLE",
                ErrState => "GRDR_FAST_ERR_STATE",
            }),
            abi_enum!(GrdrFastVerdict: u8 {
                Allow => "GRDR_FAST_VERDICT_ALLOW",
                StepUp => "GRDR_FAST_VERDICT_STEP_UP",
                Deny => "GRDR_FAST_VERDICT_DENY",
            }),
        ],
        opaque_types: vec![],
        structs: vec![
            abi_struct!(GrdrFastRuleC {
                struct_size: usize,
                rule_id_ptr: *const u8,
                rule_id_len: usize,
                action_mask: u32,
                needle_ptr: *const u8,
                needle_len: usize,
                verdict: u8,
            }),
            abi_struct!(GrdrFpHostProfileC {
                struct_size: usize,
                principal_attestation: u8,
                user_identity: u8,
                os_file_sensor: u8,
                net_egress_sensor: u8,
                command_parser: u8,
                session_store: u8,
            }),
            abi_struct!(GrdrFpInterestC {
                action_mask: u32,
                label_mask: u16,
                expected_bundle_tag: [u8; 32],
            }),
        ],
        functions: vec![
            abi_fn!(
                grdr_fastpath_eval_rules(
                    action_code: u8,
                    agent_ptr: *const u8,
                    agent_len: usize,
                    target_ptr: *const u8,
                    target_len: usize,
                    rules_ptr: *const GrdrFastRuleC,
                    rules_len: usize,
                    out_verdict: *mut u8,
                    out_matched_index: *mut usize,
                ) -> i32
            ),
            abi_fn!(
                grdr_fastpath_assess_host_profile(
                    profile: *const GrdrFpHostProfileC,
                    req_mask: u8,
                ) -> i32
            ),
        ],
    }
}

#[test]
fn the_checked_in_abi_files_match_the_exported_surface() {
    let abi_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/abi");
    declared_abi()
        .check_files(&abi_dir, "grdr_fastpath")
        .unwrap();
}

/// An export added to the crate without a declaration in `declared_abi` would never reach the
/// header; count the unmangled symbols in the source and compare.
#[test]
fn every_unmangled_export_in_the_crate_is_declared() {
    let source = include_str!("../src/lib.rs");
    let exported =
        source.matches("#[unsafe(no_mangle)]").count() + source.matches("#[no_mangle]").count();
    assert_eq!(exported, declared_abi().functions.len());
}
