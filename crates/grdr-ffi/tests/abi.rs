// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The exported engine C ABI against `contracts/abi/grdr.*`. Generated and verified with
//! `grdr-cabi-testkit`, so every C-ABI crate produces the same artifact shape.

#![cfg(target_pointer_width = "64")]

use std::ffi::c_char;
use std::path::Path;

use grdr_cabi_testkit::{Abi, ConstDesc, abi_fn};
use grdr_ffi::{
    MAX_FFI_JSON_BYTES, grdr_ffi_essentials_pack_json, grdr_ffi_eval_json, grdr_ffi_free_string,
};

fn declared_abi() -> Abi {
    Abi {
        crate_name: "grdr-ffi",
        header_file: "grdr.h",
        guard: "GRDR_H",
        constants: vec![ConstDesc {
            name: "GRDR_FFI_MAX_JSON_BYTES",
            value: MAX_FFI_JSON_BYTES as u64,
        }],
        enums: vec![],
        opaque_types: vec![],
        structs: vec![],
        functions: vec![
            abi_fn!(grdr_ffi_eval_json(input_ptr: *const u8, input_len: usize) -> *mut c_char),
            abi_fn!(grdr_ffi_essentials_pack_json() -> *mut c_char),
            abi_fn!(grdr_ffi_free_string(ptr: *mut c_char) -> ()),
        ],
    }
}

#[test]
fn the_checked_in_abi_files_match_the_exported_surface() {
    let abi_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/abi");
    declared_abi().check_files(&abi_dir, "grdr").unwrap();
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
