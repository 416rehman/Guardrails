// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Builds the embedded protobuf descriptor set from `contracts/proto`.

include!("build_descriptor.rs");

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=build_descriptor.rs");
    write_descriptor_set()
}
