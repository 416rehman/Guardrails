// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Builds the descriptor set the parity tests read, from the same sources and the same code as
//! `grdr-proto`, without a dependency edge to it (ADR-0058).

include!("../grdr-proto/build_descriptor.rs");

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../grdr-proto/build_descriptor.rs");
    write_descriptor_set()
}
