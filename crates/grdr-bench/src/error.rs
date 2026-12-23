// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;

pub const CODE_BENCH_PROFILE: &str = "GRDR-BENCH-0001";
pub const CODE_BENCH_LAKE: &str = "GRDR-BENCH-0002";
pub const CODE_BENCH_BUS: &str = "GRDR-BENCH-0003";
pub const CODE_BENCH_SERVER: &str = "GRDR-BENCH-0004";
pub const CODE_BENCH_OUTPUT: &str = "GRDR-BENCH-0005";

pub(crate) fn failed(code: &str, what: &str, detail: impl std::fmt::Display) -> CodedError {
    CodedError::new(
        code,
        format!("The benchmark could not {what}: {detail}."),
        "Run it again; if it keeps failing, report the code and the profile.",
    )
}
