// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const ENROLMENT_VERIFY_PATH: &str = "/v1/enrolment/verify";
pub const ENROLMENT_CREDENTIAL_HEADER: &str = "x-guardrails-enroll-token";
pub const ENROLMENT_FILE_VERSION: u32 = 1;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolmentFile {
    pub version: u32,
    pub server_origin: String,
    pub token: String,
    pub server_tls_anchors: Option<String>,
}

impl Drop for EnrolmentFile {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}
