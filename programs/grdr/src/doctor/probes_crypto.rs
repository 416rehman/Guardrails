// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Cryptographic module section: the compiled FIPS profile and the startup self-test result.

use grdr_crypto::{FipsBuildProfile, FipsValidationState};
use serde::Serialize;

use crate::doctor::codes::{
    CODE_DOC_CRYPTO_FAILED, CODE_DOC_CRYPTO_OK, CODE_DOC_CRYPTO_UNVALIDATED,
};
use crate::doctor::model::{
    AssuranceRequirement, DoctorProbeContext, DoctorSectionDetails, DoctorSectionReport,
    DoctorSectionState,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoProfile {
    Standard,
    Fips,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoValidationState {
    ValidatedModuleActive,
    SelfTestPassedNonFipsModule,
    UnsupportedPlatform,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CryptoDetails {
    pub profile: CryptoProfile,
    pub validation_state: CryptoValidationState,
    pub fips_runtime_mode: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub awslc_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fips_module_version: Option<u32>,
    pub passed_kats: Vec<String>,
}

const fn profile_of(profile: FipsBuildProfile) -> CryptoProfile {
    match profile {
        FipsBuildProfile::Standard => CryptoProfile::Standard,
        FipsBuildProfile::Fips => CryptoProfile::Fips,
    }
}

const fn state_of(state: FipsValidationState) -> CryptoValidationState {
    match state {
        FipsValidationState::ValidatedModuleActive => CryptoValidationState::ValidatedModuleActive,
        FipsValidationState::SelfTestPassedNonFipsModule => {
            CryptoValidationState::SelfTestPassedNonFipsModule
        }
        FipsValidationState::UnsupportedPlatform => CryptoValidationState::UnsupportedPlatform,
        FipsValidationState::Failed => CryptoValidationState::Failed,
    }
}

pub fn probe_crypto(_ctx: &DoctorProbeContext<'_>) -> DoctorSectionReport {
    let (state, reason_code, summary, fix, details) =
        match grdr_crypto::startup_crypto_self_test_from_env() {
            Ok(report) => {
                let details = CryptoDetails {
                    profile: profile_of(report.profile),
                    validation_state: state_of(report.state),
                    fips_runtime_mode: report.fips_runtime_mode,
                    awslc_version: report.awslc_version.map(ToOwned::to_owned),
                    fips_module_version: report.fips_module_version,
                    passed_kats: report
                        .passed_kats
                        .into_iter()
                        .map(ToOwned::to_owned)
                        .collect(),
                };
                if details.profile == CryptoProfile::Fips
                    && details.validation_state != CryptoValidationState::ValidatedModuleActive
                {
                    (
                        DoctorSectionState::Advisory,
                        CODE_DOC_CRYPTO_UNVALIDATED,
                        "This FIPS build runs without an active validated cryptographic module."
                            .to_owned(),
                        Some(
                            "Install the validated FIPS module build for this platform.".to_owned(),
                        ),
                        details,
                    )
                } else {
                    (
                        DoctorSectionState::Pass,
                        CODE_DOC_CRYPTO_OK,
                        "Cryptographic self-test passed.".to_owned(),
                        None,
                        details,
                    )
                }
            }
            Err(err) => (
                DoctorSectionState::Fail,
                CODE_DOC_CRYPTO_FAILED,
                format!("Cryptographic self-test failed: {err}"),
                Some(format!(
                    "Reinstall {} from a verified package.",
                    crate::brand::brand_short_name()
                )),
                CryptoDetails {
                    profile: profile_of(grdr_crypto::compiled_fips_profile()),
                    validation_state: CryptoValidationState::Failed,
                    fips_runtime_mode: false,
                    awslc_version: None,
                    fips_module_version: None,
                    passed_kats: Vec::new(),
                },
            ),
        };
    DoctorSectionReport {
        id: "crypto".to_owned(),
        title: "Cryptographic Module".to_owned(),
        state,
        severity: state.severity(),
        requirement: AssuranceRequirement::RequiredWhenConfigured,
        reason_code: reason_code.to_owned(),
        summary,
        fix,
        details: DoctorSectionDetails::Crypto(Box::new(details)),
    }
}
