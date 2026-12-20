// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Organisation judge model setting parsing and validation (`docs/design/19`, `#958`).

use grdr_model::CodedError;
use grdr_ports::{
    ConformanceReport, JudgeBackend, OrgJudgeSetting, save_org_judge_setting_checked,
    validate_org_judge_setting,
};

pub use grdr_ports::{JudgePayer, JudgeSecretRef};

/// Parses an organisation judge setting from TOML, rejecting unknown fields and validating every
/// invariant (no default endpoint, no floating alias, credential by reference only).
pub fn parse_org_judge_setting_toml(src: &str) -> Result<OrgJudgeSetting, CodedError> {
    let setting: OrgJudgeSetting = toml::from_str(src)
        .map_err(|err| crate::invalid(format!("invalid organisation judge setting TOML: {err}")))?;
    validate_org_judge_setting(&setting).map_err(CodedError::from)?;
    Ok(setting)
}

/// Validates and runs full conformance certification against `backend` before saving.
pub async fn save_org_judge_setting<B: JudgeBackend + ?Sized>(
    setting: &OrgJudgeSetting,
    backend: &B,
    nonce: u64,
) -> Result<ConformanceReport, CodedError> {
    save_org_judge_setting_checked(setting, backend, nonce)
        .await
        .map_err(CodedError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_ports::{BackendProtocol, ResidencyClass};

    #[test]
    fn toml_setting_parses_valid_config_and_rejects_unknown_fields_and_secrets() {
        let valid = r#"
backend_kind = "anthropic"
endpoint_url = "https://api.anthropic.com"
pinned_model_id = "claude-sonnet-4-20250514"
residency = "customer-cloud"
prompt_pack_version = "2026.12.1"
payer = "customer-key"
corroborating_signals = ["intel.osv_malicious"]

[credential_ref]
store = "org-secrets"
key = "judge/primary"
"#;
        let parsed = parse_org_judge_setting_toml(valid).unwrap();
        assert_eq!(parsed.backend_kind, BackendProtocol::Anthropic);
        assert_eq!(parsed.residency, ResidencyClass::CustomerCloud);

        let fake_field = ["sk-", "secret"].concat();
        let unknown = format!("{valid}\napi_key = \"{fake_field}\"\n");
        assert!(parse_org_judge_setting_toml(&unknown).is_err());

        let floating = valid.replace("claude-sonnet-4-20250514", "claude-sonnet-latest");
        assert!(parse_org_judge_setting_toml(&floating).is_err());

        let fake_key = ["sk-ant-", "api03-123456"].concat();
        let plain_key = valid.replace("judge/primary", &fake_key);
        assert!(parse_org_judge_setting_toml(&plain_key).is_err());
    }
}
