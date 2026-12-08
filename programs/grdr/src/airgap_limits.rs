// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Air-gap bounds from `contracts/limits.toml` (`[airgap]`), loaded once per process.

use std::sync::OnceLock;

use grdr_schema::brand::load_embedded_brand_display;
use grdr_schema::limits::{AirgapLimits, load_embedded_limits};

use crate::airgap::AirgapCliError;

static AIRGAP_LIMITS: OnceLock<Result<AirgapLimits, String>> = OnceLock::new();

pub fn airgap_limits() -> Result<&'static AirgapLimits, AirgapCliError> {
    AIRGAP_LIMITS
        .get_or_init(|| {
            load_embedded_limits()
                .map(|cfg| cfg.airgap)
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|detail| AirgapCliError::InvalidInput(detail.clone()))
}

/// Product name from the brand manifest, for text written into bundles.
pub fn product_name() -> Result<String, AirgapCliError> {
    load_embedded_brand_display()
        .map(|brand| brand.product_name)
        .map_err(AirgapCliError::InvalidInput)
}

pub fn resolve_root_expires_days(requested: Option<i64>) -> Result<u32, AirgapCliError> {
    let limits = airgap_limits()?;
    let days = requested.unwrap_or_else(|| i64::from(limits.default_root_expires_days));
    let cap = i64::from(limits.max_root_expires_days);
    if days < 1 || days > cap {
        return Err(AirgapCliError::InvalidInput(format!(
            "GRDR-AIRGAP-0006: root lifetime must be between 1 and {cap} days (airgap.max_root_expires_days), got {days}"
        )));
    }
    u32::try_from(days).map_err(|_| AirgapCliError::InvalidInput("invalid root lifetime".into()))
}

pub fn resolve_vouch_hours(requested: Option<i64>) -> Result<i64, AirgapCliError> {
    let limits = airgap_limits()?;
    let hours = requested.unwrap_or_else(|| i64::from(limits.default_freshness_vouch_hours));
    let cap = i64::from(limits.max_freshness_vouch_hours);
    if hours < 1 || hours > cap {
        return Err(AirgapCliError::InvalidInput(format!(
            "GRDR-AIRGAP-0006: freshness vouch validity must be between 1 and {cap} hours (airgap.max_freshness_vouch_hours), got {hours}"
        )));
    }
    Ok(hours)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_expires_days_default_and_cap() {
        let cap = i64::from(airgap_limits().unwrap().max_root_expires_days);
        assert_eq!(
            resolve_root_expires_days(None).unwrap(),
            airgap_limits().unwrap().default_root_expires_days
        );
        assert_eq!(
            i64::from(resolve_root_expires_days(Some(cap)).unwrap()),
            cap
        );
        assert!(resolve_root_expires_days(Some(cap + 1)).is_err());
        assert!(resolve_root_expires_days(Some(0)).is_err());
    }

    #[test]
    fn vouch_hours_default_and_cap() {
        let cap = i64::from(airgap_limits().unwrap().max_freshness_vouch_hours);
        assert_eq!(
            resolve_vouch_hours(None).unwrap(),
            i64::from(airgap_limits().unwrap().default_freshness_vouch_hours)
        );
        assert_eq!(resolve_vouch_hours(Some(cap)).unwrap(), cap);
        assert!(resolve_vouch_hours(Some(cap + 1)).is_err());
        assert!(resolve_vouch_hours(Some(0)).is_err());
    }
}
