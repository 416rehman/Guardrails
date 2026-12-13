// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[docs]`: documentation site version retention bounds.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u64};
use crate::limits_types::LimitsError;
use crate::limits_validate::ensure_positive_u64;

pub(crate) const DOCS_SECTION: &str = "docs";
pub(crate) const DOCS_KEYS: &[&str] = &["max_site_versions"];

/// Bounds enforced when deriving versioned documentation site builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocsLimits {
    pub max_site_versions: u64,
}

pub(crate) fn parse_docs(sections: &SectionMap<'_>) -> Result<DocsLimits, LimitsError> {
    Ok(DocsLimits {
        max_site_versions: req_u64(sections, DOCS_SECTION, "max_site_versions")?,
    })
}

pub(crate) fn validate_docs(docs: &DocsLimits) -> Result<(), LimitsError> {
    ensure_positive_u64("docs.max_site_versions", docs.max_site_versions)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::limits::{
        EMBEDDED_LIMITS_TOML, LimitsConfig, load_embedded_limits, parse_limits_toml,
        validate_limits,
    };

    #[test]
    fn docs_limits_parse_and_reject_zero_or_missing() {
        let good = load_embedded_limits().unwrap();
        assert_eq!(good.docs.max_site_versions, 6);

        let missing = EMBEDDED_LIMITS_TOML.replace("max_site_versions =", "# removed =");
        assert!(parse_limits_toml(&missing).is_err());

        let mut bad: LimitsConfig = good;
        bad.docs.max_site_versions = 0;
        assert!(validate_limits(&bad).is_err());
    }
}
