// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared RFC 9421 token and deployment identifier validators.

use std::sync::OnceLock;

use crate::limits::load_embedded_limits;

static MAX_DEPLOYMENT_ID_BYTES: OnceLock<Option<usize>> = OnceLock::new();

/// Whether `value` is safe to interpolate into an RFC 9421 signature base and quoted parameter.
#[must_use]
pub fn is_valid_rfc9421_token(value: &str) -> bool {
    !value.is_empty()
        && !value
            .bytes()
            .any(|b| matches!(b, b'"' | b'\\') || b <= 0x20 || b >= 0x7f)
}

/// Configured upper bound on a deployment identifier from `contracts/limits.toml`.
#[must_use]
pub fn max_deployment_id_bytes() -> Option<usize> {
    *MAX_DEPLOYMENT_ID_BYTES.get_or_init(|| {
        load_embedded_limits()
            .ok()
            .and_then(|limits| usize::try_from(limits.server.keys.max_deployment_id_bytes).ok())
    })
}

/// Whether `id` is a non-empty RFC 9421 token within `max_bytes`.
#[must_use]
pub fn is_valid_deployment_id_with_max(id: &str, max_bytes: usize) -> bool {
    is_valid_rfc9421_token(id) && id.len() <= max_bytes
}

/// Whether `id` can be pinned by devices and carried in an RFC 9421 signature parameter.
#[must_use]
pub fn is_valid_deployment_id(id: &str) -> bool {
    max_deployment_id_bytes().is_some_and(|max| is_valid_deployment_id_with_max(id, max))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deployment_id_enforces_rfc9421_and_contract_length() {
        let max = max_deployment_id_bytes().unwrap();
        assert!(is_valid_deployment_id("dep-prod-1"));
        assert!(is_valid_deployment_id(&"d".repeat(max)));
        assert!(!is_valid_deployment_id(&"d".repeat(max.saturating_add(1))));
        for bad in [
            "",
            " ",
            " dep",
            "dep ",
            "dep 1",
            "dep\t1",
            "dep\n1",
            "dep\"x",
            r"dep\x",
            "déploiement",
            "dep\x7fx",
        ] {
            assert!(!is_valid_deployment_id(bad), "accepted `{bad:?}`");
        }
    }
}
