// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

pub use grdr_schema::special_actions::{FREEZE_TARGET, RESUME_TARGET};
use grdr_schema::special_actions::{SpecialActionClass, rule_id_for_class};
use grdr_strings::{Locale, MessageKey};

use crate::message::say;

/// Command-line arguments that open the kill-switch approval, shared by the tray and the
/// desktop so both ask the same question the same way.
#[must_use]
pub fn kill_switch_approval_args(locale: Locale, resume: bool) -> Vec<String> {
    let (call, why, target) = if resume {
        (
            MessageKey::TrayResumeCall,
            MessageKey::TrayResumeWhy,
            RESUME_TARGET,
        )
    } else {
        (
            MessageKey::TrayFreezeCall,
            MessageKey::TrayFreezeWhy,
            FREEZE_TARGET,
        )
    };
    let rule_id = rule_id_for_class(SpecialActionClass::KillSwitch).unwrap_or_default();
    [
        "--locale",
        locale.code(),
        "--kind",
        "confirm-widening",
        "--rule-id",
        rule_id,
        "--canonical-call",
        &say(locale, call, &[]),
        "--target-pattern",
        target,
        "--why",
        &say(locale, why, &[]),
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freeze_and_resume_differ_only_in_text_and_target() {
        let freeze = kill_switch_approval_args(Locale::EnUs, false);
        let resume = kill_switch_approval_args(Locale::EnUs, true);
        assert_eq!(freeze.len(), resume.len());
        assert_eq!(freeze.get(3), resume.get(3));
        assert!(freeze.contains(&FREEZE_TARGET.to_owned()));
        assert!(resume.contains(&RESUME_TARGET.to_owned()));
    }
}
