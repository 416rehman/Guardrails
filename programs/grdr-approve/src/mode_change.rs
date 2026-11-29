// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use grdr_wire::messages::SetRuleModeFrame;

use crate::error::ApproveError;
use crate::prompt::ModeArg;

/// What the daemon says about the rule a mode change names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonMode {
    Listed(ModeArg),
    Unlisted,
    /// The daemon was not asked (a preview); the caller's own words are all there is.
    NotAsked,
}

fn refuse(reason: &str) -> ApproveError {
    ApproveError::DeniedOrInvalid(reason.to_owned())
}

/// The mode change to show and approve. The mode the rule is in comes from the daemon, never from
/// the caller's text; a caller that names a different one is refused.
pub fn resolve_mode_change(
    from: Option<ModeArg>,
    to: Option<ModeArg>,
    daemon: DaemonMode,
) -> Result<Option<(ModeArg, ModeArg)>, ApproveError> {
    let Some(to) = to else {
        return Ok(None);
    };
    let current = match (daemon, from) {
        (DaemonMode::Listed(mode), Some(claimed)) if claimed != mode => {
            return Err(refuse(
                "--from-mode does not match the mode the daemon reports",
            ));
        }
        (DaemonMode::Listed(mode), _) => mode,
        (DaemonMode::Unlisted, _) => {
            return Err(refuse(
                "the daemon does not list this rule, so its mode is unknown",
            ));
        }
        (DaemonMode::NotAsked, Some(claimed)) => claimed,
        (DaemonMode::NotAsked, None) => return Err(refuse("--from-mode is required")),
    };
    Ok(Some((current, to)))
}

/// The target a grant is issued for. A mode change is bound to `rule_id` and the mode it moves
/// to; a `mode:` target that says otherwise, or any `mode:` target with no mode change, is refused.
pub fn bound_target(
    rule_id: &str,
    change: Option<(ModeArg, ModeArg)>,
    target: &str,
) -> Result<String, ApproveError> {
    match change {
        Some((_, to)) => {
            let bound = SetRuleModeFrame::approval_target(rule_id, to.wire());
            if SetRuleModeFrame::is_approval_target(target) && target.trim() != bound {
                return Err(refuse(
                    "the target names a different mode change than the one shown",
                ));
            }
            Ok(bound)
        }
        None if SetRuleModeFrame::is_approval_target(target) => {
            Err(refuse("a mode target needs a mode change to approve"))
        }
        None => Ok(target.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: &str = "essentials.secret-exfil-egress";

    #[test]
    fn the_target_is_built_from_the_rule_and_the_mode_it_moves_to() {
        let change = Some((ModeArg::Ask, ModeArg::Watch));
        let bound = bound_target(RULE, change, "anything");
        assert_eq!(
            bound.ok().as_deref(),
            Some("mode:essentials.secret-exfil-egress:watch")
        );
    }

    #[test]
    fn a_mode_target_for_another_mode_than_the_one_shown_is_refused() {
        let change = Some((ModeArg::Ask, ModeArg::Watch));
        let other = SetRuleModeFrame::approval_target(RULE, "off");
        assert!(bound_target(RULE, change, &other).is_err());
        let own = SetRuleModeFrame::approval_target(RULE, "watch");
        assert!(bound_target(RULE, change, &own).is_ok());
    }

    #[test]
    fn a_mode_target_with_no_mode_change_is_refused() {
        let target = SetRuleModeFrame::approval_target(RULE, "off");
        assert!(bound_target(RULE, None, &target).is_err());
        assert_eq!(
            bound_target(RULE, None, "freeze").ok().as_deref(),
            Some("freeze")
        );
    }

    #[test]
    fn the_from_mode_is_the_daemon_s_and_a_different_claim_is_refused() {
        let daemon = DaemonMode::Listed(ModeArg::Ask);
        let resolved = resolve_mode_change(None, Some(ModeArg::Watch), daemon);
        assert_eq!(
            resolved.ok().flatten(),
            Some((ModeArg::Ask, ModeArg::Watch))
        );
        let claimed = resolve_mode_change(Some(ModeArg::Block), Some(ModeArg::Watch), daemon);
        assert!(claimed.is_err());
        let unlisted = resolve_mode_change(
            Some(ModeArg::Ask),
            Some(ModeArg::Watch),
            DaemonMode::Unlisted,
        );
        assert!(unlisted.is_err());
    }
}
