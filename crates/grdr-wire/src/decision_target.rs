// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The one string a decision is judged on. The daemon and the engine both take it from here, so
//! a rule match, a Grant fingerprint, a floor row and a Receipt all see the same target.

use std::borrow::Cow;

use grdr_model::ActionClass;

use crate::messages::{DecideRequestFrame, WireActionClass};

#[must_use]
pub fn decision_target<'a>(
    class: ActionClass,
    target: &'a str,
    command_line: &'a str,
    summary: &'a str,
) -> &'a str {
    if matches!(class, ActionClass::Exec | ActionClass::Elevate) && !command_line.trim().is_empty()
    {
        command_line
    } else if !target.trim().is_empty() {
        target
    } else if !command_line.trim().is_empty() {
        command_line
    } else {
        summary
    }
}

/// [`decision_target`], with a relative file path resolved against the caller's working
/// directory. A target that is already absolute, or a `cwd` that is not, is kept as given.
#[must_use]
pub fn resolved_decision_target<'a>(
    class: ActionClass,
    target: &'a str,
    command_line: &'a str,
    summary: &'a str,
    cwd: &str,
) -> Cow<'a, str> {
    let chosen = decision_target(class, target, command_line, summary);
    if is_path_class(class)
        && let Some(resolved) = grdr_model::eval::resolve_against_cwd(cwd, chosen)
    {
        Cow::Owned(resolved)
    } else {
        Cow::Borrowed(chosen)
    }
}

impl DecideRequestFrame {
    /// This request with its decision target resolved against its `cwd`, so every later step
    /// judges, fingerprints and records the path the tool will open.
    #[must_use]
    pub fn with_resolved_target(&self) -> Cow<'_, Self> {
        let Some(class) =
            WireActionClass::from_wire_i32(self.action_class).and_then(WireActionClass::to_model)
        else {
            return Cow::Borrowed(self);
        };
        match resolved_decision_target(
            class,
            &self.target,
            &self.command_line,
            &self.summary,
            &self.cwd,
        ) {
            Cow::Borrowed(_) => Cow::Borrowed(self),
            Cow::Owned(resolved) => Cow::Owned(Self {
                target: resolved,
                ..self.clone()
            }),
        }
    }
}

const fn is_path_class(class: ActionClass) -> bool {
    matches!(
        class,
        ActionClass::FileRead
            | ActionClass::FileWrite
            | ActionClass::FileDelete
            | ActionClass::ConfigChange
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(target: &str, cwd: &str) -> DecideRequestFrame {
        DecideRequestFrame {
            action_class: WireActionClass::FileRead as i32,
            target: target.to_owned(),
            cwd: cwd.to_owned(),
            ..DecideRequestFrame::default()
        }
    }

    #[test]
    fn relative_file_targets_resolve_once_and_stay_resolved() {
        let req = read("../vault/key.pem", "/srv/app");
        let resolved = req.with_resolved_target();
        assert_eq!(resolved.target, "/srv/vault/key.pem");
        assert!(matches!(resolved.with_resolved_target(), Cow::Borrowed(_)));
    }

    #[test]
    fn absolute_targets_and_commands_are_kept_as_given() {
        assert!(matches!(
            read("/etc/passwd", "/srv/app").with_resolved_target(),
            Cow::Borrowed(_)
        ));
        let exec = DecideRequestFrame {
            action_class: WireActionClass::Exec as i32,
            command_line: "cat ../vault/key.pem".to_owned(),
            cwd: "/srv/app".to_owned(),
            ..DecideRequestFrame::default()
        };
        assert!(matches!(exec.with_resolved_target(), Cow::Borrowed(_)));
    }

    #[test]
    fn a_path_class_without_a_target_resolves_the_command_it_falls_back_to() {
        let resolved = resolved_decision_target(
            ActionClass::FileDelete,
            "",
            "tmp/build.log",
            "",
            "/work/repo",
        );
        assert_eq!(resolved, "/work/repo/tmp/build.log");
    }
}
