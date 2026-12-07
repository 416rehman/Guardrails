// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What `grdr join` asks the service for, and how the service reports the join back. The service
//! is the only writer of the enrolment record; the command line only asks.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::enrolment::FleetTrust;

/// The environment variable `grdr join` reads the enrolment key from, so a deployment template
/// passes the key as a secret parameter and never puts it on a command line (D-59).
pub const JOIN_KEY_ENV: &str = "GRDR_ENROL_KEY";

/// One join: where to connect, the enrolment key the server admits, and the trust to pin. The
/// organisation, readers and locked rules are not part of it: they come from the server's signed
/// reply.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinRequest {
    pub server_url: String,
    pub enrol_token: String,
    pub backfill_audit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_root_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_root_fingerprint: Option<String>,
    pub fleet_trust: FleetTrust,
}

/// What `grdr leave` asks the service for. With `force`, the machine returns to standalone even
/// when the server cannot record the leave; the server then lists the machine until an
/// administrator releases it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaveRequest {
    #[serde(default)]
    pub force: bool,
}

/// Where the latest join stands, as the service reports it in `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum JoinProgress {
    /// The service is waiting for the server to admit the machine.
    Joining { attempt: u64, server_url: String },
    /// The server enrolled the machine and an administrator still has to approve it. Organisation
    /// packs wait; the machine keeps checking in and becomes `Joined` once approved.
    Pending { attempt: u64, server_url: String },
    /// The server admitted the machine and its first check-in verified.
    Joined { attempt: u64, server_url: String },
    /// The join did not complete; the machine stayed as it was. `server_admitted` says the server
    /// enrolled it before the join failed here: the server keeps that device credential and
    /// refuses another join until an administrator releases the machine or allows re-enrolment.
    Failed {
        attempt: u64,
        server_url: String,
        code: String,
        reason: String,
        #[serde(default)]
        server_admitted: bool,
    },
}

/// The service's answer to a join request: the attempt to follow in `status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinAccepted {
    pub attempt: u64,
}

/// The one `grdr join` command line every deployment template runs: the installed program, the
/// server, and the signed enrolment file that carries the key and the server's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinCommand<'a> {
    pub program: &'a str,
    pub server_url: &'a str,
    pub enrol_file: &'a str,
}

impl std::fmt::Debug for JoinRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinRequest")
            .field("server_url", &self.server_url)
            .finish_non_exhaustive()
    }
}

impl Drop for JoinRequest {
    fn drop(&mut self) {
        self.enrol_token.zeroize();
    }
}

impl JoinProgress {
    #[must_use]
    pub const fn attempt(&self) -> u64 {
        match self {
            Self::Joining { attempt, .. }
            | Self::Pending { attempt, .. }
            | Self::Joined { attempt, .. }
            | Self::Failed { attempt, .. } => *attempt,
        }
    }
}

impl JoinCommand<'_> {
    /// The flag that names the enrolment file.
    pub const ENROL_FILE_FLAG: &'static str = "--enrol-file";

    /// The arguments as a process receives them.
    #[must_use]
    pub fn argv(&self) -> [&str; 5] {
        [
            self.program,
            "join",
            self.server_url,
            Self::ENROL_FILE_FLAG,
            self.enrol_file,
        ]
    }

    #[must_use]
    pub fn posix(&self) -> String {
        self.argv()
            .map(|word| format!("'{}'", word.replace('\'', r"'\''")))
            .join(" ")
    }

    /// PowerShell: the program and enrolment file are double-quoted so the script can name them
    /// through variables such as `$env:ProgramFiles`; the other words are literal.
    #[must_use]
    pub fn powershell(&self) -> String {
        let expandable =
            |word: &str| format!("\"{}\"", word.replace('`', "``").replace('"', "`\""));
        let literal = |word: &str| format!("'{}'", word.replace('\'', "''"));
        format!(
            "& {} {} {} {} {}",
            expandable(self.program),
            literal("join"),
            literal(self.server_url),
            literal(Self::ENROL_FILE_FLAG),
            expandable(self.enrol_file),
        )
    }
}

/// Whether `key` has the shape of an enrolment key: `min_chars` to `max_chars` characters with no
/// blanks or control characters. The command line and the service apply the same check.
#[must_use]
pub fn is_well_formed_enrolment_key(key: &str, min_chars: u64, max_chars: u64) -> bool {
    let chars = u64::try_from(key.chars().count()).unwrap_or(u64::MAX);
    (min_chars..=max_chars).contains(&chars)
        && !key.chars().any(|c| c.is_control() || c.is_whitespace())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_request_debug_never_shows_the_enrolment_key() {
        let request = JoinRequest {
            server_url: "https://fleet.example.test".into(),
            enrol_token: "secret-enrolment-key".into(),
            backfill_audit: false,
            project_root_fingerprint: None,
            deployment_root_fingerprint: None,
            fleet_trust: FleetTrust::default(),
        };
        assert!(!format!("{request:?}").contains("secret-enrolment-key"));
    }

    #[test]
    fn every_rendering_of_the_join_command_names_the_same_words() {
        let command = JoinCommand {
            program: "/usr/bin/grdr",
            server_url: "https://grdr.example.test:8443",
            enrol_file: "/tmp/enrol.toml",
        };
        assert_eq!(
            command.argv(),
            [
                "/usr/bin/grdr",
                "join",
                "https://grdr.example.test:8443",
                "--enrol-file",
                "/tmp/enrol.toml"
            ]
        );
        assert_eq!(
            command.posix(),
            "'/usr/bin/grdr' 'join' 'https://grdr.example.test:8443' '--enrol-file' '/tmp/enrol.toml'"
        );
        let windows = JoinCommand {
            program: r"$env:ProgramFiles\Guardrails ADR\bin\grdr.exe",
            server_url: "https://a'b",
            enrol_file: "$enrolFile",
        };
        assert_eq!(
            windows.powershell(),
            r#"& "$env:ProgramFiles\Guardrails ADR\bin\grdr.exe" 'join' 'https://a''b' '--enrol-file' "$enrolFile""#
        );
        assert!(command.posix().contains("'join'"));
        let quoted = JoinCommand {
            program: "grdr",
            server_url: "https://a'b",
            enrol_file: "x",
        };
        assert!(quoted.posix().contains(r"'https://a'\''b'"));
    }

    #[test]
    fn join_progress_round_trips_with_a_state_tag() {
        let failed = JoinProgress::Failed {
            attempt: 3,
            server_url: "https://fleet.example.test".into(),
            code: "GRDR-ENROL-0006".into(),
            reason: "refused".into(),
            server_admitted: true,
        };
        let json = serde_json::to_value(&failed).unwrap_or_default();
        assert_eq!(json["state"], "failed");
        let back: JoinProgress = serde_json::from_value(json).unwrap_or(JoinProgress::Joining {
            attempt: 0,
            server_url: String::new(),
        });
        assert_eq!(back, failed);
        assert_eq!(back.attempt(), 3);
    }
}
