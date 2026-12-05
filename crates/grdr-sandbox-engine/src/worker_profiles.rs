// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

//! The system-call profiles of the workers Guardrails starts itself, read from
//! `packs/lists/sandbox-worker-profiles.yaml`. A profile is the default denylist of
//! `seccomp-syscalls.yaml` with the profile's `deny` names added and its `allow` names taken out.

use std::sync::LazyLock;

use crate::SandboxError;
use crate::seccomp_catalogue::SeccompCatalogue;

const EMBEDDED_PROFILES_YAML: &str =
    include_str!("../../../packs/lists/sandbox-worker-profiles.yaml");
const FORMAT: &str = "grdr.sandbox-worker-profiles.v1";
/// The profile of `grdr-engine`.
pub const ENGINE_PROFILE: &str = "engine";
/// The profile of a wrapped MCP server no other profile matches.
pub const MCP_SERVER_PROFILE: &str = "mcp-server";

static EMBEDDED: LazyLock<Result<WorkerProfiles, String>> = LazyLock::new(|| {
    WorkerProfiles::from_yaml(EMBEDDED_PROFILES_YAML).map_err(|err| err.to_string())
});

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WorkerProfile {
    pub name: String,
    deny: Vec<String>,
    allow: Vec<String>,
    matches: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerProfiles {
    profiles: Vec<WorkerProfile>,
}

fn invalid(detail: impl std::fmt::Display) -> SandboxError {
    SandboxError::InvalidPolicy(format!("sandbox worker profiles: {detail}"))
}

impl WorkerProfile {
    /// The syscalls this worker's filter denies.
    pub fn denied_syscalls(&self, catalogue: &SeccompCatalogue) -> Vec<String> {
        let mut denied: Vec<String> = catalogue
            .default_denied()
            .filter(|name| !self.allow.iter().any(|allowed| allowed == name))
            .map(str::to_string)
            .collect();
        for name in &self.deny {
            if !denied.contains(name) {
                denied.push(name.clone());
            }
        }
        denied
    }

    fn set(&mut self, key: &str, value: &str) -> Result<(), SandboxError> {
        match key {
            "name" => self.name = unquote(value).to_string(),
            "deny" => self.deny = flow_list(value)?,
            "allow" => self.allow = flow_list(value)?,
            "match" => self.matches = flow_list(value)?,
            other => return Err(invalid(format!("unknown key `{other}`"))),
        }
        Ok(())
    }

    fn check(&self, catalogue: &SeccompCatalogue) -> Result<(), SandboxError> {
        if self.name.is_empty() {
            return Err(invalid("a profile without a name"));
        }
        for name in self.deny.iter().chain(&self.allow) {
            if catalogue.lookup(name).is_none() {
                return Err(invalid(format!(
                    "`{}` names `{name}`, which seccomp-syscalls.yaml does not list",
                    self.name
                )));
            }
        }
        if let Some(name) = self.allow.iter().find(|name| {
            !catalogue
                .default_denied()
                .any(|denied| denied == name.as_str())
        }) {
            return Err(invalid(format!(
                "`{}` allows `{name}`, which is not denied by default",
                self.name
            )));
        }
        Ok(())
    }
}

impl WorkerProfiles {
    pub fn embedded() -> Result<&'static Self, SandboxError> {
        EMBEDDED.as_ref().map_err(invalid)
    }

    pub fn from_yaml(yaml: &str) -> Result<Self, SandboxError> {
        let mut profiles: Vec<WorkerProfile> = Vec::new();
        let mut draft: Option<WorkerProfile> = None;
        let mut format_seen = false;
        for raw in yaml.lines() {
            let line = strip_comment(raw).trim();
            if line.is_empty() || line == "profiles:" {
                continue;
            }
            let field = match line.strip_prefix("- ") {
                Some(rest) => {
                    if let Some(done) = draft.replace(WorkerProfile::default()) {
                        profiles.push(done);
                    }
                    rest
                }
                None => line,
            };
            let (key, value) = field
                .split_once(':')
                .map(|(key, value)| (key.trim(), value.trim()))
                .ok_or_else(|| invalid(format!("not a key: `{line}`")))?;
            match draft.as_mut() {
                Some(profile) => profile.set(key, value)?,
                None if key == "format" => {
                    if value != FORMAT {
                        return Err(invalid(format!("unsupported format `{value}`")));
                    }
                    format_seen = true;
                }
                None => {}
            }
        }
        profiles.extend(draft);
        if !format_seen {
            return Err(invalid("missing format line"));
        }
        let catalogue = SeccompCatalogue::embedded()?;
        for (idx, profile) in profiles.iter().enumerate() {
            profile.check(catalogue)?;
            if profiles
                .iter()
                .skip(idx.saturating_add(1))
                .any(|other| other.name == profile.name)
            {
                return Err(invalid(format!("`{}` is listed twice", profile.name)));
            }
        }
        let parsed = Self { profiles };
        parsed.named(ENGINE_PROFILE)?;
        parsed.named(MCP_SERVER_PROFILE)?;
        Ok(parsed)
    }

    pub fn named(&self, name: &str) -> Result<&WorkerProfile, SandboxError> {
        self.profiles
            .iter()
            .find(|profile| profile.name == name)
            .ok_or_else(|| invalid(format!("no `{name}` profile")))
    }

    /// The profile of the MCP server started as `program args`: the first profile one of whose
    /// `match` substrings appears in the command line, else `mcp-server`.
    pub fn for_mcp_server(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<&WorkerProfile, SandboxError> {
        let words: Vec<&str> = std::iter::once(program)
            .chain(args.iter().map(String::as_str))
            .collect();
        match self.profiles.iter().find(|profile| {
            profile
                .matches
                .iter()
                .any(|needle| words.iter().any(|word| word.contains(needle.as_str())))
        }) {
            Some(profile) => Ok(profile),
            None => self.named(MCP_SERVER_PROFILE),
        }
    }
}

/// The line up to a `#` that starts a comment, which is never inside a quoted string.
fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    for (idx, ch) in line.char_indices() {
        match (quote, ch) {
            (None, '"' | '\'') => quote = Some(ch),
            (Some(open), c) if c == open => quote = None,
            (None, '#') => return line.get(..idx).unwrap_or(line),
            _ => {}
        }
    }
    line
}

fn unquote(value: &str) -> &str {
    let value = value.trim();
    value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .or_else(|| {
            value
                .strip_prefix('\'')
                .and_then(|rest| rest.strip_suffix('\''))
        })
        .unwrap_or(value)
}

/// A one-line YAML flow sequence such as `[a, "b"]`.
fn flow_list(value: &str) -> Result<Vec<String>, SandboxError> {
    let inner = value
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .ok_or_else(|| invalid(format!("`{value}` is not a `[...]` list")))?;
    let mut items = Vec::new();
    for item in inner.split(',').map(unquote) {
        if item.is_empty() {
            continue;
        }
        if item.contains(['"', '\'', '[', ']']) {
            return Err(invalid(format!("unsupported list item `{item}`")));
        }
        items.push(item.to_string());
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_engine_denies_sockets_perf_and_memfd_on_top_of_the_defaults() {
        let catalogue = SeccompCatalogue::embedded().unwrap();
        let engine = WorkerProfiles::embedded()
            .unwrap()
            .named(ENGINE_PROFILE)
            .unwrap()
            .denied_syscalls(catalogue);
        for name in [
            "perf_event_open",
            "memfd_create",
            "socket",
            "socketpair",
            "connect",
            "bind",
            "listen",
            "accept",
            "accept4",
            "ptrace",
            "clone",
            "unshare",
        ] {
            assert!(engine.iter().any(|denied| denied == name), "{name}");
        }
        for name in catalogue.default_denied() {
            assert!(engine.iter().any(|denied| denied == name), "{name}");
        }
    }

    #[test]
    fn an_mcp_server_gets_its_matching_profile_or_the_default() {
        let profiles = WorkerProfiles::embedded().unwrap();
        let catalogue = SeccompCatalogue::embedded().unwrap();
        let plain = profiles
            .for_mcp_server(
                "npx",
                &[
                    "-y".into(),
                    "@modelcontextprotocol/server-filesystem".into(),
                ],
            )
            .unwrap();
        assert_eq!(plain.name, MCP_SERVER_PROFILE);
        assert!(
            plain
                .denied_syscalls(catalogue)
                .iter()
                .any(|s| s == "clone")
        );
        let browser = profiles
            .for_mcp_server("npx", &["-y".into(), "@playwright/mcp@latest".into()])
            .unwrap();
        assert_eq!(browser.name, "mcp-server-browser");
        let denied = browser.denied_syscalls(catalogue);
        assert!(!denied.iter().any(|s| s == "clone" || s == "unshare"));
        assert!(denied.iter().any(|s| s == "ptrace"));
    }

    #[test]
    fn a_malformed_or_incomplete_file_is_refused() {
        let ok = "format: grdr.sandbox-worker-profiles.v1\nprofiles:\n  - name: engine # the engine\n    deny: [socket]\n  - name: mcp-server\n    deny: []\n";
        assert!(WorkerProfiles::from_yaml(ok).is_ok());
        for bad in [
            ok.replace("grdr.sandbox-worker-profiles.v1", "other"),
            ok.replace("deny: [socket]", "deny: [nonesuch]"),
            ok.replace("deny: [socket]", "allow: [socket]"),
            ok.replace("deny: [socket]", "deny: socket"),
            ok.replace("name: mcp-server", "name: engine"),
            ok.replace("  - name: mcp-server\n    deny: []\n", ""),
            ok.replace("deny: [socket]", "mystery: [socket]"),
        ] {
            assert!(WorkerProfiles::from_yaml(&bad).is_err(), "{bad}");
        }
    }
}
