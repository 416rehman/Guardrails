// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

//! The syscalls the launcher filter acts on, read from `packs/lists/seccomp-syscalls.yaml`: their
//! numbers per architecture, what the filter returns for each, and which are denied by default.

use std::sync::LazyLock;

use crate::SandboxError;
use crate::linux_seccomp::SeccompTargetArch;

const EMBEDDED_SYSCALLS_YAML: &str = include_str!("../../../packs/lists/seccomp-syscalls.yaml");
const FORMAT: &str = "grdr.seccomp-syscalls.v1";

static EMBEDDED: LazyLock<Result<SeccompCatalogue, String>> = LazyLock::new(|| {
    SeccompCatalogue::from_yaml(EMBEDDED_SYSCALLS_YAML).map_err(|err| err.to_string())
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompAction {
    Eperm,
    Enosys,
    Notify,
    Argument,
    /// Fails only the calls that carry a `CLONE_NEW*` flag.
    NamespaceFlags,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeccompSyscall {
    pub name: String,
    pub x86_64: Option<u32>,
    pub aarch64: Option<u32>,
    pub action: SeccompAction,
    pub default_denied: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeccompCatalogue {
    syscalls: Vec<SeccompSyscall>,
}

#[derive(Default)]
struct EntryDraft {
    name: Option<String>,
    x86_64: Option<u32>,
    aarch64: Option<u32>,
    action: Option<SeccompAction>,
    default_denied: Option<bool>,
}

fn invalid(detail: impl std::fmt::Display) -> SandboxError {
    SandboxError::InvalidPolicy(format!("seccomp syscall list: {detail}"))
}

impl SeccompSyscall {
    pub fn number(&self, arch: SeccompTargetArch) -> Option<u32> {
        match arch {
            SeccompTargetArch::X86_64 => self.x86_64,
            SeccompTargetArch::Aarch64 => self.aarch64,
        }
    }
}

impl EntryDraft {
    fn finish(self) -> Result<SeccompSyscall, SandboxError> {
        let name = self.name.ok_or_else(|| invalid("entry without a name"))?;
        if self.x86_64.is_none() && self.aarch64.is_none() {
            return Err(invalid(format!("`{name}` has no syscall number")));
        }
        Ok(SeccompSyscall {
            action: self
                .action
                .ok_or_else(|| invalid(format!("`{name}` has no action")))?,
            default_denied: self
                .default_denied
                .ok_or_else(|| invalid(format!("`{name}` has no default_denied")))?,
            x86_64: self.x86_64,
            aarch64: self.aarch64,
            name,
        })
    }

    fn set(&mut self, key: &str, value: &str) -> Result<(), SandboxError> {
        match key {
            "name" => self.name = Some(value.to_string()),
            "x86_64" => self.x86_64 = Some(value.parse().map_err(invalid)?),
            "aarch64" => self.aarch64 = Some(value.parse().map_err(invalid)?),
            "action" => {
                self.action = Some(match value {
                    "eperm" => SeccompAction::Eperm,
                    "enosys" => SeccompAction::Enosys,
                    "notify" => SeccompAction::Notify,
                    "argument" => SeccompAction::Argument,
                    "namespace_flags" => SeccompAction::NamespaceFlags,
                    other => return Err(invalid(format!("unknown action `{other}`"))),
                });
            }
            "default_denied" => self.default_denied = Some(value.parse().map_err(invalid)?),
            other => return Err(invalid(format!("unknown key `{other}`"))),
        }
        Ok(())
    }
}

impl SeccompCatalogue {
    pub fn embedded() -> Result<&'static Self, SandboxError> {
        EMBEDDED.as_ref().map_err(invalid)
    }

    pub fn from_yaml(yaml: &str) -> Result<Self, SandboxError> {
        let mut syscalls: Vec<SeccompSyscall> = Vec::new();
        let mut draft: Option<EntryDraft> = None;
        let mut format_seen = false;
        for raw in yaml.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line == "syscalls:" {
                continue;
            }
            if let Some(rest) = line.strip_prefix("- ") {
                if let Some(done) = draft.take() {
                    syscalls.push(done.finish()?);
                }
                draft = Some(EntryDraft::default());
                apply_pair(draft.as_mut(), rest)?;
                continue;
            }
            if draft.is_none() {
                if let Some(("format", value)) = split_pair(line) {
                    if value != FORMAT {
                        return Err(invalid(format!("unsupported format `{value}`")));
                    }
                    format_seen = true;
                }
                continue;
            }
            apply_pair(draft.as_mut(), line)?;
        }
        if let Some(done) = draft.take() {
            syscalls.push(done.finish()?);
        }
        if !format_seen {
            return Err(invalid("missing format line"));
        }
        let catalogue = Self { syscalls };
        catalogue.reject_duplicates()?;
        Ok(catalogue)
    }

    fn reject_duplicates(&self) -> Result<(), SandboxError> {
        for (idx, entry) in self.syscalls.iter().enumerate() {
            let repeated = self
                .syscalls
                .iter()
                .skip(idx.saturating_add(1))
                .any(|other| other.name == entry.name);
            if repeated {
                return Err(invalid(format!("`{}` is listed twice", entry.name)));
            }
        }
        Ok(())
    }

    pub fn lookup(&self, name: &str) -> Option<&SeccompSyscall> {
        let wanted = name.trim();
        self.syscalls.iter().find(|entry| entry.name == wanted)
    }

    pub fn default_denied(&self) -> impl Iterator<Item = &str> {
        self.syscalls
            .iter()
            .filter(|entry| entry.default_denied)
            .map(|entry| entry.name.as_str())
    }
}

fn split_pair(line: &str) -> Option<(&str, &str)> {
    let (key, value) = line.split_once(':')?;
    Some((key.trim(), value.trim()))
}

fn apply_pair(draft: Option<&mut EntryDraft>, line: &str) -> Result<(), SandboxError> {
    let draft = draft.ok_or_else(|| invalid("field outside an entry"))?;
    let (key, value) = split_pair(line).ok_or_else(|| invalid(format!("not a key: `{line}`")))?;
    draft.set(key, value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_list_parses_and_names_clone3_as_the_enosys_case() {
        let catalogue = SeccompCatalogue::embedded().expect("shipped list");
        let clone3 = catalogue.lookup("clone3").expect("clone3");
        assert_eq!(clone3.action, SeccompAction::Enosys);
        assert_eq!(clone3.number(SeccompTargetArch::X86_64), Some(435));
        assert!(catalogue.default_denied().any(|name| name == "ptrace"));
        assert_eq!(catalogue.default_denied().count(), 26);
        assert!(
            !catalogue
                .default_denied()
                .any(|name| name == "memfd_create")
        );
        let clone = catalogue.lookup("clone").expect("clone");
        assert_eq!(clone.action, SeccompAction::NamespaceFlags);
        assert!(!clone.default_denied);
        assert!(catalogue.default_denied().any(|name| name == "pidfd_getfd"));
        let sendto = catalogue.lookup("sendto").expect("sendto");
        assert_eq!(sendto.action, SeccompAction::Argument);
        assert!(!sendto.default_denied);
        let connect = catalogue.lookup("connect").expect("connect");
        assert_eq!(connect.action, SeccompAction::Notify);
        assert!(!connect.default_denied);
    }

    #[test]
    fn a_malformed_list_is_refused() {
        let ok = "format: grdr.seccomp-syscalls.v1\nsyscalls:\n  - name: a\n    x86_64: 1\n    action: eperm\n    default_denied: true\n";
        assert!(SeccompCatalogue::from_yaml(ok).is_ok());
        for bad in [
            ok.replace("grdr.seccomp-syscalls.v1", "other"),
            ok.replace("action: eperm", "action: kill"),
            ok.replace("x86_64: 1", "x86_64: one"),
            ok.replace("    x86_64: 1\n", ""),
            ok.replace("    default_denied: true\n", ""),
            format!(
                "{ok}  - name: a\n    x86_64: 2\n    action: eperm\n    default_denied: true\n"
            ),
            ok.replace("format: grdr.seccomp-syscalls.v1\n", ""),
            ok.replace("action: eperm", "action: eperm\n    mystery: 1"),
        ] {
            assert!(SeccompCatalogue::from_yaml(&bad).is_err(), "{bad}");
        }
    }
}
