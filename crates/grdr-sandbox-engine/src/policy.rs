// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{ContainmentMode, SandboxError, SandboxReport};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxNamespaceMode {
    Direct,
    Bubblewrap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsTokenMode {
    Restricted,
    StandardJobOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegePolicy {
    DropAll,
    Preserve,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcedMechanism {
    EnvSanitized,
    WorkdirScoped,
    NoNewPrivs,
    CapabilitiesDropped,
    LandlockRuleset,
    LandlockNetPort,
    LandlockUnixScope,
    SeccompBpfFilter,
    SeccompUnotifyBroker,
    CgroupV2Limits,
    SystemdTransientScope,
    BubblewrapNamespace,
    UnixProxyBridge,
    WindowsJobObject,
    WindowsRestrictedToken,
    WindowsMitigationPolicy,
    MacOsSeatbelt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetworkFencePolicy {
    #[default]
    BestEffort,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CgroupScopePolicy {
    DirectCgroupOnly,
    #[default]
    AllowSystemdTransient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LandlockScopePolicy {
    FilesystemAndNetOnly,
    #[default]
    FullAbi6Scope,
}

/// A launch that owns a seccomp listener. The launcher installs the notify filter in the child
/// just before exec and sends the listener descriptor over `socket_fd`, one end of a socketpair
/// the caller made; the caller reads the other end and answers the notifications.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeccompNotifyRequest {
    pub socket_fd: i32,
    pub syscalls: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinuxExecutionOptions {
    pub seccomp_notify: Option<SeccompNotifyRequest>,
    pub allowed_tcp_ports: Vec<u16>,
    pub network_fence: NetworkFencePolicy,
    pub cgroup_scope: CgroupScopePolicy,
    pub landlock_scope: LandlockScopePolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsContainmentSpec {
    pub session_id: String,
    pub agent_name: String,
    pub mode: ContainmentMode,
    pub workdir: Option<PathBuf>,
    pub writable_paths: Vec<PathBuf>,
    pub read_only_paths: Vec<PathBuf>,
    pub deny_paths: Vec<PathBuf>,
    pub extra_allow_env: Vec<String>,
    pub strip_secret_env: bool,
    pub extra_env: Vec<(String, String)>,
    pub memory_limit_bytes: u64,
    pub active_process_limit: u32,
    pub privilege: PrivilegePolicy,
    pub linux_namespace: LinuxNamespaceMode,
    pub cgroup_dir: Option<PathBuf>,
    pub seccomp_denied_syscalls: Vec<String>,
    pub max_seccomp_rules: usize,
    pub unshare_network: bool,
    pub macos_seatbelt_sbpl: Option<String>,
    pub windows_sandbox_sid: Option<String>,
    pub windows_token: WindowsTokenMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxExecutionReport {
    pub exit_code: i32,
    pub success: bool,
    pub sandbox_report: SandboxReport,
    pub enforced_mechanisms: Vec<EnforcedMechanism>,
    pub warnings: Vec<String>,
}

pub fn normalize_lexical_or_canon(path: &Path) -> PathBuf {
    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(stack.last(), Some(Component::Normal(_))) {
                    let _ = stack.pop();
                } else if !matches!(
                    stack.last(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    stack.push(comp);
                }
            }
            other => stack.push(other),
        }
    }
    let lexical: PathBuf = stack.into_iter().collect();
    let mut deepest_canon: Option<(PathBuf, PathBuf)> = None;
    for anc in lexical.ancestors() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        if let Ok(canon) = std::fs::canonicalize(anc)
            && let Ok(rel) = lexical.strip_prefix(anc)
        {
            deepest_canon = Some((canon, rel.to_path_buf()));
            break;
        }
    }
    let combined = match deepest_canon {
        Some((canon, rel)) => {
            if rel.as_os_str().is_empty() {
                canon
            } else {
                canon.join(rel)
            }
        }
        None => lexical,
    };
    #[cfg(windows)]
    {
        let raw = combined.to_string_lossy();
        if let Some(stripped) = raw.strip_prefix("\\\\?\\") {
            return PathBuf::from(stripped.to_ascii_lowercase());
        }
        PathBuf::from(raw.to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    combined
}

pub fn paths_overlap(a: &Path, b: &Path) -> bool {
    let na = normalize_lexical_or_canon(a);
    let nb = normalize_lexical_or_canon(b);
    na.starts_with(&nb) || nb.starts_with(&na)
}

pub fn check_deny_paths_against_allowed(
    deny_paths: &[PathBuf],
    allowed_paths: &[&Path],
    context: &str,
) -> Result<(), SandboxError> {
    for deny in deny_paths {
        let raw = deny.to_string_lossy();
        if raw.trim().is_empty()
            || raw.contains('\0')
            || deny.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(SandboxError::InvalidPolicy(format!(
                "{context}: deny_paths contains empty, NUL, or `..` traversal path"
            )));
        }
        for allowed in allowed_paths {
            if paths_overlap(allowed, deny) {
                return Err(SandboxError::InvalidPolicy(format!(
                    "{context}: deny_path `{}` overlaps allowed path `{}` and cannot be subtracted safely",
                    deny.display(),
                    allowed.display()
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env_policy::build_filtered_env;

    #[test]
    fn rejects_traversal_in_deny_paths_and_strips_unsafe_ambient_vars() {
        let allowed = vec![Path::new("/workspace")];
        assert!(
            check_deny_paths_against_allowed(
                &[PathBuf::from("/workspace/../etc/shadow")],
                &allowed,
                "test"
            )
            .is_err()
        );
        let spec = OsContainmentSpec {
            session_id: "s1".into(),
            agent_name: "agent".into(),
            mode: ContainmentMode::WorkspaceContained,
            workdir: None,
            writable_paths: Vec::new(),
            read_only_paths: Vec::new(),
            deny_paths: Vec::new(),
            extra_allow_env: Vec::new(),
            strip_secret_env: true,
            extra_env: vec![("HTTPS_PROXY".into(), "http://127.0.0.1:8080".into())],
            memory_limit_bytes: 0,
            active_process_limit: 0,
            privilege: PrivilegePolicy::DropAll,
            linux_namespace: LinuxNamespaceMode::Direct,
            cgroup_dir: None,
            seccomp_denied_syscalls: Vec::new(),
            max_seccomp_rules: 64,
            unshare_network: true,
            macos_seatbelt_sbpl: None,
            windows_sandbox_sid: None,
            windows_token: WindowsTokenMode::Restricted,
        };
        let inherited = vec![
            ("NO_PROXY".into(), "*".into()),
            ("all_proxy".into(), "socks5://evil:1080".into()),
            ("LD_PRELOAD".into(), "/tmp/pwn.so".into()),
            ("BASH_ENV".into(), "/tmp/rc".into()),
            ("PATH".into(), "/usr/bin".into()),
        ];
        let (env_out, stripped) = build_filtered_env(&spec, &inherited);
        assert!(stripped.iter().any(|k| k == "NO_PROXY"));
        assert!(stripped.iter().any(|k| k == "all_proxy"));
        assert!(stripped.iter().any(|k| k == "LD_PRELOAD"));
        assert!(stripped.iter().any(|k| k == "BASH_ENV"));
        assert!(
            env_out
                .iter()
                .any(|(k, v)| k == "HTTPS_PROXY" && v == "http://127.0.0.1:8080")
        );
        assert!(env_out.iter().any(|(k, _)| k == "PATH"));
    }
}
