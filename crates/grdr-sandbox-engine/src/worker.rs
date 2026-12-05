// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

//! The containment specs of the workers Guardrails starts itself. The
//! engine gets a workspace launch: read-write on its data directory only, read and execute on
//! its install directory, no TCP, and the default seccomp denylist. A wrapped MCP server keeps
//! its file and network access but runs without privilege gain and under the same denylist.

use std::path::PathBuf;

use crate::policy::{LinuxNamespaceMode, OsContainmentSpec, PrivilegePolicy, WindowsTokenMode};
use crate::seccomp_catalogue::SeccompCatalogue;
use crate::{ContainmentMode, SandboxError, limits};

/// Environment variables a worker keeps although the sensitive-variable policy would strip them.
const ENGINE_KEPT_ENV: &[&str] = &["RUST_LOG"];

/// The spec of `grdr-engine`, writing only to `data_dir` and running programs from
/// `install_dirs` (its own directory and the directory of any helper it starts).
pub fn engine_worker_spec(
    data_dir: PathBuf,
    install_dirs: Vec<PathBuf>,
) -> Result<OsContainmentSpec, SandboxError> {
    Ok(OsContainmentSpec {
        session_id: "daemon-engine".into(),
        agent_name: "grdr-daemon".into(),
        mode: ContainmentMode::WorkspaceContained,
        workdir: Some(data_dir),
        writable_paths: Vec::new(),
        read_only_paths: install_dirs,
        deny_paths: Vec::new(),
        extra_allow_env: ENGINE_KEPT_ENV.iter().map(|s| (*s).to_string()).collect(),
        strip_secret_env: true,
        extra_env: Vec::new(),
        memory_limit_bytes: 0,
        active_process_limit: 0,
        privilege: PrivilegePolicy::DropAll,
        linux_namespace: LinuxNamespaceMode::Direct,
        cgroup_dir: None,
        seccomp_denied_syscalls: default_denylist()?,
        max_seccomp_rules: limits::seccomp_denied_rules_max(),
        unshare_network: true,
        macos_seatbelt_sbpl: None,
        windows_sandbox_sid: None,
        windows_token: WindowsTokenMode::Restricted,
    })
}

/// The spec of an MCP server `grdr-mcp` wraps over stdio for `agent_name` in `session_id`.
pub fn mcp_server_spec(
    session_id: &str,
    agent_name: &str,
) -> Result<OsContainmentSpec, SandboxError> {
    Ok(OsContainmentSpec {
        session_id: session_id.into(),
        agent_name: agent_name.into(),
        mode: ContainmentMode::SanitizedEnv,
        workdir: None,
        writable_paths: Vec::new(),
        read_only_paths: Vec::new(),
        deny_paths: Vec::new(),
        extra_allow_env: Vec::new(),
        strip_secret_env: true,
        extra_env: Vec::new(),
        memory_limit_bytes: 0,
        active_process_limit: 0,
        privilege: PrivilegePolicy::DropAll,
        linux_namespace: LinuxNamespaceMode::Direct,
        cgroup_dir: None,
        seccomp_denied_syscalls: default_denylist()?,
        max_seccomp_rules: limits::seccomp_denied_rules_max(),
        unshare_network: false,
        macos_seatbelt_sbpl: None,
        windows_sandbox_sid: None,
        windows_token: WindowsTokenMode::Restricted,
    })
}

/// The syscalls `packs/lists/seccomp-syscalls.yaml` denies by default. A list that cannot be
/// read is an error, never an empty denylist.
fn default_denylist() -> Result<Vec<String>, SandboxError> {
    let denied: Vec<String> = SeccompCatalogue::embedded()?
        .default_denied()
        .map(str::to_string)
        .collect();
    if denied.is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "the seccomp syscall list denies nothing by default".into(),
        ));
    }
    Ok(denied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux_seccomp::{SeccompTargetArch, build_seccomp_denylist_bpf};

    #[test]
    fn worker_specs_carry_the_pack_denylist_within_the_rule_limit() {
        let engine = engine_worker_spec(
            std::env::temp_dir(),
            vec![PathBuf::from("/opt/guardrails/bin")],
        )
        .unwrap();
        assert_eq!(engine.mode, ContainmentMode::WorkspaceContained);
        assert!(engine.unshare_network);
        assert!(engine.writable_paths.is_empty());
        assert!(engine.seccomp_denied_syscalls.iter().any(|s| s == "ptrace"));
        assert!(
            engine
                .seccomp_denied_syscalls
                .iter()
                .any(|s| s == "open_tree")
        );
        assert!(engine.max_seccomp_rules >= engine.seccomp_denied_syscalls.len());
        for arch in [SeccompTargetArch::X86_64, SeccompTargetArch::Aarch64] {
            assert!(
                build_seccomp_denylist_bpf(
                    &engine.seccomp_denied_syscalls,
                    arch,
                    engine.max_seccomp_rules
                )
                .is_ok()
            );
        }

        let mcp = mcp_server_spec("sess-1", "claude-code").unwrap();
        assert_eq!(mcp.mode, ContainmentMode::SanitizedEnv);
        assert!(!mcp.unshare_network);
        assert_eq!(mcp.seccomp_denied_syscalls, engine.seccomp_denied_syscalls);
    }
}
