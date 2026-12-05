// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

//! The macOS launcher. A Seatbelt profile is applied by the system helper `/usr/bin/sandbox-exec`,
//! a single-threaded program that enters the profile and then execs the target, so no Seatbelt
//! call runs in a forked child of a multithreaded caller such as a Tokio runtime. The profile
//! reaches the helper as a private file (`-f`), never on the command line.

#[cfg(target_os = "macos")]
use std::os::unix::fs::DirBuilderExt;
#[cfg(target_os = "macos")]
use std::path::Path;
use std::process::Command;

#[cfg(target_os = "macos")]
use grdr_model::AssuranceLevel;

#[cfg(target_os = "macos")]
use crate::SandboxReport;
#[cfg(target_os = "macos")]
use crate::env_policy::build_filtered_env;
use crate::macos_profile_file::SeatbeltProfileFile;
use crate::policy::{EnforcedMechanism, OsContainmentSpec, SandboxExecutionReport};
use crate::{ContainmentMode, SandboxError};

/// The system Seatbelt helper, named by absolute path so `PATH` cannot substitute another program.
pub const SEATBELT_EXEC_HELPER: &str = "/usr/bin/sandbox-exec";

const FORBIDDEN_BROAD_WRITE_PATHS: &[&str] = &[
    "/",
    "/tmp",
    "/private",
    "/private/tmp",
    "/var",
    "/private/var",
    "/var/tmp",
    "/private/var/tmp",
    "/Users",
    "/etc",
    "/private/etc",
    "/System",
    "/Library",
    "/bin",
    "/sbin",
    "/usr",
    "/dev",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacOsSandboxBackend {
    SeatbeltExecHelper,
    EnvWorkdirOnly,
}

/// A macOS launch command, and the profile file that must outlive the process it starts.
#[derive(Debug)]
pub struct SeatbeltCommand {
    pub command: Command,
    pub mechanisms: Vec<EnforcedMechanism>,
    pub warnings: Vec<String>,
    pub profile_file: Option<SeatbeltProfileFile>,
}

/// Checks the profile of a workspace launch: `deny default`, and no broad write grant.
pub fn validate_sbpl_profile(sbpl: &str) -> Result<(), SandboxError> {
    let forms = parse_sbpl_forms(sbpl)?;
    if forms.first().map(String::as_str) != Some("version 1")
        || !forms.iter().any(|form| form == "deny default")
    {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt SBPL profile must declare top-level `(version 1)` and `(deny default)`"
                .into(),
        ));
    }
    if forms.iter().any(|form| form == "allow default") {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt SBPL profile cannot declare top-level `(allow default)`".into(),
        ));
    }
    for form in &forms {
        if contains_forbidden_broad_write(form) {
            return Err(SandboxError::InvalidPolicy(
                "Seatbelt SBPL profile cannot grant broad or unscoped file-write* rules".into(),
            ));
        }
    }
    Ok(())
}

/// Checks the profile of a launch that keeps its file and network access: `(allow default)`
/// followed only by denials.
pub fn validate_deny_only_sbpl_profile(sbpl: &str) -> Result<(), SandboxError> {
    let forms = parse_sbpl_forms(sbpl)?;
    let mut rest = forms.iter().map(String::as_str);
    if rest.next() != Some("version 1")
        || rest.next() != Some("allow default")
        || rest.any(|form| !form.starts_with("deny "))
    {
        return Err(SandboxError::InvalidPolicy(
            "a deny-only Seatbelt profile is `(version 1)`, `(allow default)`, then denials only"
                .into(),
        ));
    }
    Ok(())
}

/// Whether `sbpl` denies all network operations and grants none back.
pub fn sbpl_denies_network(sbpl: &str) -> bool {
    parse_sbpl_forms(sbpl).is_ok_and(|forms| {
        forms.iter().any(|form| form == "deny network*")
            && !forms
                .iter()
                .any(|form| form.starts_with("allow network") || form == "allow default")
    })
}

/// The top-level forms of `sbpl`, comments dropped and whitespace collapsed.
fn parse_sbpl_forms(sbpl: &str) -> Result<Vec<String>, SandboxError> {
    let trimmed = sbpl.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b == 0) {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt SBPL profile cannot be empty or contain NUL".into(),
        ));
    }
    let mut forms: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut depth: i32 = 0;
    let mut in_string = false;
    let mut in_comment = false;
    let mut escaped = false;

    for ch in trimmed.chars() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
                if depth > 0 {
                    cur.push(' ');
                }
            }
            continue;
        }
        if escaped {
            escaped = false;
            if depth > 0 {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '\\' if in_string => {
                escaped = true;
                if depth > 0 {
                    cur.push(ch);
                }
            }
            '"' => {
                in_string = !in_string;
                if depth > 0 {
                    cur.push(ch);
                }
            }
            ';' if !in_string => in_comment = true,
            '(' if !in_string => {
                depth = depth.saturating_add(1);
                if depth == 1 {
                    cur.clear();
                } else {
                    cur.push('(');
                }
            }
            ')' if !in_string => {
                depth = depth.saturating_sub(1);
                if depth < 0 {
                    return Err(SandboxError::InvalidPolicy(
                        "Seatbelt SBPL profile has unmatched `)`".into(),
                    ));
                }
                if depth == 0 {
                    forms.push(cur.split_whitespace().collect::<Vec<_>>().join(" "));
                    cur.clear();
                } else {
                    cur.push(')');
                }
            }
            c if depth > 0 => cur.push(c),
            _ => {}
        }
    }
    if in_string || depth != 0 {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt SBPL profile has unbalanced strings or parentheses".into(),
        ));
    }
    Ok(forms)
}

/// A workspace launch needs a `deny default` profile; a sanitized-environment launch takes a
/// deny-only one.
pub fn select_macos_sandbox_backend(spec: &OsContainmentSpec) -> MacOsSandboxBackend {
    if spec.mode != ContainmentMode::ObserveOnly && spec.macos_seatbelt_sbpl.is_some() {
        MacOsSandboxBackend::SeatbeltExecHelper
    } else {
        MacOsSandboxBackend::EnvWorkdirOnly
    }
}

pub fn build_macos_seatbelt_command(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    env_pairs: &[(String, String)],
) -> Result<SeatbeltCommand, SandboxError> {
    if program.trim().is_empty() || program.contains('\0') {
        return Err(SandboxError::EmptyProgram);
    }
    let mut mechanisms = vec![EnforcedMechanism::EnvSanitized];
    let mut warnings = Vec::new();
    let mut profile_file = None;
    let mut cmd = match (
        select_macos_sandbox_backend(spec),
        spec.macos_seatbelt_sbpl.as_deref(),
    ) {
        (MacOsSandboxBackend::SeatbeltExecHelper, Some(sbpl)) => {
            if spec.mode == ContainmentMode::WorkspaceContained {
                validate_sbpl_profile(sbpl)?;
            } else {
                validate_deny_only_sbpl_profile(sbpl)?;
            }
            let file = SeatbeltProfileFile::write(sbpl)?;
            mechanisms.push(EnforcedMechanism::MacOsSeatbelt);
            let mut helper = Command::new(SEATBELT_EXEC_HELPER);
            helper.arg("-f").arg(file.path()).arg("--").arg(program);
            profile_file = Some(file);
            helper
        }
        _ => {
            if spec.mode == ContainmentMode::WorkspaceContained {
                warnings.push(
                    "macOS Seatbelt SBPL profile absent; running env/workdir isolation".into(),
                );
            }
            Command::new(program)
        }
    };
    cmd.args(args);

    if let Some(dir) = &spec.workdir {
        cmd.current_dir(dir);
        mechanisms.push(EnforcedMechanism::WorkdirScoped);
    }
    cmd.env_clear();
    for (k, v) in env_pairs {
        cmd.env(k, v);
    }
    Ok(SeatbeltCommand {
        command: cmd,
        mechanisms,
        warnings,
        profile_file,
    })
}

#[cfg(target_os = "macos")]
pub fn execute_macos(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    inherited_env: &[(String, String)],
) -> Result<SandboxExecutionReport, SandboxError> {
    let (env_pairs, stripped_env_vars) = build_filtered_env(spec, inherited_env);
    if spec.mode == ContainmentMode::WorkspaceContained && spec.macos_seatbelt_sbpl.is_some() {
        ensure_scoped_tmpdir_from_env(&env_pairs)?;
    }
    let SeatbeltCommand {
        command: mut cmd,
        mechanisms: enforced_mechanisms,
        warnings,
        profile_file,
    } = build_macos_seatbelt_command(program, args, spec, &env_pairs)?;
    let status = cmd
        .status()
        .map_err(|err| SandboxError::ProcessLaunch(err.to_string()))?;
    drop(profile_file);
    let exit_code = status.code().unwrap_or(1);
    let seatbelt = enforced_mechanisms.contains(&EnforcedMechanism::MacOsSeatbelt);
    let effective_assurance = match spec.mode {
        ContainmentMode::WorkspaceContained if seatbelt => AssuranceLevel::Al3Contained,
        ContainmentMode::ObserveOnly => AssuranceLevel::Al1Observed,
        ContainmentMode::WorkspaceContained | ContainmentMode::SanitizedEnv => {
            AssuranceLevel::Al2Guided
        }
    };
    let workdir = spec.workdir.as_ref().map(|d| d.display().to_string());
    Ok(SandboxExecutionReport {
        exit_code,
        success: status.success(),
        sandbox_report: SandboxReport {
            mode: spec.mode,
            effective_assurance,
            stripped_env_vars,
            workdir,
            partial_reason: match (effective_assurance, seatbelt) {
                (AssuranceLevel::Al3Contained, _) => None,
                (_, true) => Some("deny-only Seatbelt profile without a filesystem ruleset".into()),
                (_, false) => Some("macOS launch without active Seatbelt profile".into()),
            },
        },
        enforced_mechanisms,
        warnings,
    })
}

#[cfg(not(target_os = "macos"))]
pub fn execute_macos(
    _program: &str,
    _args: &[String],
    _spec: &OsContainmentSpec,
    _inherited_env: &[(String, String)],
) -> Result<SandboxExecutionReport, SandboxError> {
    Err(SandboxError::ContainmentSetup(
        "macOS Seatbelt execution attempted on non-macOS host".into(),
    ))
}

#[cfg(target_os = "macos")]
fn ensure_scoped_tmpdir_from_env(env_pairs: &[(String, String)]) -> Result<(), SandboxError> {
    let Some((_, tmpdir)) = env_pairs.iter().find(|(k, _)| k == "TMPDIR") else {
        return Ok(());
    };
    let trimmed = tmpdir.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || !trimmed.starts_with('/')
        || trimmed.split('/').any(|seg| seg == "..")
    {
        return Err(SandboxError::InvalidPolicy(
            "TMPDIR must be an absolute canonical scoped path".into(),
        ));
    }
    let target = Path::new(trimmed);
    for anc in target.ancestors() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(anc)
            && meta.file_type().is_symlink()
        {
            return Err(SandboxError::ContainmentSetup(format!(
                "refusing symlink component `{}` in macOS TMPDIR",
                anc.display()
            )));
        }
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(target).map_err(|err| {
        SandboxError::ContainmentSetup(format!(
            "failed creating scoped macOS TMPDIR `{}`: {err}",
            target.display()
        ))
    })
}

fn contains_forbidden_broad_write(normalized_form: &str) -> bool {
    let Some(rest) = normalized_form.strip_prefix("allow ") else {
        return false;
    };
    let rest_trim = rest.trim_start();
    let (top_ops, first_paren_idx) = extract_top_level_ops(rest_trim);
    let has_write_op = top_ops
        .iter()
        .any(|op| *op == "file*" || op.starts_with("file-write"));
    if !has_write_op {
        return false;
    }

    let Some(tail_start) = first_paren_idx else {
        return true;
    };
    let Some((_, raw_tail)) = rest_trim.split_at_checked(tail_start) else {
        return true;
    };
    let tail = raw_tail.trim_start();
    if tail.contains("regex ") || tail.contains("regex\"") || tail.contains("path-regex") {
        return true;
    }

    let literals = extract_quoted_literals(tail);
    if literals.is_empty() {
        return true;
    }
    for lit in literals {
        if lit.split('/').any(|seg| seg == ".." || seg == ".") {
            return true;
        }
        let norm = if lit == "/" {
            lit.as_str()
        } else {
            lit.trim_end_matches('/')
        };
        if FORBIDDEN_BROAD_WRITE_PATHS.contains(&norm) {
            return true;
        }
    }
    false
}

fn extract_top_level_ops(rest_trim: &str) -> (Vec<&str>, Option<usize>) {
    let mut ops = Vec::new();
    let mut depth: i32 = 0;
    let mut in_str = false;
    let mut escaped = false;
    let mut first_paren = None;
    let mut tok_start: Option<usize> = None;

    for (idx, ch) in rest_trim.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_str {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_str = !in_str;
            continue;
        }
        if in_str {
            continue;
        }
        if ch == '(' {
            if let Some(start) = tok_start.take()
                && let Some(op) = rest_trim.get(start..idx)
            {
                ops.push(op);
            }
            if first_paren.is_none() {
                first_paren = Some(idx);
            }
            depth = depth.saturating_add(1);
        } else if ch == ')' {
            depth = depth.saturating_sub(1);
        } else if depth == 0 {
            if ch.is_whitespace() {
                if let Some(start) = tok_start.take()
                    && let Some(op) = rest_trim.get(start..idx)
                {
                    ops.push(op);
                }
            } else if tok_start.is_none() {
                tok_start = Some(idx);
            }
        }
    }
    if let Some(start) = tok_start
        && let Some(op) = rest_trim.get(start..)
    {
        ops.push(op);
    }
    (ops, first_paren)
}

fn extract_quoted_literals(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_str = false;
    let mut escaped = false;
    let mut cur = String::new();
    for ch in input.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_str => escaped = true,
            '"' => {
                if in_str {
                    out.push(std::mem::take(&mut cur));
                }
                in_str = !in_str;
            }
            c if in_str => cur.push(c),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{LinuxNamespaceMode, PrivilegePolicy, WindowsTokenMode};

    fn workspace_spec(sbpl: &str) -> OsContainmentSpec {
        OsContainmentSpec {
            session_id: "sess-mac".into(),
            agent_name: "agent".into(),
            mode: ContainmentMode::WorkspaceContained,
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
            seccomp_denied_syscalls: Vec::new(),
            max_seccomp_rules: 64,
            unshare_network: false,
            macos_seatbelt_sbpl: Some(sbpl.into()),
            windows_sandbox_sid: None,
            windows_token: WindowsTokenMode::Restricted,
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn profile_rejected_by_the_kernel_never_runs_the_program() {
        let marker =
            std::env::temp_dir().join(format!("grdr-seatbelt-marker-{}", std::process::id()));
        let rejected = "(version 1)\n(deny default)\n(allow process-exec*)\n(allow file-read*)\n(allow network-outbound (remote ip \"127.0.0.1:18080\"))";
        assert!(validate_sbpl_profile(rejected).is_ok());

        let outcome = execute_macos(
            "/usr/bin/touch",
            &[marker.display().to_string()],
            &workspace_spec(rejected),
            &[("PATH".into(), "/usr/bin:/bin".into())],
        );

        assert!(outcome.is_ok_and(|report| !report.success));
        assert!(!marker.exists(), "program ran without containment");
    }

    #[test]
    fn validates_sbpl_and_launches_through_the_seatbelt_helper() {
        let valid = "(version 1)\n(deny default)\n(allow process-exec*)\n(allow file-write* (literal \"/dev/null\"))\n(allow file-write* (subpath \"/private/var/tmp/grdr-sessions/s1/tmp\"))";
        assert!(validate_sbpl_profile(valid).is_ok());
        assert!(validate_sbpl_profile("(version 1)").is_err());
        assert!(validate_sbpl_profile("(version 1)\n(deny default").is_err());
        assert!(validate_sbpl_profile("(version 1)\n; (deny default)\n(allow default)").is_err());
        assert!(validate_sbpl_profile("(version 1)\n(deny default)\n(allow default)").is_err());
        assert!(
            validate_sbpl_profile("(version 1)\n(allow process* (literal \"(deny default)\"))")
                .is_err()
        );
        for bad in [
            "(version 1)\n(deny default)\n(allow file-write*)",
            "(version 1)\n(deny default)\n(allow file*)",
            "(version 1)\n(deny default)\n(allow file* (subpath \"/tmp/\"))",
            "(version 1)\n(deny default)\n(allow file-write-data (subpath \"/private/tmp\"))",
            "(version 1)\n(deny default)\n(allow file-write* (subpath \"/tmp\"))",
            "(version 1)\n(deny default)\n(allow file-write* (subpath \"/Users\"))",
            "(version 1)\n(deny default)\n(allow file-write* (subpath \"/var/tmp/\"))",
            "(version 1)\n(deny default)\n(allow file-write* (regex \"^/tmp\"))",
            "(version 1)\n(deny default)\n(allow file-write*(subpath \"/tmp\"))",
            "(version 1)\n(deny default)\n(allow file-read* file-write* (subpath \"/tmp\"))",
            "(version 1)\n(deny default)\n(allow file-read-data file-write-data (subpath \"/Users\"))",
            "(version 1)\n(deny default)\n(allow file-read* (subpath \"/usr\") file-write*)",
        ] {
            assert!(
                validate_sbpl_profile(bad).is_err(),
                "expected rejection for `{bad}`"
            );
        }

        let spec = workspace_spec(valid);
        assert_eq!(
            select_macos_sandbox_backend(&spec),
            MacOsSandboxBackend::SeatbeltExecHelper
        );
        let env = vec![("PATH".into(), "/usr/bin:/bin".into())];
        let built = build_macos_seatbelt_command("/bin/echo", &["ok".into()], &spec, &env)
            .expect("command builds cleanly");
        assert!(built.mechanisms.contains(&EnforcedMechanism::MacOsSeatbelt));
        assert!(built.warnings.is_empty());
        assert_eq!(built.command.get_program(), SEATBELT_EXEC_HELPER);
        let argv: Vec<String> = built
            .command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        let file = built.profile_file.as_ref().expect("profile file");
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), valid);
        assert_eq!(
            argv,
            vec![
                "-f".to_string(),
                file.path().display().to_string(),
                "--".into(),
                "/bin/echo".into(),
                "ok".into()
            ]
        );
        assert!(!argv.iter().any(|arg| arg.contains("deny default")));

        let mut observe = workspace_spec(valid);
        observe.mode = ContainmentMode::ObserveOnly;
        let plain = build_macos_seatbelt_command("/bin/echo", &[], &observe, &env).unwrap();
        assert_eq!(plain.command.get_program(), "/bin/echo");
        assert!(!plain.mechanisms.contains(&EnforcedMechanism::MacOsSeatbelt));
        assert!(plain.profile_file.is_none());
    }

    #[test]
    fn a_sanitized_launch_takes_a_deny_only_profile_and_network_denial_is_read_from_it() {
        let deny_only = "(version 1)\n(allow default)\n(deny file-read* file-write* (regex #\"^/Users/dev/\\.ssh/\"))";
        assert!(validate_deny_only_sbpl_profile(deny_only).is_ok());
        for bad in [
            "(version 1)\n(deny default)",
            "(version 1)\n(allow default)\n(allow file-write* (subpath \"/\"))",
            "(allow default)\n(version 1)",
        ] {
            assert!(validate_deny_only_sbpl_profile(bad).is_err(), "{bad}");
        }
        let mut spec = workspace_spec(deny_only);
        spec.mode = ContainmentMode::SanitizedEnv;
        assert_eq!(
            select_macos_sandbox_backend(&spec),
            MacOsSandboxBackend::SeatbeltExecHelper
        );
        let built = build_macos_seatbelt_command("/bin/echo", &[], &spec, &[]).unwrap();
        assert!(built.mechanisms.contains(&EnforcedMechanism::MacOsSeatbelt));
        spec.mode = ContainmentMode::WorkspaceContained;
        assert!(build_macos_seatbelt_command("/bin/echo", &[], &spec, &[]).is_err());

        assert!(sbpl_denies_network(
            "(version 1)\n(deny default)\n(deny network*)"
        ));
        assert!(!sbpl_denies_network("(version 1)\n(deny default)"));
        assert!(!sbpl_denies_network(
            "(version 1)\n(deny default)\n(deny network*)\n(allow network-outbound (remote unix-socket))"
        ));
        assert!(!sbpl_denies_network(deny_only));
    }
}
