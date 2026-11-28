// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::{ContainmentMode, SandboxError, SandboxReport};

const EMBEDDED_LOCATORS_YAML: &str =
    include_str!("../../../packs/credential-locator/lists/locators.yaml");
const EMBEDDED_CATALOGUE_YAML: &str = include_str!("../../../packs/catalogue/catalogue.yaml");
const EMBEDDED_LIMITS_TOML: &str = include_str!("../../../contracts/limits.toml");
const UNSAFE_AMBIENT_CONTAINMENT_ENV: &[&str] = &[
    "NO_PROXY",
    "ALL_PROXY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "BASH_ENV",
    "ZDOTDIR",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "ENV",
];

static DEFAULT_ENV_POLICY: LazyLock<SensitiveEnvPolicy> = LazyLock::new(|| {
    SensitiveEnvPolicy::from_pack_manifests(EMBEDDED_LOCATORS_YAML, EMBEDDED_CATALOGUE_YAML)
});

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

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SensitiveEnvPolicy {
    pub exact_keys: Vec<String>,
    pub contains_tokens: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinuxExecutionOptions {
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

pub fn default_sensitive_env_policy() -> &'static SensitiveEnvPolicy {
    &DEFAULT_ENV_POLICY
}

pub(crate) fn embedded_limit_u64(section: &str, key: &str) -> Option<u64> {
    let mut in_section = false;
    let want_header = format!("[{section}]");
    for raw in EMBEDDED_LIMITS_TOML.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line == want_header;
            continue;
        }
        if in_section
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == key
            && let Ok(parsed) = v.trim().parse::<u64>()
        {
            return Some(parsed);
        }
    }
    None
}

fn pack_manifest_max_bytes() -> u64 {
    embedded_limit_u64("endpoint.linux_sensor", "catalogue_file_max_bytes")
        .unwrap_or(1_048_576)
        .max(64 * 1024)
}

impl SensitiveEnvPolicy {
    pub fn from_pack_manifests(locators_yaml: &str, catalogue_yaml: &str) -> Self {
        let mut exact = BTreeSet::new();
        let mut contains = BTreeSet::new();

        extract_tokens_from_locators_yaml(locators_yaml, &mut exact, &mut contains);
        extract_env_markers_from_catalogue_yaml(catalogue_yaml, &contains, &mut exact);

        Self {
            exact_keys: exact.into_iter().collect(),
            contains_tokens: contains.into_iter().collect(),
        }
    }

    pub fn from_packs_dir(packs_dir: &Path) -> Result<Self, SandboxError> {
        let locators_path = packs_dir.join("credential-locator/lists/locators.yaml");
        let catalogue_path = packs_dir.join("catalogue/catalogue.yaml");
        let max_bytes = pack_manifest_max_bytes();
        let locators_yaml =
            read_bounded_pack_utf8(&locators_path, max_bytes, false)?.unwrap_or_default();
        let catalogue_yaml =
            read_bounded_pack_utf8(&catalogue_path, max_bytes, true)?.unwrap_or_default();
        Ok(Self::from_pack_manifests(&locators_yaml, &catalogue_yaml))
    }

    pub fn matches(&self, key: &str) -> bool {
        let upper = key.trim().to_ascii_uppercase();
        if upper.is_empty() {
            return false;
        }
        if self.exact_keys.contains(&upper) {
            return true;
        }
        self.contains_tokens
            .iter()
            .any(|needle| upper.contains(needle))
    }
}

fn read_bounded_pack_utf8(
    path: &Path,
    max_bytes: u64,
    allow_missing: bool,
) -> Result<Option<String>, SandboxError> {
    use std::io::{ErrorKind, Read};
    #[cfg(not(unix))]
    {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "pack `{}` must be a regular non-symlink file",
                        path.display()
                    )));
                }
            }
            Err(err) if allow_missing && err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "stat pack `{}`: {err}",
                    path.display()
                )));
            }
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match opts.open(path) {
        Ok(file) => file,
        Err(err) if allow_missing && err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(SandboxError::InvalidPolicy(format!(
                "open pack `{}`: {err}",
                path.display()
            )));
        }
    };
    let opened_meta = file.metadata().map_err(|err| {
        SandboxError::InvalidPolicy(format!("stat opened pack `{}`: {err}", path.display()))
    })?;
    if opened_meta.file_type().is_symlink() || !opened_meta.is_file() {
        return Err(SandboxError::InvalidPolicy(format!(
            "pack `{}` changed to non-regular file",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| {
            SandboxError::InvalidPolicy(format!("read pack `{}`: {err}", path.display()))
        })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(SandboxError::InvalidPolicy(format!(
            "pack `{}` exceeds {max_bytes} byte cap",
            path.display()
        )));
    }
    String::from_utf8(bytes).map(Some).map_err(|err| {
        SandboxError::InvalidPolicy(format!("decode UTF-8 pack `{}`: {err}", path.display()))
    })
}

fn extract_tokens_from_locators_yaml(
    yaml: &str,
    exact_out: &mut BTreeSet<String>,
    contains_out: &mut BTreeSet<String>,
) {
    for raw_line in yaml.lines() {
        let trimmed = raw_line.trim();
        if let Some(pack_id) = trimmed.strip_prefix("pack_id:") {
            for part in pack_id.split(['.', '-', '_', ':', ' ']) {
                let up = part.trim().to_ascii_uppercase();
                if up.len() >= 8 && up.bytes().all(|b| b.is_ascii_uppercase()) {
                    contains_out.insert(format!("_{up}"));
                }
            }
            continue;
        }
        let Some(rhs) = trimmed.strip_prefix("content_regex:") else {
            continue;
        };
        if rhs.contains("PRIVATE KEY") {
            contains_out.insert("_PRIVATE_KEY".into());
        }
        for seg in rhs.split(['|', '(', ')', ':', '"', '\'', '\\', '[', ']', '=', ' ']) {
            let cleaned = seg.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
            if cleaned.len() < 4 {
                continue;
            }
            let upper = cleaned.to_ascii_uppercase();
            if upper.contains('_') && upper.ends_with("_ID") {
                if upper.contains("ACCESS_KEY") {
                    contains_out.insert("_ACCESS_KEY".into());
                }
                exact_out.insert(upper);
                continue;
            }
            if upper.contains('_') && upper.len() >= 7 && upper.starts_with("API_") {
                contains_out.insert(format!("_{upper}"));
                continue;
            }
            if upper == "TOKEN" || upper == "SECRET" || upper == "PASSWORD" || upper == "API_KEY" {
                contains_out.insert(format!("_{upper}"));
            }
        }
    }
}

fn extract_env_markers_from_catalogue_yaml(
    yaml: &str,
    contains_tokens: &BTreeSet<String>,
    exact_out: &mut BTreeSet<String>,
) {
    for raw_line in yaml.lines() {
        let trimmed = raw_line.trim();
        let Some(rest) = trimmed.strip_prefix("env_markers:") else {
            continue;
        };
        let inner = rest.trim().trim_start_matches('[').trim_end_matches(']');
        for item in inner.split(',') {
            let key = item.trim().trim_matches(['"', '\'']).to_ascii_uppercase();
            if key.is_empty() {
                continue;
            }
            let matches_secret_noun = contains_tokens.iter().any(|tok| key.contains(tok));
            if matches_secret_noun || key.ends_with("_KEY") {
                exact_out.insert(key);
            }
        }
    }
}

pub fn parse_proxy_port_from_env(extra_env: &[(String, String)]) -> Option<u16> {
    for env_key in ["GRDR_PROXY_URL", "HTTPS_PROXY", "HTTP_PROXY"] {
        if let Some((_, val)) = extra_env
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(env_key))
        {
            let trimmed = val.trim();
            let without_scheme = trimmed
                .strip_prefix("http://")
                .or_else(|| trimmed.strip_prefix("https://"))
                .unwrap_or(trimmed);
            let host_port = without_scheme.split('/').next().unwrap_or(without_scheme);
            if let Some((_, port_str)) = host_port.rsplit_once(':')
                && let Ok(port) = port_str.parse::<u16>()
                && port > 0
            {
                return Some(port);
            }
        }
    }
    None
}

pub fn build_filtered_env(
    spec: &OsContainmentSpec,
    inherited_env: &[(String, String)],
) -> (Vec<(String, String)>, Vec<String>) {
    build_filtered_env_with_policy(spec, inherited_env, default_sensitive_env_policy())
}

fn is_unsafe_ambient_var(key: &str) -> bool {
    UNSAFE_AMBIENT_CONTAINMENT_ENV
        .iter()
        .any(|blocked| blocked.eq_ignore_ascii_case(key.trim()))
}

pub fn build_filtered_env_with_policy(
    spec: &OsContainmentSpec,
    inherited_env: &[(String, String)],
    env_policy: &SensitiveEnvPolicy,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut env_out: Vec<(String, String)> = Vec::new();
    let mut stripped_env_vars: Vec<String> = Vec::new();

    if spec.mode != ContainmentMode::ObserveOnly && spec.strip_secret_env {
        for (key, val) in inherited_env {
            let explicitly_allowed = spec
                .extra_allow_env
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(key));
            if is_unsafe_ambient_var(key) || (env_policy.matches(key) && !explicitly_allowed) {
                stripped_env_vars.push(key.clone());
            } else {
                env_out.push((key.clone(), val.clone()));
            }
        }
        stripped_env_vars.sort();
    } else if spec.mode != ContainmentMode::ObserveOnly {
        for (key, val) in inherited_env {
            if is_unsafe_ambient_var(key) {
                stripped_env_vars.push(key.clone());
            } else {
                env_out.push((key.clone(), val.clone()));
            }
        }
        stripped_env_vars.sort();
    } else {
        env_out.extend(inherited_env.iter().cloned());
    }

    upsert_env(&mut env_out, "GRDR_SESSION_ID", &spec.session_id);
    upsert_env(&mut env_out, "GRDR_AGENT_NAME", &spec.agent_name);
    if spec.mode != ContainmentMode::ObserveOnly {
        upsert_env(&mut env_out, "GRDR_CONTAINED", "1");
    }
    for (k, v) in &spec.extra_env {
        upsert_env(&mut env_out, k, v);
    }

    (env_out, stripped_env_vars)
}

fn upsert_env(env: &mut Vec<(String, String)>, key: &str, value: &str) {
    for (k, v) in env.iter_mut() {
        if k.eq_ignore_ascii_case(key) {
            *v = value.to_string();
            return;
        }
    }
    env.push((key.to_string(), value.to_string()));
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
