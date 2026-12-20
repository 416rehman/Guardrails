// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Cross-OS containment strategy planning (`Delegate`, `WrapTools`, `WrapAgent`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use serde::{Deserialize, Serialize};

use grdr_model::{ActionClass, AssuranceLevel, AssuranceRecord, InstallProfile};
use grdr_sandbox_engine::{ContainmentMode, SandboxReport, SandboxSpec, prepare_contained_command};
use grdr_sensor_macos::SeatbeltLaunchPlan;
use grdr_sensor_windows::{
    LaunchRoute, SandboxPrincipalKind, ToolContainmentPlan, WfpPrincipalKey, WfpSublayerPlan,
    WindowsTier, compute_windows_assurance, plan_session_wfp_filters, plan_tool_containment,
    validate_sid_syntax,
};
use grdr_wire::limits::embedded_limits;

use crate::RunError;
pub use crate::linux_probe::LinuxContainmentPlan;
use crate::linux_probe::{
    AgentCataloguePolicy, LinuxPlanSpec, LinuxProbeSnapshot, build_linux_plan_with_snapshot,
    compute_linux_assurance_level,
};
use crate::planner_macos::{
    MacOsSuperviseConfig, MacOsSupervisorPlan, build_macos_plan, resolve_macos_delegate_strategy,
};
use crate::steering::{NetworkConfinement, SteeringReport, SteeringRoute, resolve_steering};
use crate::trust_bundle::TrustBundleGrant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentStrategy {
    Delegate,
    WrapTools,
    WrapAgent,
    RequestOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostOsKind {
    Windows,
    MacOs,
    Linux,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchRequestSpec {
    pub session_id: String,
    pub tool_call_id: Option<String>,
    pub agent_name: String,
    pub program: String,
    pub args: Vec<String>,
    pub workspace_root: String,
    pub protected_paths: Vec<String>,
    pub state_dirs: Vec<String>,
    pub strategy: ContainmentStrategy,
    pub agent_has_native_sandbox: bool,
    pub host_os: HostOsKind,
    pub profile: InstallProfile,
    pub proxy_port: u16,
    pub decide_socket_path: String,
    pub sandbox_sid: String,
    pub extra_allow_env: Vec<String>,
    #[serde(default)]
    pub macos_supervise: Option<MacOsSuperviseConfig>,
    /// The inspection certificate the proxy exported for this session, when it is inspected.
    #[serde(default)]
    pub trust_bundle: Option<TrustBundleGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "os", rename_all = "snake_case")]
pub enum PlatformContainmentPlan {
    Windows {
        containment: ToolContainmentPlan,
        wfp: Option<WfpSublayerPlan>,
        exec_assurance: AssuranceRecord,
        exec_level: AssuranceLevel,
    },
    MacOs {
        launch: SeatbeltLaunchPlan,
        #[serde(skip_serializing_if = "Option::is_none")]
        supervisor: Option<MacOsSupervisorPlan>,
        exec_assurance: AssuranceRecord,
        net_assurance: AssuranceRecord,
        exec_level: AssuranceLevel,
    },
    Linux {
        plan: LinuxContainmentPlan,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreparedLaunchPlan {
    pub strategy: ContainmentStrategy,
    pub sandbox_mode: ContainmentMode,
    pub runtime_enforced_level: AssuranceLevel,
    pub session_id: String,
    pub tool_call_id: Option<String>,
    pub sandbox_report: SandboxReport,
    pub platform: PlatformContainmentPlan,
    pub steering: SteeringReport,
    pub proxy_env: BTreeMap<String, String>,
}

impl HostOsKind {
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }
}

impl ContainmentStrategy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delegate => "delegate",
            Self::WrapTools => "wrap_tools",
            Self::WrapAgent => "wrap_agent",
            Self::RequestOnly => "request_only",
        }
    }

    #[must_use]
    pub const fn to_sandbox_mode(self) -> ContainmentMode {
        match self {
            Self::Delegate | Self::WrapTools | Self::WrapAgent => {
                ContainmentMode::WorkspaceContained
            }
            Self::RequestOnly => ContainmentMode::SanitizedEnv,
        }
    }
}

pub fn sandbox_default_limits() -> Result<(u64, u32, usize), RunError> {
    let lim = embedded_limits()
        .map_err(|e| RunError::InvalidPlan(format!("embedded limits unavailable: {e}")))?;
    Ok((
        lim.default_memory_limit_bytes,
        lim.default_cgroup_pids_max,
        lim.seccomp_denied_rules_max,
    ))
}

pub fn build_launch_plan(
    req: &LaunchRequestSpec,
    inherited_env: &BTreeMap<String, String>,
) -> Result<(Command, PreparedLaunchPlan), RunError> {
    build_launch_plan_with_linux_snapshot(req, inherited_env, None)
}

pub fn build_launch_plan_with_linux_snapshot(
    req: &LaunchRequestSpec,
    inherited_env: &BTreeMap<String, String>,
    linux_snapshot: Option<&LinuxProbeSnapshot>,
) -> Result<(Command, PreparedLaunchPlan), RunError> {
    validate_launch_request(req)?;

    let effective_strategy = resolve_effective_strategy(req)?;
    let mut allow_env = req.extra_allow_env.clone();
    for key in ["GRDR_SESSION_ID", "GRDR_RUN_STRATEGY", "GRDR_TOOL_CALL_ID"] {
        if !allow_env.iter().any(|existing| existing == key) {
            allow_env.push(key.to_owned());
        }
    }

    let spec = SandboxSpec {
        session_id: req.session_id.clone(),
        agent_name: req.agent_name.clone(),
        mode: effective_strategy.to_sandbox_mode(),
        workdir: (req.host_os == HostOsKind::current()).then(|| PathBuf::from(&req.workspace_root)),
        extra_allow_env: allow_env,
        strip_secret_env: true,
    };

    let env_pairs: Vec<(String, String)> = inherited_env
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let (mut cmd, sandbox_report) =
        prepare_contained_command(&req.program, &req.args, &spec, &env_pairs)
            .map_err(|e| RunError::InvalidPlan(e.to_string()))?;

    let mut proxy_env = BTreeMap::new();
    proxy_env.insert("GRDR_SESSION_ID".into(), req.session_id.clone());
    proxy_env.insert(
        "GRDR_RUN_STRATEGY".into(),
        effective_strategy.as_str().into(),
    );
    if let Some(call_id) = req.tool_call_id.as_deref() {
        proxy_env.insert("GRDR_TOOL_CALL_ID".into(), call_id.to_owned());
    }
    let platform = build_platform_plan(req, effective_strategy, &mut proxy_env, linux_snapshot)?;
    let route = SteeringRoute::select(
        NetworkConfinement::of(req.profile, effective_strategy, &platform),
        req.proxy_port,
    );
    let (steering_env, steering) = resolve_steering(route, req.proxy_port)?;
    proxy_env.extend(steering_env);
    if let Some(grant) = &req.trust_bundle {
        grant.check_readable_under(&platform)?;
        proxy_env.extend(grant.env.clone());
    }
    for (k, v) in &proxy_env {
        cmd.env(k, v);
    }
    let runtime_enforced_level = compute_runtime_enforced_level(req, effective_strategy, &platform);
    let plan = PreparedLaunchPlan {
        strategy: effective_strategy,
        sandbox_mode: effective_strategy.to_sandbox_mode(),
        runtime_enforced_level,
        session_id: req.session_id.clone(),
        tool_call_id: req.tool_call_id.clone(),
        sandbox_report,
        platform,
        steering,
        proxy_env,
    };
    Ok((cmd, plan))
}

fn validate_launch_request(req: &LaunchRequestSpec) -> Result<(), RunError> {
    if req.session_id.trim().is_empty() {
        return Err(RunError::InvalidPlan("session_id cannot be empty".into()));
    }
    if req.program.trim().is_empty() {
        return Err(RunError::InvalidPlan("program cannot be empty".into()));
    }
    let check_symlinks = req.host_os == HostOsKind::current();
    validate_path_entry(
        "workspace_root",
        &req.workspace_root,
        Some(req.host_os),
        check_symlinks,
    )?;
    for path in &req.protected_paths {
        validate_path_entry("protected_paths", path, Some(req.host_os), check_symlinks)?;
    }
    for dir in &req.state_dirs {
        validate_path_entry("state_dirs", dir, Some(req.host_os), check_symlinks)?;
    }
    validate_path_entry("decide_socket_path", &req.decide_socket_path, None, false)?;
    let sock_trimmed = req.decide_socket_path.trim();
    if sock_trimmed.starts_with("/tmp/") || sock_trimmed == "/tmp" {
        return Err(RunError::InvalidPlan(
            "decide_socket_path must not use shared /tmp directory".into(),
        ));
    }
    validate_sid_syntax(&req.sandbox_sid)
        .map_err(|e| RunError::InvalidPlan(format!("invalid sandbox_sid: {e}")))?;
    validate_trust_bundle(req, check_symlinks)?;
    if req.strategy == ContainmentStrategy::WrapTools
        && req
            .tool_call_id
            .as_deref()
            .is_none_or(|id| id.trim().is_empty())
    {
        return Err(RunError::InvalidPlan(
            "wrap_tools strategy requires a non-empty tool_call_id".into(),
        ));
    }
    if req.strategy != ContainmentStrategy::WrapTools && req.tool_call_id.is_some() {
        return Err(RunError::InvalidPlan(
            "tool_call_id is permitted only with wrap_tools strategy".into(),
        ));
    }
    Ok(())
}

fn validate_trust_bundle(req: &LaunchRequestSpec, check_symlinks: bool) -> Result<(), RunError> {
    let Some(grant) = &req.trust_bundle else {
        return Ok(());
    };
    grant.check_shape()?;
    validate_path_entry(
        "trust_bundle.path",
        &grant.path,
        Some(req.host_os),
        check_symlinks,
    )?;
    Ok(())
}

fn is_absolute_for_os(host_os: Option<HostOsKind>, path: &str) -> bool {
    let b = path.as_bytes();
    let is_win = matches!(
        (b.first(), b.get(1), b.get(2)),
        (Some(d), Some(b':'), Some(b'\\') | Some(b'/')) if d.is_ascii_alphabetic()
    ) || path.starts_with("\\\\");
    match host_os {
        Some(HostOsKind::Windows) => is_win,
        Some(HostOsKind::Linux | HostOsKind::MacOs) => path.starts_with('/'),
        None => path.starts_with('/') || is_win,
    }
}

fn validate_path_entry(
    field: &str,
    raw: &str,
    target_os: Option<HostOsKind>,
    check_host_symlinks: bool,
) -> Result<(), RunError> {
    let trimmed = raw.trim();
    if raw != trimmed || trimmed.is_empty() || trimmed.chars().any(|c| c == '\0' || c.is_control())
    {
        return Err(RunError::InvalidPlan(format!(
            "{field} contains empty, padded whitespace, NUL, or control characters"
        )));
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(RunError::InvalidPlan(format!(
            "{field} `{trimmed}` cannot contain parent `..` traversal"
        )));
    }
    if !is_absolute_for_os(target_os, trimmed) {
        return Err(RunError::InvalidPlan(format!(
            "{field} `{trimmed}` must be an absolute path"
        )));
    }
    if check_host_symlinks {
        crate::linux_probe::validate_host_path_canonical(field, trimmed)?;
    }
    Ok(())
}

fn compute_runtime_enforced_level(
    req: &LaunchRequestSpec,
    strategy: ContainmentStrategy,
    platform: &PlatformContainmentPlan,
) -> AssuranceLevel {
    if strategy == ContainmentStrategy::RequestOnly {
        return AssuranceLevel::Al1Observed;
    }
    if cfg!(target_os = "macos")
        && req.host_os == HostOsKind::MacOs
        && matches!(
            strategy,
            ContainmentStrategy::WrapAgent | ContainmentStrategy::WrapTools
        )
    {
        return AssuranceLevel::Al2Guided;
    }
    match platform {
        PlatformContainmentPlan::Linux { plan } => compute_linux_assurance_level(strategy, plan),
        PlatformContainmentPlan::Windows { .. } | PlatformContainmentPlan::MacOs { .. } => {
            AssuranceLevel::Al2Guided
        }
    }
}

fn resolve_effective_strategy(req: &LaunchRequestSpec) -> Result<ContainmentStrategy, RunError> {
    if req.strategy != ContainmentStrategy::Delegate {
        return Ok(req.strategy);
    }
    if req.host_os == HostOsKind::MacOs {
        return Ok(resolve_macos_delegate_strategy(
            &req.agent_name,
            req.agent_has_native_sandbox,
        ));
    }
    Ok(
        if AgentCataloguePolicy::embedded()?
            .supports_delegation(&req.agent_name, req.agent_has_native_sandbox)
        {
            ContainmentStrategy::Delegate
        } else if req.agent_has_native_sandbox {
            ContainmentStrategy::WrapTools
        } else {
            ContainmentStrategy::WrapAgent
        },
    )
}

fn build_platform_plan(
    req: &LaunchRequestSpec,
    strategy: ContainmentStrategy,
    proxy_env: &mut BTreeMap<String, String>,
    linux_snapshot: Option<&LinuxProbeSnapshot>,
) -> Result<PlatformContainmentPlan, RunError> {
    let (default_mem, default_pids, max_seccomp_rules) = sandbox_default_limits()?;
    match req.host_os {
        HostOsKind::Windows => build_windows_plan(req, strategy, default_mem),
        HostOsKind::MacOs => build_macos_plan(req, strategy, proxy_env),
        HostOsKind::Linux => {
            let owned_snapshot;
            let snapshot = match linux_snapshot {
                Some(snap) => snap,
                None => {
                    owned_snapshot =
                        LinuxProbeSnapshot::detect(HostOsKind::current() == HostOsKind::Linux);
                    &owned_snapshot
                }
            };
            let plan = build_linux_plan_with_snapshot(
                &LinuxPlanSpec {
                    strategy,
                    workspace_root: &req.workspace_root,
                    protected_paths: &req.protected_paths,
                    state_dirs: &req.state_dirs,
                    proxy_port: req.proxy_port,
                    default_memory_limit_bytes: default_mem,
                    default_cgroup_pids_max: default_pids,
                    max_seccomp_rules,
                    host_is_current_linux: HostOsKind::current() == HostOsKind::Linux,
                },
                snapshot,
            )?;
            Ok(PlatformContainmentPlan::Linux { plan })
        }
    }
}

fn build_windows_plan(
    req: &LaunchRequestSpec,
    strategy: ContainmentStrategy,
    default_memory_limit_bytes: u64,
) -> Result<PlatformContainmentPlan, RunError> {
    let route = match strategy {
        ContainmentStrategy::Delegate => LaunchRoute::Delegate,
        ContainmentStrategy::WrapTools => LaunchRoute::GrdrRun,
        ContainmentStrategy::WrapAgent => LaunchRoute::ProcessWrapper,
        ContainmentStrategy::RequestOnly => LaunchRoute::HookRewrite,
    };
    let containment = plan_tool_containment(
        &req.session_id,
        route,
        SandboxPrincipalKind::AppContainer,
        &req.sandbox_sid,
        &req.workspace_root,
        &req.protected_paths,
        default_memory_limit_bytes,
    )
    .map_err(|e| RunError::InvalidPlan(e.to_string()))?;

    let wfp = if req.proxy_port > 0 {
        let plan = plan_session_wfp_filters(
            WfpPrincipalKey::SandboxSid {
                sid: req.sandbox_sid.clone(),
            },
            req.proxy_port,
            None,
        )
        .map_err(|e| RunError::InvalidPlan(e.to_string()))?;
        Some(plan)
    } else {
        None
    };

    let tier = match req.profile {
        InstallProfile::User => WindowsTier::W0Observe,
        InstallProfile::Protected => WindowsTier::W1Contain,
    };
    let exec_assurance =
        compute_windows_assurance(tier, req.profile, route, ActionClass::Exec, false);
    let exec_level = exec_assurance.level();
    Ok(PlatformContainmentPlan::Windows {
        containment,
        wfp,
        exec_assurance,
        exec_level,
    })
}
