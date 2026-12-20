// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A launched session reports how its network is steered, how QUIC is handled and what the route
//! cannot see, instead of silently reporting full visibility.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use grdr_discover::discover::CouldNotLookReason;
use grdr_model::InstallProfile;
use grdr_peer_os::fs_open::create_private_dir_all;
use grdr_run::linux_probe::LinuxProbeSnapshot;
use grdr_run::planner::{
    ContainmentStrategy, HostOsKind, LaunchRequestSpec, PreparedLaunchPlan,
    build_launch_plan_with_linux_snapshot,
};
use grdr_run::steering::{QuicHandling, SteeringRoute};

struct TestRoot(PathBuf);

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

fn private_root() -> TestResult<TestRoot> {
    let keys = if cfg!(windows) {
        ["LOCALAPPDATA", "USERPROFILE"]
    } else {
        ["XDG_RUNTIME_DIR", "HOME"]
    };
    let base = keys
        .into_iter()
        .find_map(|key| {
            std::env::var_os(key)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        })
        .ok_or("a private base directory for test roots")?;
    let id = format!("{:012x}", uuid::Uuid::now_v7().as_u128() & 0xFFFF_FFFF_FFFF);
    let root = base.join(format!(".steer-{id}"));
    create_private_dir_all(&root.join("ws"))?;
    Ok(TestRoot(root))
}

fn canonical(path: &Path) -> String {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let text = canon.to_string_lossy();
    text.strip_prefix("\\\\?\\").unwrap_or(&text).to_owned()
}

fn request(
    host_os: HostOsKind,
    strategy: ContainmentStrategy,
    profile: InstallProfile,
    proxy_port: u16,
) -> TestResult<(LaunchRequestSpec, Option<TestRoot>)> {
    let (workspace_root, root) = if host_os == HostOsKind::current() {
        let root = private_root()?;
        (canonical(&root.0.join("ws")), Some(root))
    } else if host_os == HostOsKind::Windows {
        ("C:\\workspace\\demo".to_owned(), None)
    } else {
        ("/workspace/demo".to_owned(), None)
    };
    let req = LaunchRequestSpec {
        session_id: "sess-steer-01".into(),
        tool_call_id: (strategy == ContainmentStrategy::WrapTools).then(|| "tool-1".into()),
        agent_name: "agent-x".into(),
        program: "echo".into(),
        args: vec!["ok".into()],
        workspace_root,
        protected_paths: Vec::new(),
        state_dirs: Vec::new(),
        strategy,
        agent_has_native_sandbox: false,
        host_os,
        profile,
        proxy_port,
        decide_socket_path: "/var/run/grdr/decide.sock".into(),
        sandbox_sid: "S-1-15-2-1001".into(),
        extra_allow_env: Vec::new(),
        macos_supervise: None,
        trust_bundle: None,
    };
    Ok((req, root))
}

fn steer(
    host_os: HostOsKind,
    strategy: ContainmentStrategy,
    profile: InstallProfile,
    proxy_port: u16,
) -> TestResult<PreparedLaunchPlan> {
    let (req, _root) = request(host_os, strategy, profile, proxy_port)?;
    let snapshot = LinuxProbeSnapshot::offline_baseline();
    Ok(build_launch_plan_with_linux_snapshot(&req, &BTreeMap::new(), Some(&snapshot))?.1)
}

const PROXY_PORT: u16 = 18080;

#[test]
fn a_session_with_variables_only_has_a_quic_path_around_the_proxy_and_says_so() {
    let plan = steer(
        HostOsKind::Linux,
        ContainmentStrategy::WrapTools,
        InstallProfile::Protected,
        PROXY_PORT,
    )
    .unwrap();
    assert_eq!(plan.steering.route, SteeringRoute::Configured);
    assert_eq!(plan.steering.quic, QuicHandling::Open);
    assert_eq!(
        plan.steering.could_not_look,
        vec![CouldNotLookReason::NetIndirect]
    );
}

#[test]
fn the_user_profile_never_reports_a_contained_route() {
    let plan = steer(
        HostOsKind::Linux,
        ContainmentStrategy::WrapAgent,
        InstallProfile::User,
        PROXY_PORT,
    )
    .unwrap();
    assert_eq!(plan.steering.route, SteeringRoute::Configured);
    assert_eq!(plan.steering.quic, QuicHandling::Open);
}

#[test]
fn a_session_with_no_proxy_is_unsteered_and_reports_net_indirect() {
    let plan = steer(
        HostOsKind::Linux,
        ContainmentStrategy::WrapAgent,
        InstallProfile::Protected,
        0,
    )
    .unwrap();
    assert_eq!(plan.steering.route, SteeringRoute::Unsteered);
    assert_eq!(
        plan.steering.could_not_look,
        vec![CouldNotLookReason::NetIndirect]
    );
    assert!(!plan.proxy_env.contains_key("HTTPS_PROXY"));
}

#[test]
fn the_proxy_variables_come_from_the_declared_route() {
    let plan = steer(
        HostOsKind::Linux,
        ContainmentStrategy::WrapTools,
        InstallProfile::Protected,
        PROXY_PORT,
    )
    .unwrap();
    let url = format!("http://127.0.0.1:{PROXY_PORT}");
    for name in [
        "GRDR_PROXY_URL",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "WS_PROXY",
        "WSS_PROXY",
    ] {
        assert_eq!(plan.proxy_env.get(name), Some(&url), "{name}");
    }
    assert_eq!(
        plan.proxy_env.get("NODE_USE_ENV_PROXY").map(String::as_str),
        Some("1")
    );
}

#[test]
fn the_plan_json_carries_the_steering_report() {
    let plan = steer(
        HostOsKind::Linux,
        ContainmentStrategy::WrapTools,
        InstallProfile::Protected,
        PROXY_PORT,
    )
    .unwrap();
    let json = serde_json::to_value(&plan).expect("plan serialises");
    assert_eq!(
        json["steering"],
        serde_json::json!({
            "route": "configured",
            "quic": "open",
            "could_not_look": ["net-indirect"],
        })
    );
}

#[test]
fn a_wrapped_linux_agent_is_contained_and_blocks_quic() {
    let plan = steer(
        HostOsKind::Linux,
        ContainmentStrategy::WrapAgent,
        InstallProfile::Protected,
        PROXY_PORT,
    )
    .unwrap();
    assert_eq!(plan.steering.route, SteeringRoute::Contained);
    assert_eq!(plan.steering.quic, QuicHandling::Blocked);
    assert!(plan.steering.could_not_look.is_empty());
}

#[test]
fn a_wrapped_windows_agent_is_contained_and_blocks_quic() {
    let plan = steer(
        HostOsKind::Windows,
        ContainmentStrategy::WrapAgent,
        InstallProfile::Protected,
        PROXY_PORT,
    )
    .unwrap();
    assert_eq!(plan.steering.route, SteeringRoute::Contained);
    assert_eq!(plan.steering.quic, QuicHandling::Blocked);
    assert!(plan.steering.could_not_look.is_empty());
}

// A macOS Seatbelt plan reads the home folder from the Unix account database.
#[cfg(unix)]
#[test]
fn a_wrapped_macos_agent_is_contained_and_blocks_quic() {
    let plan = steer(
        HostOsKind::MacOs,
        ContainmentStrategy::WrapAgent,
        InstallProfile::Protected,
        PROXY_PORT,
    )
    .unwrap();
    assert_eq!(plan.steering.route, SteeringRoute::Contained);
    assert_eq!(plan.steering.quic, QuicHandling::Blocked);
}

#[test]
fn a_wrapped_agent_without_a_namespace_fence_stays_configured() {
    let (req, _root) = request(
        HostOsKind::Linux,
        ContainmentStrategy::WrapAgent,
        InstallProfile::Protected,
        PROXY_PORT,
    )
    .unwrap();
    let mut snapshot = LinuxProbeSnapshot::offline_baseline();
    snapshot.profile.extended.userns = grdr_sensor_linux::probe::UsernsSupport::Unavailable;
    let plan = build_launch_plan_with_linux_snapshot(&req, &BTreeMap::new(), Some(&snapshot))
        .expect("launch plan")
        .1;
    assert_eq!(plan.steering.route, SteeringRoute::Configured);
    assert_eq!(plan.steering.quic, QuicHandling::Open);
    assert_eq!(
        plan.steering.could_not_look,
        vec![CouldNotLookReason::NetIndirect]
    );
}
