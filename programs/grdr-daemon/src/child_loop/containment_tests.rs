// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The daemon starts the engine under the OS containment of `grdr-sandbox-engine`, never the
//! env-only launch that reported `engine-sandbox-partial`.

use std::path::PathBuf;
use std::process::Stdio;

use grdr_sandbox_engine::policy::EnforcedMechanism;

use super::build_child_command;
use crate::supervisor::{ChildRole, RestartSpec};

/// The contained launch sets this session id, so the idle entry only idles when the daemon's
/// engine launch started it.
const ENGINE_SESSION: &str = "daemon-engine";

fn private_dir(tag: &str) -> PathBuf {
    let dir = crate::dir_guard::private_ephemeral_base_dir().join(format!(
        "grdr-contain-{tag}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    grdr_peer_os::fs_open::create_private_dir_all(&dir).expect("private dir");
    dir
}

fn engine_spec(dir: &std::path::Path) -> RestartSpec {
    let exe = std::env::current_exe().expect("test exe");
    let bin = dir.join(exe.file_name().expect("exe name"));
    std::fs::copy(&exe, &bin).expect("copy test exe");
    RestartSpec {
        role: ChildRole::Engine,
        bin_path: bin,
        extra_args: vec![
            "--exact".into(),
            "child_loop::containment_tests::contained_engine_idle_entry".into(),
            "--ignored".into(),
        ],
        work_dir: dir.join("engine-work"),
        ladder_path: dir.join("engine-ladder.bin"),
        protected_profile: false,
        uplink_origin: None,
    }
}

#[test]
#[ignore = "entry point for the engine stand-in started by the containment test"]
fn contained_engine_idle_entry() {
    if std::env::var("GRDR_SESSION_ID").as_deref() == Ok(ENGINE_SESSION) {
        std::thread::sleep(std::time::Duration::from_secs(20));
    }
}

#[test]
fn the_engine_starts_under_os_containment() {
    let dir = private_dir("engine");
    let spec = engine_spec(&dir);
    let prepared = build_child_command(&spec).expect("engine command");
    let launch = prepared
        .containment
        .expect("the engine launch is contained");
    let report = &launch.sandbox_report;
    assert!(
        !report
            .partial_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("engine-sandbox-partial")),
        "{report:?}"
    );
    let mechanisms = &launch.enforced_mechanisms;
    assert!(mechanisms.contains(&EnforcedMechanism::EnvSanitized));
    assert!(mechanisms.contains(&EnforcedMechanism::WorkdirScoped));
    #[cfg(target_os = "linux")]
    {
        assert!(mechanisms.contains(&EnforcedMechanism::NoNewPrivs));
        assert!(mechanisms.contains(&EnforcedMechanism::SeccompBpfFilter));
    }
    #[cfg(windows)]
    assert!(mechanisms.contains(&EnforcedMechanism::WindowsJobObject));

    let mut command = prepared.command;
    command.stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = prepared.binary.spawn(&mut command).expect("start engine");
    let attached = launch.attach(child.id());
    #[cfg(target_os = "linux")]
    let status = std::fs::read_to_string(format!("/proc/{}/status", child.id()));
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    attached.expect("containment attaches to the started engine");
    #[cfg(target_os = "linux")]
    {
        let status = status.expect("engine status");
        assert!(status.contains("NoNewPrivs:\t1"), "{status}");
        assert!(status.contains("Seccomp:\t2"), "{status}");
    }
}
