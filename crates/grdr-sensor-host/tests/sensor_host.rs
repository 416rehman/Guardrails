// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_sensor_host::{SensorCoverage, SensorHost, SensorHostConfig};

#[test]
fn sensor_host_starts_in_observe_mode_and_reports_coverage_on_current_os() {
    let mut host = SensorHost::start(SensorHostConfig::observe("dev-host-1", "test-host"));
    let _ = host.poll(16);
    let reports = host.reports();
    assert!(!reports.is_empty());

    #[cfg(target_os = "linux")]
    {
        use grdr_sensor_host::SensorReasonCode;

        let ebpf = reports.first().expect("linux-ebpf report");
        assert_eq!(ebpf.source, "linux-ebpf");
        let SensorCoverage::Unavailable(reason) = &ebpf.coverage else {
            panic!("expected RingBufferNotAttached when unconfigured");
        };
        assert_eq!(reason.code, SensorReasonCode::RingBufferNotAttached);
        assert_eq!(
            reports.get(1).map(|r| r.source.as_str()),
            Some("linux-procfs")
        );
    }

    #[cfg(target_os = "macos")]
    {
        use grdr_sensor_host::SensorReasonCode;

        let mac = reports.first().expect("macos-tier1 report");
        assert_eq!(mac.source, "macos-tier1");
        let SensorCoverage::Reduced(reason) = &mac.coverage else {
            panic!("expected Reduced EndpointSecurityNotAttached on macOS");
        };
        assert_eq!(reason.code, SensorReasonCode::EndpointSecurityNotAttached);
    }

    #[cfg(target_os = "windows")]
    {
        let win = reports.first().expect("windows-etw report");
        assert_eq!(win.source, "windows-etw");
        assert!(matches!(
            win.coverage,
            SensorCoverage::Full | SensorCoverage::Reduced(_) | SensorCoverage::Unavailable(_)
        ));
    }
}

#[cfg(target_os = "windows")]
#[test]
fn invalid_windows_etw_config_reports_etw_start_failed_unavailable() {
    use grdr_sensor_host::{SensorReasonCode, WindowsEtwConfig};

    let mut config = SensorHostConfig::observe("dev-host-win-err", "test-host");
    config.windows.etw = WindowsEtwConfig::Invalid("untrusted manifest".to_owned());
    let mut host = SensorHost::start(config);
    assert!(host.poll(4).is_empty());
    let reports = host.reports();
    let win = reports.first().expect("windows-etw report");
    assert_eq!(win.source, "windows-etw");
    let SensorCoverage::Unavailable(reason) = &win.coverage else {
        panic!("expected Unavailable when etw config is invalid");
    };
    assert_eq!(reason.code, SensorReasonCode::EtwStartFailed);
    assert!(reason.detail.contains("untrusted manifest"));
}

#[cfg(target_os = "linux")]
#[test]
fn missing_trusted_kernel_object_key_falls_back_to_procfs_and_reports_kernel_object_failed() {
    use std::net::SocketAddr;
    use std::path::PathBuf;

    use grdr_sensor_host::{DnsFrontConfig, LinuxKernelConfig, LinuxNodeConfig, SensorReasonCode};

    let mut config = SensorHostConfig::observe("dev-host-2", "test-host");
    let mut node = LinuxNodeConfig::new("/nonexistent/sensor.o", "/tmp/seq", Vec::new());
    node.fanotify_paths = vec![PathBuf::from("/tmp")];
    node.dns = Some(DnsFrontConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 5353)),
        upstream: SocketAddr::from(([127, 0, 0, 1], 53)),
        cgroup: PathBuf::from("/sys/fs/cgroup"),
    });
    config.linux.kernel = LinuxKernelConfig::Configured(Box::new(node));

    let mut host = SensorHost::start(config);
    let _ = host.poll(1);
    let reports = host.reports();

    let ebpf = reports
        .iter()
        .find(|r| r.source == "linux-ebpf")
        .expect("linux-ebpf report");
    let SensorCoverage::Unavailable(reason) = &ebpf.coverage else {
        panic!("expected KernelObjectFailed when trusted_keys is empty");
    };
    assert_eq!(reason.code, SensorReasonCode::KernelObjectFailed);

    let procfs = reports
        .iter()
        .find(|r| r.source == "linux-procfs")
        .expect("linux-procfs fallback report");
    assert!(matches!(
        procfs.coverage,
        SensorCoverage::Reduced(ref r) if r.code == SensorReasonCode::ProcfsPollOnly
    ));

    let fanotify = reports
        .iter()
        .find(|r| r.source == "linux-fanotify")
        .expect("linux-fanotify report in observe mode");
    assert!(matches!(
        fanotify.coverage,
        SensorCoverage::Unavailable(ref r) if r.code == SensorReasonCode::NotStartedObserveMode
    ));

    let dns = reports
        .iter()
        .find(|r| r.source == "linux-dns")
        .expect("linux-dns report in observe mode");
    assert!(matches!(
        dns.coverage,
        SensorCoverage::Unavailable(ref r) if r.code == SensorReasonCode::NotStartedObserveMode
    ));
}
