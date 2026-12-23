// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The pod side of the Linux node: the container runtime listing (`linux_workloads`) and the
//! gVisor `seccheck` front (`linux_seccheck`). Neither needs the kernel object, so both run
//! beside the kernel sensor and beside the procfs fallback alike; gVisor pods are exactly where
//! host eBPF sees nothing. The kernel side only adds the cgroup marking and the pod on kernel
//! events.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use grdr_model::ActionAttempt;
use grdr_sensor_linux::cri::CriLimits;
use grdr_sensor_linux::cri_client::CriClient;
use grdr_sensor_linux::kernel_maps::PolicyMaps;
use grdr_sensor_linux::seccheck::SeccheckNode;

use crate::config::{LinuxPodConfig, SeccheckFrontConfig, SensorHostLimits};
use crate::coverage::{SensorCoverage, SensorReason, SensorReasonCode, SensorReport};
use crate::linux_fronts::FrontThread;
use crate::linux_seccheck::{
    SeccheckBounds, SeccheckFeed, proc_peer_resolver, seccheck_delta, start_seccheck_front,
    stream_context, unconnected_pods,
};
use crate::linux_workloads::{ContainerWorkloads, NodeWorkloads};

pub(crate) const CRI_SOURCE: &str = "linux-cri";
pub(crate) const SECCHECK_SOURCE: &str = "linux-seccheck";

/// The node and device the pod side reports as.
pub(crate) struct PodNode<'a> {
    pub(crate) device_id: &'a str,
    pub(crate) device_name: &'a str,
}

/// Empty when the node lists no runtime and consumes no `seccheck` sink.
#[derive(Default)]
pub(crate) struct NodePods {
    cgroup_root: PathBuf,
    workloads: Option<NodeWorkloads>,
    seccheck: Option<SeccheckRun>,
}

/// A running `seccheck` front and what it reported at the last poll.
struct SeccheckRun {
    feed: SeccheckFeed,
    runtime_handlers: Vec<String>,
    lost: u64,
    unattributed: u64,
    faults: Vec<SensorReason>,
    unconnected: Option<SensorReason>,
    _front: FrontThread,
}

impl NodePods {
    /// Starts the runtime listing and the `seccheck` front the settings name. The reports say
    /// which of them could not start.
    pub(crate) fn start(
        settings: &LinuxPodConfig,
        node: &PodNode<'_>,
        limits: Result<&SensorHostLimits, &String>,
        proc_root: &Path,
        cgroup_root: PathBuf,
    ) -> (Self, Vec<SensorReport>) {
        let node_name = if settings.node.is_empty() {
            node.device_name.to_string()
        } else {
            settings.node.clone()
        };
        let containers = ContainerWorkloads::default();
        let mut reports = Vec::new();
        let limits = match limits {
            Ok(limits) => limits,
            Err(detail) => {
                if settings.seccheck.is_some() {
                    reports.push(SensorReport::new(
                        SECCHECK_SOURCE,
                        SensorCoverage::Unavailable(SensorReason::with_detail(
                            SensorReasonCode::SeccheckFrontFailed,
                            detail,
                        )),
                    ));
                }
                if settings.cri_socket.is_some() {
                    reports.push(SensorReport::new(
                        CRI_SOURCE,
                        SensorCoverage::Unavailable(SensorReason::with_detail(
                            SensorReasonCode::LimitsUnavailable,
                            detail,
                        )),
                    ));
                }
                return (
                    Self {
                        cgroup_root,
                        workloads: None,
                        seccheck: None,
                    },
                    reports,
                );
            }
        };
        let seccheck = settings.seccheck.as_ref().and_then(|seccheck| {
            match start_seccheck(
                seccheck,
                settings,
                node,
                &node_name,
                &containers,
                limits,
                proc_root,
            ) {
                Ok(run) => {
                    reports.push(SensorReport::new(SECCHECK_SOURCE, SensorCoverage::Full));
                    Some(run)
                }
                Err(detail) => {
                    reports.push(SensorReport::new(
                        SECCHECK_SOURCE,
                        SensorCoverage::Unavailable(SensorReason::with_detail(
                            SensorReasonCode::SeccheckFrontFailed,
                            &detail,
                        )),
                    ));
                    None
                }
            }
        });
        let workloads = settings.cri_socket.clone().map(|path| {
            NodeWorkloads::new(
                CriClient::new(
                    path,
                    settings.cluster.clone(),
                    CriLimits {
                        max_field_bytes: limits.cri_field_max_bytes,
                        max_annotations: limits.cri_annotations_max,
                    },
                )
                .with_agent_pod_label(settings.agent_pod_label.clone()),
                limits.cri_poll_interval,
                node_name,
                settings.cluster_uid.clone(),
                limits.cgroup_scan_entries_max,
                containers,
            )
        });
        (
            Self {
                cgroup_root,
                workloads,
                seccheck,
            },
            reports,
        )
    }

    /// Lists the containers when due, marking their cgroups when the kernel object runs, and
    /// checks that every gVisor pod streams.
    pub(crate) fn refresh(&mut self, maps: Option<&Mutex<PolicyMaps>>) {
        let Some(workloads) = &mut self.workloads else {
            return;
        };
        if !workloads.refresh(&self.cgroup_root, maps) {
            return;
        }
        if let Some(run) = &mut self.seccheck {
            let expected = workloads.pods_of_handlers(&run.runtime_handlers);
            run.unconnected = unconnected_pods(&expected, &run.feed.connected_pods());
        }
    }

    /// Attaches the pod to every kernel event of a listed container's cgroup.
    pub(crate) fn attach<'a>(&self, attempts: impl IntoIterator<Item = &'a mut ActionAttempt>) {
        if let Some(workloads) = &self.workloads {
            workloads.attach(attempts);
        }
    }

    /// Takes up to `room` gVisor actions, and the loss since the last poll.
    pub(crate) fn drain(&mut self, room: usize) -> Vec<ActionAttempt> {
        let Some(run) = &mut self.seccheck else {
            return Vec::new();
        };
        let drained = run.feed.drain(room);
        run.faults = [
            seccheck_delta(
                &mut run.lost,
                run.feed.lost(),
                SensorReasonCode::SeccheckDrops,
                "gVisor points lost",
            ),
            seccheck_delta(
                &mut run.unattributed,
                run.feed.unattributed_count(),
                SensorReasonCode::SeccheckUnattributed,
                "gVisor points named no container of the sandbox's pod",
            ),
        ]
        .into_iter()
        .flatten()
        .collect();
        drained
    }

    /// Coverage gaps that appear while the node runs.
    pub(crate) fn runtime_reports(&self) -> Vec<SensorReport> {
        let mut reports: Vec<SensorReport> = self
            .workloads
            .as_ref()
            .and_then(NodeWorkloads::fault)
            .map(|fault| SensorReport::new(CRI_SOURCE, SensorCoverage::Reduced(fault.clone())))
            .into_iter()
            .collect();
        if let Some(run) = &self.seccheck {
            reports.extend(run.faults.iter().chain(&run.unconnected).map(|fault| {
                SensorReport::new(SECCHECK_SOURCE, SensorCoverage::Reduced(fault.clone()))
            }));
        }
        reports
    }
}

fn start_seccheck(
    seccheck: &SeccheckFrontConfig,
    settings: &LinuxPodConfig,
    node: &PodNode<'_>,
    node_name: &str,
    containers: &ContainerWorkloads,
    limits: &SensorHostLimits,
    proc_root: &Path,
) -> Result<SeccheckRun, String> {
    if settings.cri_socket.is_none() {
        return Err("the seccheck front needs the container runtime socket to bind pods".into());
    }
    let feed = SeccheckFeed::new(limits.seccheck_queue_max);
    let context = stream_context(
        SeccheckNode {
            device_id: node.device_id.to_string(),
            device_name: node.device_name.to_string(),
            cluster_uid: settings.cluster_uid.clone(),
            node: node_name.to_string(),
        },
        std::sync::Arc::clone(containers),
        feed.clone(),
        SeccheckBounds::from_limits(limits),
    );
    // `/proc/<pid>/cgroup` is a few lines; one packet's worth bounds the read.
    let resolver = proc_peer_resolver(
        proc_root.to_path_buf(),
        seccheck.peer_exes.clone(),
        limits.seccheck_frame_max_bytes,
    );
    let front = start_seccheck_front(&seccheck.socket, context, resolver)?;
    Ok(SeccheckRun {
        feed,
        runtime_handlers: seccheck.runtime_handlers.clone(),
        lost: 0,
        unattributed: 0,
        faults: Vec::new(),
        unconnected: None,
        _front: front,
    })
}
