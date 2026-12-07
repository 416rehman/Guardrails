// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The pod side of the Linux node: the container runtime listing (`node_workloads`) and the gVisor
//! `seccheck` front (`node_seccheck`). Neither needs the kernel object, so both run beside the
//! kernel sensor and beside the procfs fallback alike; gVisor pods are exactly where host eBPF
//! sees nothing. The kernel side only adds the cgroup marking and the pod on kernel events.

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use grdr_model::ActionAttempt;
use grdr_sensor_linux::cri::CriLimits;
use grdr_sensor_linux::cri_client::CriClient;
use grdr_sensor_linux::kernel_maps::PolicyMaps;
use grdr_sensor_linux::limits::{embedded, sensor_limit, sensor_limit_usize};
use grdr_sensor_linux::seccheck::SeccheckNode;

use crate::node_fronts::FrontThread;
use crate::node_seccheck::{
    SeccheckBounds, SeccheckFeed, proc_peer_resolver, seccheck_delta, start_seccheck_front,
    stream_context, unconnected_pods,
};
use crate::node_settings::{PodSettings, SeccheckSettings};
use crate::node_workloads::{ContainerWorkloads, NodeWorkloads};
use crate::sensor_health::{SensorCoverage, SensorReason, SensorReasonCode, SensorReport};

pub(crate) const CRI_SOURCE: &str = "linux-cri";
pub(crate) const SECCHECK_SOURCE: &str = "linux-seccheck";
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// The node and device the pod side reports as.
pub(crate) struct PodNode<'a> {
    pub(crate) device_id: &'a str,
    pub(crate) device_name: &'a str,
}

/// Empty when the node lists no runtime and consumes no `seccheck` sink.
#[derive(Default)]
pub(crate) struct NodePods {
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
    pub(crate) fn start(settings: &PodSettings, node: &PodNode<'_>) -> (Self, Vec<SensorReport>) {
        let node_name = if settings.node.is_empty() {
            node.device_name.to_string()
        } else {
            settings.node.clone()
        };
        let containers = ContainerWorkloads::default();
        let mut reports = Vec::new();
        let seccheck = settings.seccheck.as_ref().and_then(|seccheck| {
            match start_seccheck(seccheck, settings, node, &node_name, &containers) {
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
                        max_field_bytes: sensor_limit_usize(|l| l.cri_field_max_bytes),
                        max_annotations: sensor_limit_usize(|l| l.cri_annotations_max),
                    },
                )
                .with_agent_pod_label(settings.agent_pod_label.clone()),
                Duration::from_secs(u64::from(sensor_limit(|l| l.cri_poll_interval_s))),
                node_name,
                settings.cluster_uid.clone(),
                containers,
            )
        });
        (
            Self {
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
        if !workloads.refresh(Path::new(CGROUP_ROOT), maps) {
            return;
        }
        if let Some(run) = &mut self.seccheck {
            let expected = workloads.pods_of_handlers(&run.runtime_handlers);
            run.unconnected = unconnected_pods(&expected, &run.feed.connected_pods());
        }
    }

    /// Attaches the pod to every kernel event of a listed container's cgroup.
    pub(crate) fn attach(&self, attempts: &mut [ActionAttempt]) {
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
    seccheck: &SeccheckSettings,
    settings: &PodSettings,
    node: &PodNode<'_>,
    node_name: &str,
    containers: &ContainerWorkloads,
) -> Result<SeccheckRun, String> {
    if settings.cri_socket.is_none() {
        return Err("the seccheck front needs the container runtime socket to bind pods".into());
    }
    let limits = embedded().map_err(|err| err.to_string())?;
    let linux = &limits.endpoint.linux_sensor;
    let max_skew = Duration::from_secs(limits.server.ingest.max_skew_seconds);
    let feed = SeccheckFeed::new(usize::try_from(linux.seccheck_queue_max).unwrap_or(usize::MAX));
    let context = stream_context(
        SeccheckNode {
            device_id: node.device_id.to_string(),
            device_name: node.device_name.to_string(),
            cluster_uid: settings.cluster_uid.clone(),
            node: node_name.to_string(),
        },
        std::sync::Arc::clone(containers),
        feed.clone(),
        SeccheckBounds::from_limits(linux, max_skew),
    );
    // `/proc/<pid>/cgroup` is a few lines; one packet's worth bounds the read.
    let cgroup_max_bytes = usize::try_from(linux.seccheck_frame_max_bytes).unwrap_or(usize::MAX);
    let resolver = proc_peer_resolver(seccheck.peer_exes.clone(), cgroup_max_bytes);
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
