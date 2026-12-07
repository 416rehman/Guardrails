// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The pods on this node as the container runtime lists them. With the kernel object loaded, each
//! listing marks the cgroups of the listed containers as session cgroups in the kernel and keeps
//! them by cgroup, for the kernel ring events. With or without it, the listing is kept by
//! container id for the gVisor `seccheck` points, with a generation that counts the listings, so
//! a point can wait for the listing that names its container. Every event of a pod's process then
//! carries the pod as its workload, while the node stays the device.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use grdr_model::ActionAttempt;
use grdr_sensor_linux::SensorError;
use grdr_sensor_linux::cgroup_lookup::cgroup_id_of_container;
use grdr_sensor_linux::cri::CriWorkloadIdentity;
use grdr_sensor_linux::cri_client::CriClient;
use grdr_sensor_linux::ebpf_decoder::session_cgroup_id;
use grdr_sensor_linux::kernel_abi::NetScopePolicyValue;
use grdr_sensor_linux::kernel_maps::PolicyMaps;
use grdr_sensor_linux::limits::sensor_limit_usize;

use crate::node_sensor_sync::reconcile_session_cgroups;
use crate::sensor_health::{SensorReason, SensorReasonCode};

/// The last listing of this node's containers by container id, and how many listings succeeded.
#[derive(Debug, Default)]
pub(crate) struct WorkloadSnapshot {
    pub(crate) generation: u64,
    pub(crate) by_container: BTreeMap<String, CriWorkloadIdentity>,
}

/// The containers of this node, shared with the `seccheck` front.
pub(crate) type ContainerWorkloads = Arc<RwLock<WorkloadSnapshot>>;

pub(crate) struct NodeWorkloads {
    client: CriClient,
    every: Duration,
    next: Instant,
    node: String,
    cluster_uid: String,
    fault: Option<SensorReason>,
    marked_cgroups: BTreeSet<u64>,
    by_cgroup: BTreeMap<u64, CriWorkloadIdentity>,
    by_container: ContainerWorkloads,
}

impl NodeWorkloads {
    pub(crate) fn new(
        client: CriClient,
        every: Duration,
        node: String,
        cluster_uid: String,
        by_container: ContainerWorkloads,
    ) -> Self {
        Self {
            client,
            every,
            next: Instant::now(),
            node,
            cluster_uid,
            fault: None,
            marked_cgroups: BTreeSet::new(),
            by_cgroup: BTreeMap::new(),
            by_container,
        }
    }

    pub(crate) fn fault(&self) -> Option<&SensorReason> {
        self.fault.as_ref()
    }

    /// Lists the containers when the poll interval has passed, and marks their cgroups when the
    /// kernel object runs. Says whether a listing was taken.
    pub(crate) fn refresh(&mut self, cgroup_root: &Path, maps: Option<&Mutex<PolicyMaps>>) -> bool {
        if Instant::now() < self.next {
            return false;
        }
        self.next = Instant::now()
            .checked_add(self.every)
            .unwrap_or_else(Instant::now);
        let listed = self.client.list_containers_sync();
        self.fault = cri_fault(&listed);
        let identities = match listed {
            Ok(identities) => identities,
            Err(err) => {
                tracing::warn!(error = %err, "CRI listing failed");
                return false;
            }
        };
        let mut by_cgroup = BTreeMap::new();
        if maps.is_some() {
            let scan_max = sensor_limit_usize(|l| l.cgroup_scan_entries_max as usize);
            for identity in &identities {
                if let Ok(Some(cgroup_id)) =
                    cgroup_id_of_container(cgroup_root, &identity.container_id, scan_max)
                {
                    by_cgroup.insert(cgroup_id, identity.clone());
                }
            }
        }
        if let Ok(mut snapshot) = self.by_container.write() {
            snapshot.by_container = identities
                .into_iter()
                .map(|identity| (identity.container_id.clone(), identity))
                .collect();
            snapshot.generation = snapshot.generation.saturating_add(1);
        }
        let live: BTreeSet<u64> = by_cgroup.keys().copied().collect();
        self.by_cgroup = by_cgroup;
        let Some(Ok(mut maps)) = maps.map(Mutex::lock) else {
            return true;
        };
        let marker = NetScopePolicyValue {
            verdict_flags: 0,
            audit_only: 1,
            _pad: [0; 2],
            reserved: 0,
            expires_ns: 0,
        };
        if let Some(fault) = reconcile_session_cgroups(
            &mut self.marked_cgroups,
            &live,
            &mut *maps,
            PolicyMaps::unmark_session_cgroup,
            |maps, cgroup_id| maps.mark_session_cgroup(cgroup_id, marker),
        ) {
            self.fault = Some(fault);
        }
        true
    }

    /// Attaches the pod to every kernel event of a listed container's cgroup.
    pub(crate) fn attach(&self, attempts: &mut [ActionAttempt]) {
        attach_by_cgroup(&self.by_cgroup, &self.node, &self.cluster_uid, attempts);
    }

    /// The uids of the listed pods whose runtime handler is one of `handlers`.
    pub(crate) fn pods_of_handlers(&self, handlers: &[String]) -> BTreeSet<String> {
        self.by_container.read().map_or_else(
            |_| BTreeSet::new(),
            |snapshot| pods_of_handlers(&snapshot.by_container, handlers),
        )
    }
}

fn pods_of_handlers(
    by_container: &BTreeMap<String, CriWorkloadIdentity>,
    handlers: &[String],
) -> BTreeSet<String> {
    by_container
        .values()
        .filter(|identity| {
            !identity.pod_uid.is_empty() && handlers.contains(&identity.runtime_class)
        })
        .map(|identity| identity.pod_uid.clone())
        .collect()
}

fn attach_by_cgroup(
    by_cgroup: &BTreeMap<u64, CriWorkloadIdentity>,
    node: &str,
    cluster_uid: &str,
    attempts: &mut [ActionAttempt],
) {
    for attempt in attempts.iter_mut().filter(|a| a.workload.is_none()) {
        if let Some(identity) =
            session_cgroup_id(&attempt.session_id).and_then(|id| by_cgroup.get(&id))
        {
            attempt.workload = Some(Box::new(identity.workload(node, cluster_uid)));
        }
    }
}

/// A CRI runtime that cannot be listed, or names itself as one this sensor does not know, leaves
/// containers unmarked, so the sensor reports the gap until a listing succeeds again.
pub(crate) fn cri_fault<T>(listed: &Result<T, SensorError>) -> Option<SensorReason> {
    listed
        .as_ref()
        .err()
        .map(|err| SensorReason::with_detail(SensorReasonCode::CriListingFailed, &err.to_string()))
}

#[cfg(test)]
mod tests {
    use grdr_sensor_linux::cri::{CriLimits, CriRawContainerMeta, CriRuntimeKind};
    use grdr_sensor_linux::ebpf_decoder::cgroup_session_id;

    use super::*;

    fn identity() -> CriWorkloadIdentity {
        grdr_sensor_linux::cri::normalize_cri_metadata(
            &CriRawContainerMeta {
                runtime: CriRuntimeKind::Containerd,
                cluster: "prod".into(),
                container_id: "0123456789abcdef".into(),
                image_digest: "sha256:abc".into(),
                runtime_class: "runc".into(),
                cgroup_path: "/kubepods".into(),
                cgroup_inode: 42,
                labels: BTreeMap::from([
                    ("io.kubernetes.pod.namespace".into(), "agents".into()),
                    ("io.kubernetes.pod.name".into(), "coder-0".into()),
                ]),
                annotations: BTreeMap::new(),
                pod_uid: "8d7e1f2a-0b3c-4d5e-8f60-718293a4b5c6".into(),
                agent_labelled: true,
            },
            &CriLimits {
                max_field_bytes: 512,
                max_annotations: 128,
            },
        )
        .expect("identity")
    }

    #[test]
    fn a_kernel_event_of_a_listed_cgroup_carries_its_pod_and_keeps_the_node_device() {
        let by_cgroup = BTreeMap::from([(42, identity())]);
        let mut attempts = vec![
            ActionAttempt {
                session_id: cgroup_session_id(42),
                device_id: "dev_node".into(),
                ..ActionAttempt::default()
            },
            ActionAttempt {
                session_id: cgroup_session_id(7),
                ..ActionAttempt::default()
            },
            ActionAttempt {
                session_id: "sensor".into(),
                ..ActionAttempt::default()
            },
        ];
        attach_by_cgroup(&by_cgroup, "node-a", "cluster-uid-1", &mut attempts);
        let workload = attempts[0].workload.as_ref().expect("the pod is attached");
        assert_eq!(workload.pod, "coder-0");
        assert_eq!(workload.pod_uid, "8d7e1f2a-0b3c-4d5e-8f60-718293a4b5c6");
        assert_eq!(workload.cluster_uid, "cluster-uid-1");
        assert_eq!(workload.namespace, "agents");
        assert_eq!(workload.node, "node-a");
        assert_eq!(attempts[0].device_id, "dev_node");
        assert!(
            attempts[1].workload.is_none(),
            "an unlisted cgroup has no pod"
        );
        assert!(
            attempts[2].workload.is_none(),
            "a non-cgroup session has no pod"
        );
    }

    #[test]
    fn only_pods_of_the_gvisor_handlers_are_expected_to_stream() {
        let mut gvisor = identity();
        gvisor.runtime_class = "runsc".into();
        let mut runc = identity();
        runc.container_id = "fedcba".into();
        runc.pod_uid = "11111111-0b3c-4d5e-8f60-718293a4b5c6".into();
        let mut unlisted_uid = identity();
        unlisted_uid.container_id = "aaaaaa".into();
        unlisted_uid.runtime_class = "runsc".into();
        unlisted_uid.pod_uid = String::new();
        let by_container = BTreeMap::from([
            (gvisor.container_id.clone(), gvisor),
            (runc.container_id.clone(), runc),
            (unlisted_uid.container_id.clone(), unlisted_uid),
        ]);
        assert_eq!(
            pods_of_handlers(&by_container, &["runsc".to_string()]),
            BTreeSet::from(["8d7e1f2a-0b3c-4d5e-8f60-718293a4b5c6".to_string()])
        );
        assert!(pods_of_handlers(&by_container, &["kata".to_string()]).is_empty());
    }

    #[test]
    fn a_cri_listing_that_fails_is_a_coverage_gap_until_one_succeeds() {
        use crate::sensor_health::{SensorCoverage, SensorReport};
        assert_eq!(cri_fault(&Ok::<(), SensorError>(())), None);
        let refused = Err::<(), _>(SensorError::CriNormalize {
            detail: "CRI runtime `x` is not one this sensor knows".to_string(),
        });
        let fault = cri_fault(&refused).expect("a refused runtime is a gap");
        assert_eq!(fault.code, SensorReasonCode::CriListingFailed);
        assert!(fault.detail.contains("not one this sensor knows"));

        let report = SensorReport::new("linux-cri", SensorCoverage::Reduced(fault));
        assert_eq!(
            crate::sensor_health::degraded_reason(std::slice::from_ref(&report)).as_deref(),
            Some("sensor-reduced:linux-cri:cri_listing_failed")
        );
        let finding = report
            .coverage_finding("dev-node", "node-1", jiff::Timestamp::UNIX_EPOCH)
            .expect("CRI fault produces a coverage gap finding");
        assert_eq!(finding.class, grdr_model::FindingClass::CoverageGap);
        assert!(finding.summary.starts_with("cri_listing_failed:"));
        assert!(finding.summary.contains("not one this sensor knows"));
    }
}
