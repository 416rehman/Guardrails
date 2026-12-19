// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The Kubernetes workload of an attempt, both ways. Every field a node sends is bounded by
//! `attempt_workload_field_bytes` and free of control characters, and a workload always names
//! its container, so ingest never stores a pod it cannot tell apart.

use grdr_proto::common as pb;

use super::bounds::model_repeated_item_limits;
use crate::Workload;
use crate::error::CODE_INVALID_INPUT;

pub fn workload_to_proto(w: &Workload) -> pb::Workload {
    pb::Workload {
        cluster: w.cluster.clone(),
        cluster_uid: w.cluster_uid.clone(),
        node: w.node.clone(),
        namespace: w.namespace.clone(),
        pod: w.pod.clone(),
        pod_uid: w.pod_uid.clone(),
        container_name: w.container_name.clone(),
        container_id: w.container_id.clone(),
        image_digest: w.image_digest.clone(),
        runtime_class: w.runtime_class.clone(),
        spiffe_id: w.spiffe_id.clone(),
        exec_id: w.exec_id.clone(),
        ..Default::default()
    }
}

pub fn proto_to_workload(w: pb::Workload) -> Result<Workload, String> {
    let max_bytes = model_repeated_item_limits()?.attempt_workload_field_bytes;
    let fields = [
        ("cluster", &w.cluster),
        ("cluster_uid", &w.cluster_uid),
        ("node", &w.node),
        ("namespace", &w.namespace),
        ("pod", &w.pod),
        ("pod_uid", &w.pod_uid),
        ("container_name", &w.container_name),
        ("container_id", &w.container_id),
        ("image_digest", &w.image_digest),
        ("runtime_class", &w.runtime_class),
    ];
    let optional = [("spiffe_id", &w.spiffe_id), ("exec_id", &w.exec_id)];
    for (name, value) in fields.into_iter().chain(
        optional
            .into_iter()
            .filter_map(|(name, value)| value.as_ref().map(|value| (name, value))),
    ) {
        check_field(name, value, max_bytes)?;
    }
    if w.container_id.trim().is_empty() {
        return Err(format!(
            "{CODE_INVALID_INPUT}: `attempt.workload.container_id` is required"
        ));
    }
    Ok(Workload {
        cluster: w.cluster,
        cluster_uid: w.cluster_uid,
        node: w.node,
        namespace: w.namespace,
        pod: w.pod,
        pod_uid: w.pod_uid,
        container_name: w.container_name,
        container_id: w.container_id,
        image_digest: w.image_digest,
        runtime_class: w.runtime_class,
        spiffe_id: w.spiffe_id,
        exec_id: w.exec_id,
    })
}

fn check_field(name: &str, value: &str, max_bytes: u64) -> Result<(), String> {
    if u64::try_from(value.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(format!(
            "{CODE_INVALID_INPUT}: `attempt.workload.{name}` exceeds {max_bytes} bytes"
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(format!(
            "{CODE_INVALID_INPUT}: `attempt.workload.{name}` contains control characters"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workload() -> Workload {
        Workload {
            cluster: "prod".into(),
            cluster_uid: "6f1c".into(),
            node: "node-a".into(),
            namespace: "agents".into(),
            pod: "coder-0".into(),
            pod_uid: "8d7e-11".into(),
            container_name: "runner".into(),
            container_id: "0123456789abcdef".into(),
            image_digest: "sha256:abc".into(),
            runtime_class: "runsc".into(),
            spiffe_id: Some("spiffe://prod/ns/agents/sa/runner".into()),
            exec_id: None,
        }
    }

    #[test]
    fn a_workload_survives_the_wire_both_ways() {
        let original = workload();
        assert_eq!(
            proto_to_workload(workload_to_proto(&original)).expect("valid"),
            original
        );
    }

    #[test]
    fn an_oversized_controlled_or_containerless_workload_is_refused() {
        let max = model_repeated_item_limits()
            .expect("limits")
            .attempt_workload_field_bytes;
        let mut long = workload_to_proto(&workload());
        long.pod = "p".repeat(usize::try_from(max).expect("fits").saturating_add(1));
        assert!(proto_to_workload(long).is_err());
        let mut control = workload_to_proto(&workload());
        control.exec_id = Some("exec\n1".into());
        assert!(proto_to_workload(control).is_err());
        let mut anonymous = workload_to_proto(&workload());
        anonymous.container_id = " ".into();
        assert!(proto_to_workload(anonymous).is_err());
    }
}
