// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[endpoint.linux_sensor]` section key list and parser.

use crate::limits_parse::{SectionMap, req_u16, req_u32, req_u64, req_usize};
use crate::limits_types::{EndpointLinuxSensorLimits, LimitsError};

pub(crate) const LINUX_SENSOR_SECTION: &str = "endpoint.linux_sensor";

pub(crate) const LINUX_SENSOR_KEYS: &[&str] = &[
    "catalogue_file_max_bytes",
    "seccheck_line_max_bytes",
    "cri_field_max_bytes",
    "cri_annotations_max",
    "trampoline_cap",
    "trampoline_slots_enforce",
    "dns_map_max_entries",
    "expectation_map_max_entries",
    "protected_inodes_max_entries",
    "proc_lineage_max_entries",
    "net_scope_policy_max_entries",
    "broker_sockets_max_entries",
    "self_protect_max_entries",
    "session_cgroups_max_entries",
    "ringbuf_size_per_cpu_bytes",
    "dns_ttl_max_secs",
    "dns_upstream_timeout_ms",
    "dns_message_max_bytes",
    "cri_request_timeout_ms",
    "cri_message_max_bytes",
    "fanotify_hold_max_ms",
    "fanotify_worker_threads",
    "seccheck_read_timeout_ms",
    "store_watch_processes_max",
    "store_watch_findings_max",
    "cri_containers_max",
    "cri_poll_interval_s",
    "cgroup_scan_entries_max",
    "ring_drain_frames_max",
    "kernel_object_max_bytes",
    "kernel_btf_max_bytes",
    "kernel_config_max_bytes",
    "fanotify_poll_ms",
    "dns_workers",
    "dns_peer_queries_per_s",
    "dns_peers_max",
    "dns_listen_poll_ms",
    "dns_failure_backoff_ms",
    "seccomp_send_max_bytes",
    "seccheck_frame_max_bytes",
    "seccheck_connections_max",
    "seccheck_accept_poll_ms",
    "seccheck_queue_max",
    "seccheck_pending_max",
    "seccheck_memory_max_bytes",
];

pub(crate) const LINUX_SENSOR_ALLOWED_SECTION: (&str, &[&str]) =
    (LINUX_SENSOR_SECTION, LINUX_SENSOR_KEYS);

pub(crate) fn parse_linux_sensor(
    sections: &SectionMap<'_>,
) -> Result<EndpointLinuxSensorLimits, LimitsError> {
    let ls = LINUX_SENSOR_SECTION;
    Ok(EndpointLinuxSensorLimits {
        catalogue_file_max_bytes: req_u64(sections, ls, "catalogue_file_max_bytes")?,
        seccheck_line_max_bytes: req_usize(sections, ls, "seccheck_line_max_bytes")?,
        cri_field_max_bytes: req_usize(sections, ls, "cri_field_max_bytes")?,
        cri_annotations_max: req_usize(sections, ls, "cri_annotations_max")?,
        trampoline_cap: req_u16(sections, ls, "trampoline_cap")?,
        trampoline_slots_enforce: req_u16(sections, ls, "trampoline_slots_enforce")?,
        dns_map_max_entries: req_u32(sections, ls, "dns_map_max_entries")?,
        expectation_map_max_entries: req_u32(sections, ls, "expectation_map_max_entries")?,
        protected_inodes_max_entries: req_u32(sections, ls, "protected_inodes_max_entries")?,
        proc_lineage_max_entries: req_u32(sections, ls, "proc_lineage_max_entries")?,
        net_scope_policy_max_entries: req_u32(sections, ls, "net_scope_policy_max_entries")?,
        broker_sockets_max_entries: req_u32(sections, ls, "broker_sockets_max_entries")?,
        self_protect_max_entries: req_u32(sections, ls, "self_protect_max_entries")?,
        session_cgroups_max_entries: req_u32(sections, ls, "session_cgroups_max_entries")?,
        ringbuf_size_per_cpu_bytes: req_u32(sections, ls, "ringbuf_size_per_cpu_bytes")?,
        dns_ttl_max_secs: req_u32(sections, ls, "dns_ttl_max_secs")?,
        dns_upstream_timeout_ms: req_u32(sections, ls, "dns_upstream_timeout_ms")?,
        dns_message_max_bytes: req_u32(sections, ls, "dns_message_max_bytes")?,
        cri_request_timeout_ms: req_u32(sections, ls, "cri_request_timeout_ms")?,
        cri_message_max_bytes: req_u32(sections, ls, "cri_message_max_bytes")?,
        fanotify_hold_max_ms: req_u32(sections, ls, "fanotify_hold_max_ms")?,
        fanotify_worker_threads: req_u32(sections, ls, "fanotify_worker_threads")?,
        seccheck_read_timeout_ms: req_u32(sections, ls, "seccheck_read_timeout_ms")?,
        store_watch_processes_max: req_u32(sections, ls, "store_watch_processes_max")?,
        store_watch_findings_max: req_u32(sections, ls, "store_watch_findings_max")?,
        cri_containers_max: req_u32(sections, ls, "cri_containers_max")?,
        cri_poll_interval_s: req_u32(sections, ls, "cri_poll_interval_s")?,
        cgroup_scan_entries_max: req_u32(sections, ls, "cgroup_scan_entries_max")?,
        ring_drain_frames_max: req_u32(sections, ls, "ring_drain_frames_max")?,
        kernel_object_max_bytes: req_u32(sections, ls, "kernel_object_max_bytes")?,
        kernel_btf_max_bytes: req_u32(sections, ls, "kernel_btf_max_bytes")?,
        kernel_config_max_bytes: req_u32(sections, ls, "kernel_config_max_bytes")?,
        fanotify_poll_ms: req_u32(sections, ls, "fanotify_poll_ms")?,
        dns_workers: req_u32(sections, ls, "dns_workers")?,
        dns_peer_queries_per_s: req_u32(sections, ls, "dns_peer_queries_per_s")?,
        dns_peers_max: req_u32(sections, ls, "dns_peers_max")?,
        dns_listen_poll_ms: req_u32(sections, ls, "dns_listen_poll_ms")?,
        dns_failure_backoff_ms: req_u32(sections, ls, "dns_failure_backoff_ms")?,
        seccomp_send_max_bytes: req_u32(sections, ls, "seccomp_send_max_bytes")?,
        seccheck_frame_max_bytes: req_u32(sections, ls, "seccheck_frame_max_bytes")?,
        seccheck_connections_max: req_u32(sections, ls, "seccheck_connections_max")?,
        seccheck_accept_poll_ms: req_u32(sections, ls, "seccheck_accept_poll_ms")?,
        seccheck_queue_max: req_u32(sections, ls, "seccheck_queue_max")?,
        seccheck_pending_max: req_u32(sections, ls, "seccheck_pending_max")?,
        seccheck_memory_max_bytes: req_u64(sections, ls, "seccheck_memory_max_bytes")?,
    })
}
