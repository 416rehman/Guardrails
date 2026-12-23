---
id: sensor-coverage
type: how-to
personas:
  - operator
  - responder
shapes:
  - hosted
  - self-hosted
covers:
  - runbooks
  - sensors
owner_squad: platform
stability: beta
actor: endpoint-operator
rto: 1h
rpo: 0m
title: Restore sensor coverage
description: Diagnose and restore an endpoint sensor reporting reduced or unavailable coverage.
---

# Restore sensor coverage

A sensor below full coverage means the device may miss activity. Guardrails reports it as `sensor-reduced` when the sensor sees only part of the activity it expects, and as `sensor-unavailable` when it cannot collect or deliver events. Each report names the sensor and a reason code, and `grdr status`, `grdr doctor` and the console show both in your language.

## Diagnosis

1. Run `grdr status` on the affected device. Each sensor below full coverage is listed with what is wrong and what to check.
2. Run `grdr doctor` for the related endpoint checks.
3. To send the stable codes in a support request, run `grdr status --json` and copy the `sensors` entries. The codes do not change with the display language.

## Actions

Match the reason code to the platform.

- Linux kernel sensor: `ring_buffer_not_attached`, `kernel_object_failed`, `kernel_programs_skipped`, `bpf_lsm_inactive`, `ring_buffer_drops`, `session_cgroup_mark_failed`. Check the kernel version, that the BPF security module is enabled, and that the service may load the sensor. `procfs_poll_only` means the sensor falls back to periodic process checks until the kernel sensor is restored.
- Linux monitors: `fanotify_failed`, `fanotify_pids_unmapped`, `dns_front_failed`, `self_protection_unavailable`, `not_started_observe_mode`. Check the service privileges, and run the service in the host process namespace. `not_started_observe_mode` is expected while the service only observes.
- Containers and gVisor: `cri_listing_failed`, `seccheck_front_failed`, `seccheck_drops`, `seccheck_unattributed`, `seccheck_unconnected`. Check that the service reaches the container runtime socket and that each gVisor pod has its trace session.
- macOS: `endpoint_security_not_attached`. Check that the Endpoint Security system extension is enabled and approved in your management profile.
- Windows: `etw_providers_failed`, `etw_session_degraded`, `etw_session_not_running`, `etw_start_failed`, `wsl_host_start_failed`, `wsl_guest_missing`, `wsl_guest_events_dropped`, `wsl_guest_refused`. Check the service account privileges, the tracing session and WSL2 guest helper status in the service diagnostics.
- Any platform: `poll_failed`, `dispatch_failed`, `limits_unavailable`, `adopted_listener_path_mismatch`. Check the service diagnostics and whether the problem began after a package or configuration change, then restart the service with your service manager if the supported recovery calls for it.

## Verification

Run `grdr status` again. The sensor no longer appears, and the console shows its Finding as resolved once the service reports full coverage.

## Rollback

If an approved package or configuration change caused the gap, restore the last known working version and repeat the verification.

## Escalation

If the gap persists, send the sensor name, its reason code, the device's Guardrails version and the service diagnostics to your endpoint administrator.
