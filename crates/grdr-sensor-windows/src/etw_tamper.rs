// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{Finding, FindingClass, FindingLifecycle, FindingSeverity};

use crate::etw::{
    ClaimedPid, EtwProvenanceGrade, EtwProviderKind, LineageStanding, RawEtwRecord,
    is_powershell_host,
};

struct TamperEvidence<'a> {
    record: &'a RawEtwRecord,
    device_id: &'a str,
    device_name: &'a str,
    id_kind: &'a str,
    title: &'a str,
    rule_id: &'a str,
    summary: String,
}

impl TamperEvidence<'_> {
    fn into_finding(self) -> Finding {
        let record = self.record;
        Finding {
            organisation: None,
            id: format!(
                "fnd-etw-{}-{}-{}",
                self.id_kind,
                record.kernel_header_pid,
                record.timestamp.as_nanosecond()
            ),
            title: self.title.into(),
            class: FindingClass::Tamper,
            finding_class_other: None,
            severity: FindingSeverity::High,
            lifecycle: FindingLifecycle::Open,
            device_id: self.device_id.into(),
            device_name: self.device_name.into(),
            session_id: record.session_id.clone(),
            agent_name: record.agent_name.clone(),
            rule_id: Some(self.rule_id.into()),
            summary: self.summary,
            target: record.target.clone(),
            detected_at: record.timestamp,
        }
    }
}

/// P3: a user-mode provider event must carry the claimed process id its provider is declared
/// to carry, equal to the kernel-stamped header id, and a PowerShell event must come from a
/// PowerShell host. A provider that declares no claimed process id is checked on the header
/// and host alone.
pub(crate) fn user_mode_identity_finding(
    record: &RawEtwRecord,
    device_id: &str,
    device_name: &str,
) -> Option<Finding> {
    if record.provider.grade() != EtwProvenanceGrade::ObservedUser {
        return None;
    }
    let pid_mismatch = match record.claimed_pid {
        ClaimedPid::Claimed(claimed) => claimed != record.kernel_header_pid,
        ClaimedPid::Missing => true,
        ClaimedPid::NotCarried => false,
    };
    let host_mismatch = record.provider == EtwProviderKind::PowerShellScriptBlock
        && !is_powershell_host(&record.process_image);
    if !pid_mismatch && !host_mismatch {
        return None;
    }
    Some(
        TamperEvidence {
            record,
            device_id,
            device_name,
            id_kind: "spoof",
            title: "ETW user-mode provider PID or host mismatch",
            rule_id: "windows.etw.pid_validation",
            summary: format!(
                "User-mode ETW event rejected: provider={:?} kernel_pid={} claimed_pid={} image={}",
                record.provider,
                record.kernel_header_pid,
                match record.claimed_pid {
                    ClaimedPid::Claimed(pid) => pid.to_string(),
                    ClaimedPid::Missing => "missing".to_string(),
                    ClaimedPid::NotCarried => "not carried".to_string(),
                },
                record.process_image
            ),
        }
        .into_finding(),
    )
}

/// A Kernel-Process event that contradicts what the lineage knows: a creator that named a
/// parent other than itself (how `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` hides a child from a
/// lineage or plants one in it), or a start or stop for a member whose process is still
/// running (a user-mode provider registered under the kernel provider's GUID).
pub(crate) fn lineage_event_finding(
    record: &RawEtwRecord,
    device_id: &str,
    device_name: &str,
) -> Option<Finding> {
    let evidence = match record.lineage {
        LineageStanding::MemberWithForeignParent => TamperEvidence {
            record,
            device_id,
            device_name,
            id_kind: "parent-spoof",
            title: "Process start names a parent other than its creator",
            rule_id: "windows.etw.parent_spoof",
            summary: format!(
                "Kernel-Process start admitted to the agent lineage: creator_pid={} payload_parent_pid={} image={}",
                record.kernel_header_pid, record.parent_pid, record.process_image
            ),
        },
        LineageStanding::ForgedEvent => TamperEvidence {
            record,
            device_id,
            device_name,
            id_kind: "forged-process-event",
            title: "Process event contradicts a live process",
            rule_id: "windows.etw.forged_process_event",
            summary: format!(
                "Kernel-Process event {} rejected: it names a live process that started at another time, ends or replaces a running agent process, or carries no creation time to check; header_pid={} claimed_parent_pid={}",
                record.event_id, record.kernel_header_pid, record.parent_pid
            ),
        },
        LineageStanding::Outside | LineageStanding::Member => return None,
    };
    Some(evidence.into_finding())
}
