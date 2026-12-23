// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::sync::atomic::Ordering;

use windows_sys::Win32::System::Diagnostics::Etw::EVENT_RECORD;

use crate::etw::{ClaimedPid, EtwDecoderId, EtwProvenanceGrade, LineageStanding, RawEtwRecord};
use crate::win_etw::{EtwSharedQueue, ParsedGuid, filetime_to_timestamp};
use crate::win_etw_exits::ExitTime;
use crate::win_etw_lineage::{LineageAdmission, ProcessLineage, ProcessStart, StopOutcome};
use crate::win_etw_tdh::event_decoder;
use crate::win_etw_tdh_mof::DecodedEtwPayload;
use crate::win_process::WindowsProcessKey;
use crate::win_process_probe::{KeyLiveness, ProcessProbe, key_liveness, probe_process};

const KERNEL_PROCESS_START_EVENT_ID: u16 = 1;
const KERNEL_PROCESS_STOP_EVENT_ID: u16 = 2;

pub(crate) const fn from_win_guid(g: windows_sys::core::GUID) -> ParsedGuid {
    ParsedGuid {
        data1: g.data1,
        data2: g.data2,
        data3: g.data3,
        data4: g.data4,
    }
}

/// Turns one ETW record into a normalised record, or `None` when it is out of scope.
///
/// Lineage-only providers are filtered from the event header alone, before any payload
/// decode or process query. Process lineage is maintained from the Kernel-Process start and
/// stop events, never from per-event snapshots, and an image is read from the process only
/// for a surviving event whose lineage entry carries none.
pub(crate) fn handle_event_record(
    shared: &EtwSharedQueue,
    rec: &EVENT_RECORD,
) -> Option<RawEtwRecord> {
    let provider = from_win_guid(rec.EventHeader.ProviderId);
    let entry = shared
        .providers
        .iter()
        .find(|entry| entry.provider_guid == provider)?;
    let kind = entry.decoder_id;
    shared.event_count.fetch_add(1, Ordering::Relaxed);

    let header_pid = rec.EventHeader.ProcessId;
    let event_id = rec.EventHeader.EventDescriptor.Id;
    let event_ts_100ns = u64::try_from(rec.EventHeader.TimeStamp).unwrap_or(0);
    let lineage = &shared.lineage;

    if entry.agent_lineage_only && !lineage.is_member(header_pid, event_ts_100ns) {
        return None;
    }

    let decoded = event_decoder(kind)(rec);
    let process_event = match (kind, entry.grade) {
        (EtwDecoderId::KernelProcess, EtwProvenanceGrade::ObservedKernel) => Some(event_id),
        _ => None,
    };
    let subject_pid = if process_event.is_some() {
        decoded.claimed_pid.unwrap_or(header_pid)
    } else {
        header_pid
    };
    let standing = update_lineage(
        lineage,
        process_event,
        (header_pid, subject_pid),
        event_ts_100ns,
        &decoded,
    );
    let member = lineage.lookup(subject_pid, event_ts_100ns);

    let tracked_image = member
        .as_ref()
        .map(|m| m.image.clone())
        .filter(|image| !image.is_empty());
    let attr = crate::win_attribution::query_process_attribution_fields(subject_pid);
    let process_image = match (tracked_image, entry.grade) {
        (Some(image), _) => image,
        (None, EtwProvenanceGrade::ObservedUser) => attr.image_path.clone().unwrap_or_default(),
        (None, EtwProvenanceGrade::ObservedKernel) => decoded
            .process_image
            .clone()
            .or_else(|| attr.image_path.clone())
            .unwrap_or_default(),
    };
    let parent_pid = decoded
        .parent_pid
        .or_else(|| member.as_ref().map(|m| m.parent_pid))
        .unwrap_or(0);
    let user_sid = decoded.user_sid.clone().or(attr.user_sid);

    Some(RawEtwRecord {
        provider: kind,
        grade: entry.grade,
        agent_lineage_only: entry.agent_lineage_only,
        event_id,
        kernel_header_pid: header_pid,
        claimed_pid: ClaimedPid::from_payload(decoded.claimed_pid, entry.carries_claimed_pid),
        parent_pid,
        process_image,
        lineage: standing,
        target: decoded.build_target(kind, event_id),
        session_id: shared.session_id.clone(),
        agent_name: String::new(),
        timestamp: filetime_to_timestamp(rec.EventHeader.TimeStamp),
        user_sid,
        cwd: decoded.cwd,
        image_sha256: decoded.image_sha256,
        contained: attr.is_contained,
    })
}

/// The Kernel-Process provider is trusted by GUID alone, and a user-mode provider can register
/// under it, so an event that would end or replace a member is checked against the process by
/// handle (design 08 section 3.1). Only events for pids the lineage holds reach the handle,
/// so unrelated process traffic costs no syscall. `new_creation` is the creation time a start
/// event claims; a stop passes `None`.
fn names_a_running_member(lineage: &ProcessLineage, pid: u32, new_creation: Option<u64>) -> bool {
    new_creation.is_some_and(|creation| lineage.pins_pid_against(pid, creation))
        || lineage
            .live_keys(pid)
            .into_iter()
            .filter(|key| new_creation != Some(key.creation_time_100ns))
            .any(|key| key_liveness(key) == KeyLiveness::Running)
}

/// Classifies a Kernel-Process start. A start that would join the lineage must name a process
/// that exists with the creation time it claims (design 08 section 3.1):
/// - found with that creation time: recorded normally;
/// - gone (it exited before the event was read): kept as an exit-only entry with an open exit,
///   so its children still link through it;
/// - the pid now held by a process created after the claim: a real exit followed by pid reuse,
///   kept as an exit-only entry closed at the holder's creation;
/// - the pid held by a process created at or before the claim, or no creation time to check:
///   forged.
///
/// A confirmed start also ends any open exit-only entry for the same pid, which the pid's
/// reuse has made stale.
fn start_standing(
    lineage: &ProcessLineage,
    decoded: &DecodedEtwPayload,
    header_pid: u32,
    subject_pid: u32,
    event_ts_100ns: u64,
) -> LineageStanding {
    let claimed_creation = decoded.create_time_100ns;
    let create_time = claimed_creation.unwrap_or(event_ts_100ns);
    if names_a_running_member(lineage, subject_pid, Some(create_time)) {
        return LineageStanding::ForgedEvent;
    }
    let payload_parent = decoded.parent_pid.unwrap_or(0);
    let joins = lineage.would_admit(payload_parent, header_pid, create_time);
    let replaces_open_exit = lineage
        .open_exit_creations(subject_pid)
        .into_iter()
        .any(|created| created != create_time);
    let probe = match claimed_creation {
        Some(creation_time_100ns) if joins || replaces_open_exit => {
            Some(probe_process(WindowsProcessKey {
                pid: subject_pid,
                creation_time_100ns,
            }))
        }
        None if joins => return LineageStanding::ForgedEvent,
        _ => None,
    };
    if replaces_open_exit && matches!(probe, Some(ProcessProbe::Running | ProcessProbe::Exited)) {
        lineage.close_open_exits_for_reuse(subject_pid, create_time);
    }
    let exit = match probe {
        Some(ProcessProbe::Absent) if joins => Some(ExitTime::Open),
        Some(ProcessProbe::OtherCreation(holder)) if joins && holder > create_time => {
            Some(ExitTime::At(holder))
        }
        Some(ProcessProbe::OtherCreation(_)) if joins => return LineageStanding::ForgedEvent,
        _ => None,
    };
    let start = ProcessStart {
        pid: subject_pid,
        create_time_100ns: create_time,
        parent_pid: payload_parent,
        creator_pid: header_pid,
        image: decoded.process_image.clone().unwrap_or_default(),
    };
    let admission = match exit {
        Some(exit) => lineage.record_unobserved_start(start, exit),
        None => lineage.record_process_start(start),
    };
    let descended = admission != LineageAdmission::NotDescended;
    let names_foreign_parent = payload_parent != 0 && payload_parent != header_pid;
    match (lineage.is_member(subject_pid, create_time), descended) {
        (false, _) => LineageStanding::Outside,
        (true, true) if names_foreign_parent => LineageStanding::MemberWithForeignParent,
        (true, _) => LineageStanding::Member,
    }
}

fn update_lineage(
    lineage: &ProcessLineage,
    event_id: Option<u16>,
    (header_pid, subject_pid): (u32, u32),
    event_ts_100ns: u64,
    decoded: &DecodedEtwPayload,
) -> LineageStanding {
    let current = || {
        if lineage.is_member(subject_pid, event_ts_100ns) {
            LineageStanding::Member
        } else {
            LineageStanding::Outside
        }
    };
    match event_id {
        Some(KERNEL_PROCESS_START_EVENT_ID) => {
            start_standing(lineage, decoded, header_pid, subject_pid, event_ts_100ns)
        }
        Some(KERNEL_PROCESS_STOP_EVENT_ID) => {
            let standing = current();
            match lineage.record_stop(subject_pid, event_ts_100ns) {
                StopOutcome::StillRunning => LineageStanding::ForgedEvent,
                StopOutcome::Ended(_) => standing,
            }
        }
        _ => current(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etw::{EtwNormalizationOutcome, normalize_etw_record};
    use crate::win_etw::LiveWindowsEtwSource;
    use crate::win_process::WindowsProcessKey;
    use windows_sys::Win32::System::Diagnostics::Etw::{
        EVENT_HEADER, EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL, EVENT_HEADER_EXT_TYPE_PROV_TRAITS,
        EVENT_HEADER_EXTENDED_DATA_ITEM, EVENT_HEADER_FLAG_EXTENDED_INFO,
    };

    const TL_UNICODE: u8 = 1;
    const TL_UINT32: u8 = 8;
    const TL_FILETIME: u8 = 17;
    const TL_CHANNEL: u8 = 11;
    const TL_CHAIN: u8 = 0x80;
    const OUT_NONE: u8 = 0;

    struct TlEvent {
        record: EVENT_RECORD,
        _schema: Vec<u8>,
        _items: Vec<EVENT_HEADER_EXTENDED_DATA_ITEM>,
        _traits: Vec<u8>,
        _data: Vec<u8>,
    }

    struct TlField {
        name: &'static str,
        in_type: u8,
        data: Vec<u8>,
    }

    fn utf16z(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn u32_field(name: &'static str, value: u32) -> TlField {
        TlField {
            name,
            in_type: TL_UINT32,
            data: value.to_le_bytes().to_vec(),
        }
    }

    fn filetime_field(name: &'static str, value: u64) -> TlField {
        TlField {
            name,
            in_type: TL_FILETIME,
            data: value.to_le_bytes().to_vec(),
        }
    }

    fn text_field(name: &'static str, value: &str) -> TlField {
        TlField {
            name,
            in_type: TL_UNICODE,
            data: utf16z(value),
        }
    }

    /// Builds a self-describing TraceLogging record that the real TDH APIs decode.
    fn tl_event(
        provider: &ParsedGuid,
        header_pid: u32,
        event_id: u16,
        timestamp: u64,
        fields: &[TlField],
    ) -> TlEvent {
        let mut body = vec![0u8];
        body.extend_from_slice(b"GrdrTestEvent\0");
        let mut data = Vec::new();
        for field in fields {
            body.extend_from_slice(field.name.as_bytes());
            body.push(0);
            body.push(field.in_type | TL_CHAIN);
            body.push(OUT_NONE);
            data.extend_from_slice(&field.data);
        }
        let size = u16::try_from(body.len().saturating_add(2)).expect("schema size");
        let mut schema = size.to_le_bytes().to_vec();
        schema.extend_from_slice(&body);

        let mut traits_body = b"GrdrTestProvider\0".to_vec();
        let traits_size = u16::try_from(traits_body.len().saturating_add(2)).expect("traits size");
        let mut traits = traits_size.to_le_bytes().to_vec();
        traits.append(&mut traits_body);

        let schema_item = EVENT_HEADER_EXTENDED_DATA_ITEM {
            ExtType: u16::try_from(EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL).expect("ext type"),
            DataSize: u16::try_from(schema.len()).expect("schema len"),
            DataPtr: schema.as_ptr() as u64,
            ..Default::default()
        };
        let traits_item = EVENT_HEADER_EXTENDED_DATA_ITEM {
            ExtType: u16::try_from(EVENT_HEADER_EXT_TYPE_PROV_TRAITS).expect("ext type"),
            DataSize: u16::try_from(traits.len()).expect("traits len"),
            DataPtr: traits.as_ptr() as u64,
            ..Default::default()
        };
        let mut items = vec![traits_item, schema_item];

        let mut record = EVENT_RECORD::default();
        record.EventHeader.ProviderId = windows_sys::core::GUID {
            data1: provider.data1,
            data2: provider.data2,
            data3: provider.data3,
            data4: provider.data4,
        };
        record.EventHeader.Size =
            u16::try_from(std::mem::size_of::<EVENT_HEADER>()).expect("header size");
        record.EventHeader.ProcessId = header_pid;
        record.EventHeader.TimeStamp = i64::try_from(timestamp).expect("timestamp");
        record.EventHeader.Flags = u16::try_from(EVENT_HEADER_FLAG_EXTENDED_INFO).expect("flag");
        record.EventHeader.EventDescriptor.Id = event_id;
        record.EventHeader.EventDescriptor.Channel = TL_CHANNEL;
        record.ExtendedDataCount = 2;
        record.ExtendedData = items.as_mut_ptr();
        record.UserDataLength = u16::try_from(data.len()).expect("user data len");
        record.UserData = data.as_mut_ptr().cast();
        TlEvent {
            record,
            _schema: schema,
            _items: items,
            _traits: traits,
            _data: data,
        }
    }

    fn provider_guid(kind: EtwDecoderId) -> ParsedGuid {
        let descriptor = crate::default_etw_session_descriptor().expect("embedded ETW sources");
        let spec = descriptor
            .providers
            .iter()
            .find(|spec| spec.decoder_id == kind)
            .expect("default provider");
        spec.provider_guid
    }

    #[test]
    fn signed_additional_source_is_enabled_with_its_own_event_settings() {
        use crate::etw_manifest::tests::{ADDED_GUID, signed_sources_with_added_provider};
        use crate::win_etw::{EtwSessionState, parse_guid_str};

        let guid = parse_guid_str(ADDED_GUID).expect("additional provider GUID");
        let event = tl_event(
            &guid,
            100,
            12,
            133_000_000_000_000_000,
            &[text_field("FileName", r"C:\example.txt")],
        );
        let default = LiveWindowsEtwSource::with_trusted_hints().expect("default sources");
        assert!(handle_event_record(&default.shared, &event.record).is_none());

        let mut descriptor = signed_sources_with_added_provider();
        let source = LiveWindowsEtwSource::new(descriptor.clone()).expect("configured sources");
        let record =
            handle_event_record(&source.shared, &event.record).expect("added provider decoded");
        assert_eq!(record.target, r"C:\example.txt");
        assert_eq!(record.grade, EtwProvenanceGrade::ObservedUser);
        assert_eq!(record.lineage, LineageStanding::Outside);
        assert_eq!(record.claimed_pid, ClaimedPid::Missing);
        assert!(matches!(
            normalize_etw_record(&record, "dev", "host"),
            EtwNormalizationOutcome::TamperFinding(_)
        ));

        let matching_pid = tl_event(
            &guid,
            100,
            12,
            133_000_000_000_000_000,
            &[
                u32_field("ProcessID", 100),
                text_field("FileName", r"C:\allowed.txt"),
            ],
        );
        let ok_record = handle_event_record(&source.shared, &matching_pid.record)
            .expect("matching pid decoded");
        assert_eq!(ok_record.claimed_pid, ClaimedPid::Claimed(100));
        assert!(matches!(
            normalize_etw_record(&ok_record, "dev", "host"),
            EtwNormalizationOutcome::Attempt(_)
        ));

        let added = descriptor
            .providers()
            .iter()
            .find(|provider| provider.provider_guid == guid)
            .expect("additional provider")
            .clone();
        descriptor.providers = [added].into();
        descriptor.session_name.push_str("-manifest-test");
        descriptor.session_guid =
            parse_guid_str("12415205-7adf-4a0f-8b7e-87dc20f5e3d6").expect("test session GUID");
        let mut source = LiveWindowsEtwSource::new(descriptor).expect("additional source");
        let status = source
            .start_session()
            .expect("trace starts or reports limited privileges");
        println!(
            "ETW session {:?}: {} enabled, {} failed",
            status.session_state, status.enabled_providers, status.failed_providers
        );
        if status.session_state == EtwSessionState::Running {
            assert_eq!(status.enabled_providers, 1);
            assert_eq!(status.failed_providers, 0);
        } else {
            assert_eq!(
                status.session_state,
                EtwSessionState::DegradedUnprivilegedW0
            );
        }
    }

    #[test]
    fn real_tdh_decodes_process_start_properties_from_a_tracelogging_record() {
        let guid = provider_guid(EtwDecoderId::KernelProcess);
        let event = tl_event(
            &guid,
            100,
            KERNEL_PROCESS_START_EVENT_ID,
            5_000,
            &[
                u32_field("ProcessID", 4242),
                u32_field("ParentProcessID", 100),
                filetime_field("CreateTime", 4_000),
                text_field("ImageName", r"C:\Tools\git.exe"),
            ],
        );
        let decoded = event_decoder(EtwDecoderId::KernelProcess)(&event.record);
        assert!(
            decoded.decoded_via_tdh,
            "must go through TdhGetEventInformation"
        );
        assert_eq!(decoded.claimed_pid, Some(4242));
        assert_eq!(decoded.parent_pid, Some(100));
        assert_eq!(decoded.create_time_100ns, Some(4_000));
        assert_eq!(decoded.process_image.as_deref(), Some(r"C:\Tools\git.exe"));
    }

    fn spawn_child() -> (std::process::Child, WindowsProcessKey) {
        let child = std::process::Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn child");
        let key = live_key(child.id());
        (child, key)
    }

    #[test]
    fn lineage_follows_real_process_start_and_stop_events_and_filters_before_decode() {
        let source = LiveWindowsEtwSource::with_trusted_hints().expect("limits");
        let shared = &source.shared;
        shared.lineage.track_root(
            WindowsProcessKey {
                pid: 100,
                creation_time_100ns: 1_000,
            },
            "agent.exe".into(),
        );
        let process = provider_guid(EtwDecoderId::KernelProcess);
        let file = provider_guid(EtwDecoderId::KernelFile);
        let (mut child, key) = spawn_child();
        let (pid, created) = (key.pid, key.creation_time_100ns);

        let start = tl_event(
            &process,
            100,
            KERNEL_PROCESS_START_EVENT_ID,
            created.saturating_add(1_000_000),
            &[
                u32_field("ProcessID", pid),
                u32_field("ParentProcessID", 100),
                filetime_field("CreateTime", created),
                text_field("ImageName", r"C:\Tools\git.exe"),
            ],
        );
        let started = handle_event_record(shared, &start.record).expect("process record");
        assert_eq!(started.lineage, LineageStanding::Member);
        assert_eq!(started.claimed_pid, ClaimedPid::Claimed(pid));
        let at = created.saturating_add(2_000_000);
        assert!(shared.lineage.is_member(pid, at));

        let member_file = tl_event(
            &file,
            pid,
            12,
            at,
            &[text_field("FileName", r"C:\work\a.txt")],
        );
        let kept = handle_event_record(shared, &member_file.record).expect("lineage file event");
        assert_eq!(kept.target, r"C:\work\a.txt");
        assert_eq!(kept.process_image, r"C:\Tools\git.exe");

        let stranger_file = tl_event(
            &file,
            999,
            12,
            at,
            &[text_field("FileName", r"C:\other\b.txt")],
        );
        assert!(handle_event_record(shared, &stranger_file.record).is_none());

        child.kill().expect("kill child");
        child.wait().expect("reap child");
        let exit_at = created.saturating_add(3_000_000);
        let stop = tl_event(
            &process,
            pid,
            KERNEL_PROCESS_STOP_EVENT_ID,
            exit_at,
            &[u32_field("ProcessID", pid)],
        );
        let stopped = handle_event_record(shared, &stop.record).expect("stop record");
        assert_eq!(stopped.lineage, LineageStanding::Member);
        let later = created.saturating_add(4_000_000);
        assert!(!shared.lineage.is_member(pid, later));
        let after_exit = tl_event(
            &file,
            pid,
            12,
            later,
            &[text_field("FileName", r"C:\work\a.txt")],
        );
        assert!(handle_event_record(shared, &after_exit.record).is_none());
        assert!(
            handle_event_record(shared, &member_file.record).is_some(),
            "events stamped before the exit stay attributed"
        );
    }

    fn source_tracking(pid: u32, image: &str) -> LiveWindowsEtwSource {
        let source = LiveWindowsEtwSource::with_trusted_hints().expect("limits");
        source.shared.lineage.track_root(
            WindowsProcessKey {
                pid,
                creation_time_100ns: 1_000,
            },
            image.into(),
        );
        source
    }

    fn process_start_event(
        creator_pid: u32,
        child: WindowsProcessKey,
        payload_parent: u32,
    ) -> TlEvent {
        tl_event(
            &provider_guid(EtwDecoderId::KernelProcess),
            creator_pid,
            KERNEL_PROCESS_START_EVENT_ID,
            child.creation_time_100ns.saturating_add(1_000_000),
            &[
                u32_field("ProcessID", child.pid),
                u32_field("ParentProcessID", payload_parent),
                filetime_field("CreateTime", child.creation_time_100ns),
                text_field("ImageName", r"C:\Tools\payload.exe"),
            ],
        )
    }

    #[test]
    fn user_mode_event_without_a_claimed_pid_is_kept_not_flagged_as_tamper() {
        let source = source_tracking(777, "node.exe");
        let dns = provider_guid(EtwDecoderId::DnsClient);
        let event = tl_event(&dns, 777, 3008, 6_000, &[text_field("QueryName", "x.test")]);
        let record = handle_event_record(&source.shared, &event.record).expect("user record");
        assert_eq!(record.claimed_pid, ClaimedPid::NotCarried);
        assert_eq!(
            record.process_image, "node.exe",
            "image comes from the lineage"
        );
        assert!(matches!(
            normalize_etw_record(&record, "dev", "host"),
            EtwNormalizationOutcome::Attempt(_)
        ));
    }

    #[test]
    fn user_mode_event_from_outside_the_lineage_is_dropped_from_the_header_alone() {
        let source = source_tracking(777, "node.exe");
        let dns = provider_guid(EtwDecoderId::DnsClient);
        let event = tl_event(&dns, 999, 3008, 6_000, &[text_field("QueryName", "x.test")]);
        assert!(handle_event_record(&source.shared, &event.record).is_none());
    }

    #[test]
    fn powershell_event_from_a_non_powershell_lineage_member_is_tamper() {
        let ps = provider_guid(EtwDecoderId::PowerShellScriptBlock);
        let event = tl_event(
            &ps,
            777,
            4104,
            6_000,
            &[text_field("ScriptBlockText", "ls")],
        );

        let host = source_tracking(777, r"C:\Windows\System32\pwsh.exe");
        let record = handle_event_record(&host.shared, &event.record).expect("host record");
        assert!(matches!(
            normalize_etw_record(&record, "dev", "host"),
            EtwNormalizationOutcome::Attempt(_)
        ));

        let impostor = source_tracking(777, r"C:\Tools\node.exe");
        let record = handle_event_record(&impostor.shared, &event.record).expect("impostor");
        assert!(matches!(
            normalize_etw_record(&record, "dev", "host"),
            EtwNormalizationOutcome::TamperFinding(_)
        ));
    }

    #[test]
    fn child_naming_a_foreign_parent_joins_through_its_creator_and_raises_a_finding() {
        let source = source_tracking(100, "agent.exe");
        let child = live_key(std::process::id());
        let start = process_start_event(100, child, 4);
        let record = handle_event_record(&source.shared, &start.record).expect("start record");
        assert_eq!(record.lineage, LineageStanding::MemberWithForeignParent);
        assert!(
            source
                .shared
                .lineage
                .is_member(child.pid, child.creation_time_100ns)
        );
        assert!(matches!(
            normalize_etw_record(&record, "dev", "host"),
            EtwNormalizationOutcome::AttemptWithTamper(_, f)
                if f.rule_id.as_deref() == Some("windows.etw.parent_spoof")
        ));
    }

    #[test]
    fn foreign_creator_naming_a_member_parent_is_admitted_and_flagged() {
        let source = source_tracking(100, "agent.exe");
        let start = process_start_event(4, live_key(std::process::id()), 100);
        let record = handle_event_record(&source.shared, &start.record).expect("start record");
        assert_eq!(record.lineage, LineageStanding::MemberWithForeignParent);
    }

    #[test]
    fn starts_for_processes_that_do_not_exist_take_no_live_slot() {
        let source = source_tracking(100, "agent.exe");
        let before = source.shared.lineage.len();
        let saturations = source.shared.lineage.saturation_count();
        for fake_pid in 900_000..900_010 {
            let ghost = WindowsProcessKey {
                pid: fake_pid,
                creation_time_100ns: 123_456_789,
            };
            let start = process_start_event(100, ghost, 100);
            let record = handle_event_record(&source.shared, &start.record).expect("start record");
            assert_eq!(record.lineage, LineageStanding::Member);
            assert!(source.shared.lineage.live_keys(fake_pid).is_empty());
        }
        assert_eq!(source.shared.lineage.len(), before);
        assert_eq!(source.shared.lineage.saturation_count(), saturations);
        assert!(!source.shared.lineage.needs_rebuild());
    }

    fn start_of(child: WindowsProcessKey, creator_pid: u32, parent_pid: u32) -> TlEvent {
        process_start_event(creator_pid, child, parent_pid)
    }

    fn exited_intermediate_links_its_grandchild(hold_handle: bool) {
        let source = source_tracking(100, "agent.exe");
        let (mut intermediate, middle) = spawn_child();
        let (mut grandchild, leaf) = spawn_child();
        intermediate.kill().expect("kill intermediate");
        intermediate.wait().expect("reap intermediate");
        if !hold_handle {
            drop(intermediate);
        }

        let middle_start = start_of(middle, 100, 100);
        let record = handle_event_record(&source.shared, &middle_start.record).expect("middle");
        assert_eq!(record.lineage, LineageStanding::Member, "not forged");
        let leaf_start = start_of(leaf, middle.pid, middle.pid);
        let record = handle_event_record(&source.shared, &leaf_start.record).expect("leaf");
        assert_eq!(record.lineage, LineageStanding::Member);
        let later = leaf.creation_time_100ns.saturating_add(2_000_000);
        assert!(source.shared.lineage.is_member(leaf.pid, later));

        grandchild.kill().expect("kill grandchild");
        grandchild.wait().expect("reap grandchild");
    }

    #[test]
    fn an_exited_intermediate_still_links_its_grandchild_with_a_held_handle() {
        exited_intermediate_links_its_grandchild(true);
    }

    #[test]
    fn an_exited_intermediate_still_links_its_grandchild_without_a_handle() {
        exited_intermediate_links_its_grandchild(false);
    }

    #[test]
    fn a_short_lived_childs_events_before_its_exit_stay_attributed() {
        let source = source_tracking(100, "agent.exe");
        let (mut child, key) = spawn_child();
        child.kill().expect("kill child");
        child.wait().expect("reap child");
        drop(child);

        let start = start_of(key, 100, 100);
        handle_event_record(&source.shared, &start.record).expect("start record");
        let file = provider_guid(EtwDecoderId::KernelFile);
        let at = key.creation_time_100ns.saturating_add(2_000_000);
        let dns = tl_event(
            &file,
            key.pid,
            12,
            at,
            &[text_field("FileName", r"C:\work\short.txt")],
        );
        let kept = handle_event_record(&source.shared, &dns.record).expect("kept");
        assert_eq!(kept.process_image, r"C:\Tools\payload.exe");

        let exit_at = key.creation_time_100ns.saturating_add(3_000_000);
        let stop = process_stop_event(key.pid, exit_at);
        let stopped = handle_event_record(&source.shared, &stop.record).expect("stop record");
        assert_eq!(stopped.lineage, LineageStanding::Member);
        assert!(handle_event_record(&source.shared, &dns.record).is_some());
    }

    #[test]
    fn a_start_for_a_real_process_with_the_wrong_creation_time_is_forged() {
        let source = source_tracking(100, "agent.exe");
        let real = live_key(std::process::id());
        let wrong = WindowsProcessKey {
            pid: real.pid,
            creation_time_100ns: real.creation_time_100ns.saturating_add(50_000_000),
        };
        let start = process_start_event(100, wrong, 100);
        let record = handle_event_record(&source.shared, &start.record).expect("start record");
        assert_eq!(record.lineage, LineageStanding::ForgedEvent);
        assert!(source.shared.lineage.live_keys(real.pid).is_empty());
    }

    #[test]
    fn an_exit_followed_by_pid_reuse_still_links_the_exited_childs_child() {
        let source = source_tracking(100, "agent.exe");
        let (mut grandchild, leaf) = spawn_child();
        let (mut holder, reused) = spawn_child();
        let claimed = WindowsProcessKey {
            pid: reused.pid,
            creation_time_100ns: leaf.creation_time_100ns.saturating_sub(10_000_000),
        };

        let exited_start = start_of(claimed, 100, 100);
        let record = handle_event_record(&source.shared, &exited_start.record).expect("start");
        assert_eq!(
            record.lineage,
            LineageStanding::Member,
            "a reuse is not forged"
        );
        assert!(source.shared.lineage.live_keys(reused.pid).is_empty());

        let leaf_start = start_of(leaf, reused.pid, reused.pid);
        let record = handle_event_record(&source.shared, &leaf_start.record).expect("leaf");
        assert_eq!(record.lineage, LineageStanding::Member);
        assert!(
            source
                .shared
                .lineage
                .is_member(leaf.pid, leaf.creation_time_100ns.saturating_add(2_000_000))
        );

        for child in [&mut grandchild, &mut holder] {
            child.kill().expect("kill");
            child.wait().expect("reap");
        }
    }

    #[test]
    fn a_holder_created_before_the_claim_stays_forged() {
        let source = source_tracking(100, "agent.exe");
        let holder = live_key(std::process::id());
        let claimed = WindowsProcessKey {
            pid: holder.pid,
            creation_time_100ns: holder.creation_time_100ns.saturating_add(10_000_000),
        };
        let start = start_of(claimed, 100, 100);
        let record = handle_event_record(&source.shared, &start.record).expect("start");
        assert_eq!(record.lineage, LineageStanding::ForgedEvent);
    }

    #[test]
    fn a_confirmed_start_closes_an_open_exit_entry_for_the_same_pid() {
        let source = source_tracking(100, "agent.exe");
        let real = live_key(std::process::id());
        let stale = real.creation_time_100ns.saturating_sub(50_000_000);
        source.shared.lineage.record_unobserved_start(
            ProcessStart {
                pid: real.pid,
                create_time_100ns: stale,
                parent_pid: 100,
                creator_pid: 100,
                image: "gone.exe".into(),
            },
            ExitTime::Open,
        );
        assert_eq!(
            source.shared.lineage.open_exit_creations(real.pid),
            vec![stale]
        );

        let start = start_of(real, 100, 100);
        handle_event_record(&source.shared, &start.record).expect("start");
        assert!(
            source
                .shared
                .lineage
                .open_exit_creations(real.pid)
                .is_empty()
        );
    }

    #[test]
    fn a_stop_for_an_unobserved_exit_does_not_make_it_safe_to_evict() {
        let source = source_tracking(100, "agent.exe");
        let capacity = crate::sensor_limits::windows_sensor_limits()
            .expect("limits")
            .etw_agent_keys_max;
        let ghost = |pid: u32| WindowsProcessKey {
            pid,
            creation_time_100ns: 123_456_789,
        };

        let first = start_of(ghost(900_000), 100, 100);
        handle_event_record(&source.shared, &first.record).expect("first ghost");
        let stop = process_stop_event(900_000, 200_000_000);
        handle_event_record(&source.shared, &stop.record).expect("stop for the ghost");
        assert!(!source.shared.lineage.needs_rebuild());

        for offset in 1..=u32::try_from(capacity).expect("capacity fits") {
            let flood = start_of(ghost(900_000 + offset), 100, 100);
            handle_event_record(&source.shared, &flood.record).expect("flood start");
        }
        assert!(
            source.shared.lineage.needs_rebuild(),
            "a flood after a forged stop still overflows, so a rebuild recovers descendants"
        );
    }

    #[test]
    fn a_forged_early_stop_cannot_shorten_a_members_lifetime() {
        let (mut parent, member) = spawn_child();
        let source = source_tracking_key(member);
        let (mut grandchild, leaf) = spawn_child();
        let early = member.creation_time_100ns.saturating_add(1);

        let forged = process_stop_event(member.pid, early);
        let record = handle_event_record(&source.shared, &forged.record).expect("stop");
        assert_eq!(
            record.lineage,
            LineageStanding::ForgedEvent,
            "the member is still running"
        );

        parent.kill().expect("kill member");
        parent.wait().expect("reap member");
        let again = process_stop_event(member.pid, early);
        let record = handle_event_record(&source.shared, &again.record).expect("stop");
        assert_eq!(record.lineage, LineageStanding::Member);

        let leaf_start = start_of(leaf, member.pid, member.pid);
        let record = handle_event_record(&source.shared, &leaf_start.record).expect("leaf");
        assert_eq!(record.lineage, LineageStanding::Member);
        assert_eq!(source.shared.lineage.live_keys(leaf.pid), vec![leaf]);

        grandchild.kill().expect("kill grandchild");
        grandchild.wait().expect("reap grandchild");
    }

    #[test]
    fn running_out_of_process_handles_overflows_at_event_level() {
        use crate::win_etw_handles::WindowsProcessHandles;

        let capacity = crate::sensor_limits::windows_sensor_limits()
            .expect("limits")
            .etw_agent_keys_max;
        let lineage =
            ProcessLineage::with_handles(capacity, 0, Box::new(WindowsProcessHandles::new(1)));
        let source = LiveWindowsEtwSource::with_lineage(
            crate::default_etw_session_descriptor().expect("embedded ETW sources"),
            lineage,
        )
        .expect("source");
        let root = live_key(std::process::id());
        source.shared.lineage.track_root(root, "agent.exe".into());
        assert!(!source.shared.lineage.needs_rebuild());

        let (mut child, key) = spawn_child();
        let start = start_of(key, root.pid, root.pid);
        let record = handle_event_record(&source.shared, &start.record).expect("start");
        assert_eq!(record.lineage, LineageStanding::Member);
        assert!(
            source.shared.lineage.needs_rebuild(),
            "the handle table was full, so the lineage fails closed"
        );
        child.kill().expect("kill");
        child.wait().expect("reap");
    }

    #[test]
    fn a_start_naming_a_pid_the_lineage_holds_a_handle_on_is_forged_even_after_it_exits() {
        let (mut parent, member) = spawn_child();
        let source = source_tracking_key(member);
        parent.kill().expect("kill member");
        parent.wait().expect("reap member");

        let wrong = WindowsProcessKey {
            pid: member.pid,
            creation_time_100ns: member.creation_time_100ns.saturating_add(50_000_000),
        };
        let start = start_of(wrong, member.pid, member.pid);
        let record = handle_event_record(&source.shared, &start.record).expect("start");
        assert_eq!(record.lineage, LineageStanding::ForgedEvent);
        assert_eq!(
            source.shared.lineage.live_keys(member.pid),
            vec![member],
            "the held member was not dropped"
        );
    }

    #[test]
    fn a_future_stamped_event_cannot_make_confirmed_exits_look_settled() {
        use crate::win_etw_handles::TrustedHints;

        let lineage = ProcessLineage::with_handles(2, 300_000_000, Box::new(TrustedHints));
        let source = LiveWindowsEtwSource::with_lineage(
            crate::default_etw_session_descriptor().expect("embedded ETW sources"),
            lineage,
        )
        .expect("source");
        source.shared.lineage.track_root(
            WindowsProcessKey {
                pid: 100,
                creation_time_100ns: 1_000,
            },
            "agent.exe".into(),
        );
        let file = provider_guid(EtwDecoderId::KernelFile);
        let future = tl_event(
            &file,
            100,
            12,
            9_000_000_000_000_000_000,
            &[text_field("FileName", r"C:\work\future.txt")],
        );
        handle_event_record(&source.shared, &future.record);

        for _ in 0..3 {
            let (mut child, key) = spawn_child();
            let start = start_of(key, 100, 100);
            handle_event_record(&source.shared, &start.record).expect("start");
            child.kill().expect("kill");
            child.wait().expect("reap");
            let stop =
                process_stop_event(key.pid, key.creation_time_100ns.saturating_add(1_000_000));
            handle_event_record(&source.shared, &stop.record).expect("stop");
        }
        assert!(
            source.shared.lineage.needs_rebuild(),
            "the third exit pushed out one retired moments ago, on the sensor's own clock"
        );
    }

    #[test]
    fn a_start_with_no_create_time_cannot_be_checked_and_is_forged() {
        let source = source_tracking(100, "agent.exe");
        let real = live_key(std::process::id());
        let start = tl_event(
            &provider_guid(EtwDecoderId::KernelProcess),
            100,
            KERNEL_PROCESS_START_EVENT_ID,
            real.creation_time_100ns.saturating_add(1_000_000),
            &[
                u32_field("ProcessID", real.pid),
                u32_field("ParentProcessID", 100),
                text_field("ImageName", r"C:\Tools\payload.exe"),
            ],
        );
        let record = handle_event_record(&source.shared, &start.record).expect("start record");
        assert_eq!(record.lineage, LineageStanding::ForgedEvent);
    }

    fn live_key(pid: u32) -> WindowsProcessKey {
        let (creation_time_100ns, _) = crate::win_process::query_process_identity_fields(pid);
        assert_ne!(creation_time_100ns, 0, "process {pid} is queryable");
        WindowsProcessKey {
            pid,
            creation_time_100ns,
        }
    }

    fn source_tracking_key(key: WindowsProcessKey) -> LiveWindowsEtwSource {
        let source = LiveWindowsEtwSource::with_default_descriptor().expect("limits");
        source.shared.lineage.track_root(key, "agent.exe".into());
        source
    }

    fn process_stop_event(pid: u32, timestamp: u64) -> TlEvent {
        tl_event(
            &provider_guid(EtwDecoderId::KernelProcess),
            pid,
            KERNEL_PROCESS_STOP_EVENT_ID,
            timestamp,
            &[u32_field("ProcessID", pid)],
        )
    }

    #[test]
    fn a_forged_stop_for_a_running_member_is_ignored_and_raises_a_finding() {
        let key = live_key(std::process::id());
        let source = source_tracking_key(key);
        let later = key.creation_time_100ns.saturating_add(10_000_000);
        let stop = process_stop_event(key.pid, later);
        let record = handle_event_record(&source.shared, &stop.record).expect("stop record");
        assert_eq!(record.lineage, LineageStanding::ForgedEvent);
        assert!(
            source.shared.lineage.is_member(key.pid, later),
            "still a member"
        );
        assert_eq!(source.shared.lineage.live_keys(key.pid), vec![key]);
        assert!(matches!(
            normalize_etw_record(&record, "dev", "host"),
            EtwNormalizationOutcome::AttemptWithTamper(_, f)
                if f.rule_id.as_deref() == Some("windows.etw.forged_process_event")
        ));
    }

    #[test]
    fn a_forged_start_with_another_creation_time_cannot_replace_a_running_member() {
        let key = live_key(std::process::id());
        let source = source_tracking_key(key);
        let forged_creation = key.creation_time_100ns.saturating_add(1_000_000_000_000);
        let start = tl_event(
            &provider_guid(EtwDecoderId::KernelProcess),
            key.pid,
            KERNEL_PROCESS_START_EVENT_ID,
            forged_creation,
            &[
                u32_field("ProcessID", key.pid),
                u32_field("ParentProcessID", key.pid),
                filetime_field("CreateTime", forged_creation),
                text_field("ImageName", r"C:\Tools\fake.exe"),
            ],
        );
        let record = handle_event_record(&source.shared, &start.record).expect("start record");
        assert_eq!(record.lineage, LineageStanding::ForgedEvent);
        assert_eq!(
            source.shared.lineage.live_keys(key.pid),
            vec![key],
            "the real entry survives"
        );
    }

    #[test]
    fn a_real_stop_for_an_exited_member_is_honoured() {
        let mut child = std::process::Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn child");
        let key = live_key(child.id());
        let source = source_tracking_key(key);
        child.kill().expect("kill child");
        child.wait().expect("reap child");

        let later = key.creation_time_100ns.saturating_add(10_000_000);
        let stop = process_stop_event(key.pid, later);
        let record = handle_event_record(&source.shared, &stop.record).expect("stop record");
        assert_eq!(record.lineage, LineageStanding::Member);
        assert!(source.shared.lineage.live_keys(key.pid).is_empty());
    }

    #[test]
    fn honest_child_and_unrelated_process_raise_no_parent_finding() {
        let source = source_tracking(100, "agent.exe");
        let me = live_key(std::process::id());
        let honest = process_start_event(100, me, 100);
        let record = handle_event_record(&source.shared, &honest.record).expect("honest");
        assert_eq!(record.lineage, LineageStanding::Member);

        let unrelated_pid = if me.pid == 900_000 { 900_004 } else { 900_000 };
        let unrelated = process_start_event(
            4,
            WindowsProcessKey {
                pid: unrelated_pid,
                creation_time_100ns: 5_000,
            },
            8,
        );
        let record = handle_event_record(&source.shared, &unrelated.record).expect("unrelated");
        assert_eq!(record.lineage, LineageStanding::Outside);
    }
}
