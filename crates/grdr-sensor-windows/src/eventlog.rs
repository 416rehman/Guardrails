// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

#[cfg(windows)]
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::Mutex;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use grdr_model::{Finding, FindingClass, FindingLifecycle, FindingSeverity};

use crate::WindowsSensorError;
use crate::etw::EtwProvenanceGrade;
use crate::powershell::{RawScriptBlockEvent, parse_ps4104_event_xml};
use crate::sensor_limits::windows_sensor_limits;
use crate::sysmon::{SysmonNormalizationOutcome, parse_sysmon_event_xml, parse_windows_event_xml};
use crate::win_etw::timestamp_to_filetime;
use crate::win_etw_lineage::ProcessLineage;
use crate::win_process::WindowsProcessKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventLogChannelKind {
    PowerShellOperational,
    SysmonOperational,
    AgentConnectorFilesAdmin,
    AgentConnectorFilesOperational,
    AgentConnectorFileSearchAdmin,
    AgentConnectorFileSearchOperational,
    AgentConnectorSettingsAdmin,
    AgentConnectorSettingsOperational,
    AiModelContextProtocolOperational,
    AiModelContextProtocolAdmin,
    AgenticPlatformIsoEnvBroker,
    WindowsMcpRegistryApplication,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventLogSubscriptionState {
    NotStarted,
    Active,
    ChannelAbsent,
    PermissionDenied,
    Faulted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelProbeStatus {
    pub kind: EventLogChannelKind,
    pub channel_path: &'static str,
    pub state: EventLogSubscriptionState,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinAiChannelRecord {
    pub channel: EventLogChannelKind,
    pub event_id: u16,
    pub system_pid: u32,
    pub provenance: EtwProvenanceGrade,
    pub inventory_kind: String,
    pub could_not_look_reason: Option<String>,
    pub raw_payload: String,
    pub timestamp: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapturedWindowsEvent {
    PowerShellScriptBlock(RawScriptBlockEvent),
    Sysmon(Box<SysmonNormalizationOutcome>),
    WinAiChannel(WinAiChannelRecord),
}

pub struct LiveWindowsEventLogCollector {
    lineage: Arc<ProcessLineage>,
    expected_sysmon_pid: Mutex<Option<WindowsProcessKey>>,
    statuses: Vec<ChannelProbeStatus>,
    #[cfg(windows)]
    shared: Arc<crate::win_eventlog_sys::EvtSharedQueue>,
    #[cfg(windows)]
    subscriptions: Vec<crate::win_eventlog_sys::WinEvtSubscription>,
}

impl EventLogChannelKind {
    pub const fn all() -> &'static [Self] {
        &[
            Self::PowerShellOperational,
            Self::SysmonOperational,
            Self::AgentConnectorFilesAdmin,
            Self::AgentConnectorFilesOperational,
            Self::AgentConnectorFileSearchAdmin,
            Self::AgentConnectorFileSearchOperational,
            Self::AgentConnectorSettingsAdmin,
            Self::AgentConnectorSettingsOperational,
            Self::AiModelContextProtocolOperational,
            Self::AiModelContextProtocolAdmin,
            Self::AgenticPlatformIsoEnvBroker,
            Self::WindowsMcpRegistryApplication,
        ]
    }

    pub const fn channel_path(self) -> &'static str {
        match self {
            Self::PowerShellOperational => "Microsoft-Windows-PowerShell/Operational",
            Self::SysmonOperational => "Microsoft-Windows-Sysmon/Operational",
            Self::AgentConnectorFilesAdmin => "Microsoft-Windows-AgentConnector-FilesAgent/Admin",
            Self::AgentConnectorFilesOperational => {
                "Microsoft-Windows-AgentConnector-FilesAgent/Operational"
            }
            Self::AgentConnectorFileSearchAdmin => {
                "Microsoft-Windows-AgentConnector-FileSearch/Admin"
            }
            Self::AgentConnectorFileSearchOperational => {
                "Microsoft-Windows-AgentConnector-FileSearch/Operational"
            }
            Self::AgentConnectorSettingsAdmin => "Microsoft-Windows-AgentConnector-Settings/Admin",
            Self::AgentConnectorSettingsOperational => {
                "Microsoft-Windows-AgentConnector-Settings/Operational"
            }
            Self::AiModelContextProtocolOperational => {
                "Microsoft-Windows-AI-ModelContextProtocol/Operational"
            }
            Self::AiModelContextProtocolAdmin => "Microsoft-Windows-AI-ModelContextProtocol/Admin",
            Self::AgenticPlatformIsoEnvBroker => {
                "Microsoft-Windows-AgenticPlatform-IsoEnvBroker/Operational"
            }
            Self::WindowsMcpRegistryApplication => "Application",
        }
    }

    pub const fn xpath_query(self) -> Option<&'static str> {
        match self {
            Self::PowerShellOperational => Some("*[System[(EventID=4104)]]"),
            Self::SysmonOperational => Some(
                "*[System[(EventID=1 or EventID=3 or EventID=7 or EventID=11 or EventID=12 or EventID=13 or EventID=14 or EventID=22)]]",
            ),
            Self::WindowsMcpRegistryApplication => {
                Some("*[System[Provider[@Name='Windows Mcp Registry']]]")
            }
            _ => None,
        }
    }
}

impl LiveWindowsEventLogCollector {
    pub fn new() -> Result<Self, WindowsSensorError> {
        let lineage = ProcessLineage::from_limits(windows_sensor_limits()?)?;
        Self::with_lineage(Arc::new(lineage))
    }

    /// Shares the lineage the ETW session maintains, so event-log records from agent
    /// descendants are attributed the same way as ETW events.
    pub fn with_lineage(lineage: Arc<ProcessLineage>) -> Result<Self, WindowsSensorError> {
        #[cfg(windows)]
        let queue_cap = windows_sensor_limits()?.eventlog_xml_queue_max;
        Ok(Self {
            lineage,
            expected_sysmon_pid: Mutex::new(crate::sysmon::detect_sysmon_key()),
            statuses: Vec::new(),
            #[cfg(windows)]
            shared: Arc::new(crate::win_eventlog_sys::EvtSharedQueue {
                items: Mutex::new(VecDeque::new()),
                cap: queue_cap,
            }),
            #[cfg(windows)]
            subscriptions: Vec::new(),
        })
    }

    pub fn track_agent_key(&self, key: WindowsProcessKey) {
        self.lineage.track_root(key, String::new());
    }

    pub fn track_agent_pid(&self, pid: u32) {
        #[cfg(windows)]
        {
            let (creation_time_100ns, image) =
                crate::win_process::query_process_identity_fields(pid);
            if creation_time_100ns != 0 {
                self.lineage.track_root(
                    WindowsProcessKey {
                        pid,
                        creation_time_100ns,
                    },
                    image.unwrap_or_default(),
                );
            }
        }
        #[cfg(not(windows))]
        self.track_agent_key(WindowsProcessKey {
            pid,
            creation_time_100ns: 0,
        });
    }

    pub fn probe_channels(&self) -> Vec<ChannelProbeStatus> {
        EventLogChannelKind::all()
            .iter()
            .map(|&kind| {
                #[cfg(windows)]
                let state =
                    crate::win_eventlog_sys::probe_channel_availability(kind.channel_path());
                #[cfg(not(windows))]
                let state = EventLogSubscriptionState::ChannelAbsent;
                ChannelProbeStatus {
                    kind,
                    channel_path: kind.channel_path(),
                    state,
                    detail: format!("probed {}", kind.channel_path()),
                }
            })
            .collect()
    }

    pub fn start_default_subscriptions(&mut self) -> &[ChannelProbeStatus] {
        self.stop();
        self.statuses.clear();
        for &kind in EventLogChannelKind::all() {
            #[cfg(windows)]
            {
                let path = kind.channel_path();
                match crate::win_eventlog_sys::subscribe_channel(
                    kind,
                    path,
                    kind.xpath_query(),
                    Arc::clone(&self.shared),
                ) {
                    Ok(sub) => {
                        self.subscriptions.push(sub);
                        self.statuses.push(ChannelProbeStatus {
                            kind,
                            channel_path: path,
                            state: EventLogSubscriptionState::Active,
                            detail: format!("EvtSubscribe active on {path}"),
                        });
                    }
                    Err((state, detail)) => {
                        self.statuses.push(ChannelProbeStatus {
                            kind,
                            channel_path: path,
                            state,
                            detail,
                        });
                    }
                }
            }
            #[cfg(not(windows))]
            {
                self.statuses.push(ChannelProbeStatus {
                    kind,
                    channel_path: kind.channel_path(),
                    state: EventLogSubscriptionState::ChannelAbsent,
                    detail: "wevtapi unavailable on non-Windows host".to_string(),
                });
            }
        }
        &self.statuses
    }

    pub fn channel_statuses(&self) -> &[ChannelProbeStatus] {
        &self.statuses
    }

    pub fn stop(&mut self) {
        #[cfg(windows)]
        self.subscriptions.clear();
    }

    pub fn poll_events(
        &mut self,
        max_events: usize,
        session_id: &str,
        device_id: &str,
        device_name: &str,
    ) -> Vec<CapturedWindowsEvent> {
        #[cfg(windows)]
        {
            if max_events == 0 {
                return Vec::new();
            }
            let drained: Vec<crate::win_eventlog_sys::EvtRawRecord> =
                if let Ok(mut guard) = self.shared.items.lock() {
                    let take_n = max_events.min(guard.len());
                    guard.drain(..take_n).collect()
                } else {
                    Vec::new()
                };
            let mut out = Vec::with_capacity(drained.len());
            for item in drained {
                if let Ok(parsed_evt) =
                    self.normalize_xml(item.channel, &item.xml, session_id, device_id, device_name)
                {
                    out.push(parsed_evt);
                }
            }
            out
        }
        #[cfg(not(windows))]
        {
            let _ = (max_events, session_id, device_id, device_name);
            Vec::new()
        }
    }

    pub fn normalize_xml(
        &self,
        channel: EventLogChannelKind,
        xml: &str,
        session_id: &str,
        device_id: &str,
        device_name: &str,
    ) -> Result<CapturedWindowsEvent, WindowsSensorError> {
        match channel {
            EventLogChannelKind::PowerShellOperational => {
                let meta = parse_windows_event_xml(xml)?;
                let in_lineage = self.is_pid_tracked(meta.system_pid, meta.timestamp);
                #[cfg(windows)]
                let host_image = crate::win_process::query_process_identity_fields(meta.system_pid)
                    .1
                    .unwrap_or_default();
                #[cfg(not(windows))]
                let host_image = String::new();
                let raw = parse_ps4104_event_xml(xml, &host_image, in_lineage, session_id, "")?;
                Ok(CapturedWindowsEvent::PowerShellScriptBlock(raw))
            }
            EventLogChannelKind::SysmonOperational => {
                let meta = parse_windows_event_xml(xml)?;
                let expected_pid = self.resolve_verified_sysmon_pid(meta.system_pid);
                let Some(sysmon_pid) = expected_pid else {
                    return Ok(CapturedWindowsEvent::Sysmon(Box::new(
                        SysmonNormalizationOutcome::TamperFinding(Finding {
                            organisation: None,
                            id: format!(
                                "fnd-sysmon-unverified-{}-{}",
                                meta.system_pid,
                                meta.timestamp.as_nanosecond()
                            ),
                            title: "Sysmon Execution ProcessID unverified or absent".to_string(),
                            class: FindingClass::Tamper,
                            finding_class_other: None,
                            severity: FindingSeverity::High,
                            lifecycle: FindingLifecycle::Open,
                            device_id: device_id.to_string(),
                            device_name: device_name.to_string(),
                            session_id: session_id.to_string(),
                            agent_name: String::new(),
                            rule_id: Some("windows.sysmon.pid_unverified".to_string()),
                            summary: format!(
                                "Sysmon event {} emitted by unverified Execution ProcessID {}",
                                meta.event_id, meta.system_pid
                            ),
                            target: meta
                                .data
                                .get("Image")
                                .cloned()
                                .unwrap_or_else(|| meta.computer.clone()),
                            detected_at: meta.timestamp,
                        }),
                    )));
                };
                let target_pid = meta
                    .data
                    .get("ProcessId")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(meta.system_pid);
                let in_lineage = self.is_pid_tracked(target_pid, meta.timestamp);
                let outcome = parse_sysmon_event_xml(
                    xml,
                    Some(sysmon_pid),
                    in_lineage,
                    session_id,
                    "",
                    device_id,
                    device_name,
                )?;
                Ok(CapturedWindowsEvent::Sysmon(Box::new(outcome)))
            }
            _ => parse_win_ai_event_xml(channel, xml).map(CapturedWindowsEvent::WinAiChannel),
        }
    }

    fn resolve_verified_sysmon_pid(&self, observed_pid: u32) -> Option<u32> {
        let Ok(mut guard) = self.expected_sysmon_pid.lock() else {
            return None;
        };
        if let Some(cached) = *guard {
            let live_matches = {
                #[cfg(windows)]
                {
                    let (ct, _) = crate::win_process::query_process_identity_fields(cached.pid);
                    ct != 0 && ct == cached.creation_time_100ns
                }
                #[cfg(not(windows))]
                {
                    let _ = cached.creation_time_100ns;
                    true
                }
            };
            if observed_pid == cached.pid && live_matches {
                return Some(cached.pid);
            }
            if let Some(verified) = crate::sysmon::verify_sysmon_key(observed_pid) {
                *guard = Some(verified);
                return Some(verified.pid);
            }
            if let Some(restarted) = crate::sysmon::detect_sysmon_key() {
                *guard = Some(restarted);
                return Some(restarted.pid);
            }
            if live_matches {
                return Some(cached.pid);
            }
            *guard = None;
            return None;
        }
        let refreshed = crate::sysmon::verify_sysmon_key(observed_pid)
            .or_else(crate::sysmon::detect_sysmon_key);
        *guard = refreshed;
        refreshed.map(|k| k.pid)
    }

    fn is_pid_tracked(&self, pid: u32, event_time: Timestamp) -> bool {
        pid != 0
            && self
                .lineage
                .is_member(pid, timestamp_to_filetime(event_time))
    }
}

pub fn parse_win_ai_event_xml(
    channel: EventLogChannelKind,
    xml: &str,
) -> Result<WinAiChannelRecord, WindowsSensorError> {
    let payload_cap = windows_sensor_limits()?.ai_payload_max_chars;
    let parsed = parse_windows_event_xml(xml)?;
    let raw_payload: String = parsed
        .data
        .values()
        .cloned()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(payload_cap)
        .collect();
    let inventory_kind = match channel {
        EventLogChannelKind::AiModelContextProtocolOperational
        | EventLogChannelKind::AiModelContextProtocolAdmin
        | EventLogChannelKind::WindowsMcpRegistryApplication => "inventory.mcp".to_string(),
        _ => "inventory.ai_channel".to_string(),
    };
    let could_not_look_reason = if raw_payload.trim().is_empty() {
        None
    } else {
        Some("unparsed".to_string())
    };
    Ok(WinAiChannelRecord {
        channel,
        event_id: parsed.event_id,
        system_pid: parsed.system_pid,
        provenance: EtwProvenanceGrade::ObservedUser,
        inventory_kind,
        could_not_look_reason,
        raw_payload,
        timestamp: parsed.timestamp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win_etw_lineage::ProcessStart;

    #[test]
    fn normalizes_win_ai_channel_xml_to_inventory_unparsed() {
        let xml = r#"
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-AI-ModelContextProtocol"/>
    <EventID>2</EventID>
    <TimeCreated SystemTime="2026-11-27T01:00:00Z"/>
    <Execution ProcessID="4096" ThreadID="12"/>
    <Computer>DEVBOX</Computer>
  </System>
  <EventData>
    <Data Name="param1">Registered MCP server local-fs via MSIX</Data>
  </EventData>
</Event>"#;
        let collector = LiveWindowsEventLogCollector::new().expect("limits");
        let rec = collector
            .normalize_xml(
                EventLogChannelKind::AiModelContextProtocolOperational,
                xml,
                "sess-1",
                "dev-1",
                "DEVBOX",
            )
            .expect("parse ai channel");
        assert!(matches!(
            rec,
            CapturedWindowsEvent::WinAiChannel(r)
            if r.inventory_kind == "inventory.mcp"
                && r.could_not_look_reason.as_deref() == Some("unparsed")
                && r.raw_payload.contains("local-fs")
        ));
    }

    #[test]
    fn sysmon_and_ps4104_fail_closed_when_host_unverified() {
        let collector = LiveWindowsEventLogCollector::new().expect("limits");
        let sysmon_xml = r#"<Event><System><EventID>1</EventID><TimeCreated SystemTime="2026-11-27T01:00:00Z"/><Execution ProcessID="0"/></System><EventData><Data Name="ProcessId">5100</Data><Data Name="Image">C:\Windows\System32\cmd.exe</Data></EventData></Event>"#;
        let outcome = collector
            .normalize_xml(
                EventLogChannelKind::SysmonOperational,
                sysmon_xml,
                "sess-1",
                "dev-1",
                "win",
            )
            .expect("unverified Sysmon yields tamper finding");
        let CapturedWindowsEvent::Sysmon(boxed) = outcome else {
            panic!("expected Sysmon outcome, got {outcome:?}");
        };
        let SysmonNormalizationOutcome::TamperFinding(finding) = *boxed else {
            panic!("expected TamperFinding, got {boxed:?}");
        };
        assert_eq!(finding.class, FindingClass::Tamper);
        assert!(matches!(
            finding.rule_id.as_deref(),
            Some("windows.sysmon.pid_unverified" | "windows.sysmon.pid_validation")
        ));

        let ps_xml = r#"<Event><System><EventID>4104</EventID><TimeCreated SystemTime="2026-11-27T01:00:00Z"/><Execution ProcessID="999999"/></System><EventData><Data Name="ScriptBlockText">Write-Output ok</Data><Data Name="ScriptBlockId">sb-1</Data></EventData></Event>"#;
        let ps_out = collector
            .normalize_xml(
                EventLogChannelKind::PowerShellOperational,
                ps_xml,
                "sess-1",
                "dev-1",
                "win",
            )
            .expect("unverified PowerShell PID preserves empty host_image");
        assert!(matches!(
            ps_out,
            CapturedWindowsEvent::PowerShellScriptBlock(ev) if ev.host_image.is_empty()
        ));
    }

    #[test]
    fn powershell_4104_from_an_agent_descendant_is_in_lineage() {
        let lineage = Arc::new(ProcessLineage::new(16));
        let collector =
            LiveWindowsEventLogCollector::with_lineage(Arc::clone(&lineage)).expect("limits");
        let xml_time = "2026-11-27T01:00:00Z";
        let event_ft = timestamp_to_filetime(xml_time.parse().expect("timestamp"));
        let root_ct = event_ft - 100_000_000;
        lineage.track_root(
            WindowsProcessKey {
                pid: 100,
                creation_time_100ns: root_ct,
            },
            "agent.exe".into(),
        );
        lineage.record_process_start(ProcessStart {
            pid: 200,
            create_time_100ns: root_ct + 10_000_000,
            parent_pid: 100,
            creator_pid: 100,
            image: "powershell.exe".into(),
        });

        let ps_xml = |pid: u32| {
            format!(
                r#"<Event><System><EventID>4104</EventID><TimeCreated SystemTime="{xml_time}"/><Execution ProcessID="{pid}"/></System><EventData><Data Name="ScriptBlockText">Write-Output ok</Data><Data Name="ScriptBlockId">sb-1</Data></EventData></Event>"#
            )
        };
        let in_lineage = |pid: u32| match collector
            .normalize_xml(
                EventLogChannelKind::PowerShellOperational,
                &ps_xml(pid),
                "sess-1",
                "dev-1",
                "win",
            )
            .expect("normalize")
        {
            CapturedWindowsEvent::PowerShellScriptBlock(ev) => ev.in_agent_lineage,
            other => panic!("unexpected {other:?}"),
        };
        assert!(in_lineage(100), "root");
        assert!(in_lineage(200), "descendant inherits lineage");
        assert!(!in_lineage(300), "unrelated process");
    }

    #[test]
    fn collector_probe_and_subscribe_degrade_cleanly_on_absent_channels() {
        let mut collector = LiveWindowsEventLogCollector::new().expect("limits");
        let probed = collector.probe_channels();
        assert_eq!(probed.len(), EventLogChannelKind::all().len());
        let subs = collector.start_default_subscriptions();
        assert_eq!(subs.len(), EventLogChannelKind::all().len());
        let events = collector.poll_events(16, "sess-1", "dev-1", "win");
        assert!(events.len() <= 16);
        collector.stop();
    }

    #[test]
    fn captured_windows_event_boxes_sysmon_and_rejects_malformed_xml() {
        assert!(
            std::mem::size_of::<CapturedWindowsEvent>()
                < std::mem::size_of::<SysmonNormalizationOutcome>()
        );

        let collector = LiveWindowsEventLogCollector::new().expect("limits");
        let err = collector
            .normalize_xml(
                EventLogChannelKind::SysmonOperational,
                "<Event><Broken/></Event>",
                "sess-1",
                "dev-1",
                "win",
            )
            .expect_err("malformed Sysmon XML must fail");
        assert!(matches!(err, WindowsSensorError::Sysmon(_)));
    }
}
