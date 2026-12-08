// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::etw::EtwProviderKind;

const MAX_TDH_TARGET_CHARS: usize = 512;
const AF_INET_FAMILY: u16 = 2;
const AF_INET6_FAMILY: u16 = 23;
const TDH_IN_ANSISTRING: u16 = 2;
const TDH_IN_UINT16: u16 = 6;
const TDH_IN_UINT32: u16 = 8;
const TDH_IN_UINT64: u16 = 10;
const TDH_IN_HEXINT32: u16 = 20;
const TDH_IN_HEXINT64: u16 = 21;
const TDH_IN_MANIFEST_COUNTED_ANSI: u16 = 23;
const TDH_IN_COUNTED_ANSI: u16 = 301;
const TDH_IN_NONNULL_ANSI: u16 = 305;
const TDH_OUT_PORT: u16 = 22;
const TDH_OUT_IPV4: u16 = 23;
const TDH_OUT_IPV6: u16 = 24;
const TDH_OUT_SOCKETADDRESS: u16 = 25;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DecodedEtwPayload {
    pub claimed_pid: Option<u32>,
    pub parent_pid: Option<u32>,
    pub create_time_100ns: Option<u64>,
    pub process_image: Option<String>,
    pub command_line: Option<String>,
    pub file_name: Option<String>,
    pub key_name: Option<String>,
    pub query_name: Option<String>,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub user_sid: Option<String>,
    pub cwd: Option<String>,
    pub image_sha256: Option<String>,
    pub decoded_via_tdh: bool,
}

impl DecodedEtwPayload {
    pub fn build_target(&self, kind: EtwProviderKind, event_id: u16) -> String {
        let raw = match kind {
            EtwProviderKind::KernelProcess => match (&self.process_image, &self.command_line) {
                (Some(img), Some(cmd)) => format!("{img} | {cmd}"),
                (Some(img), None) => img.clone(),
                (None, Some(cmd)) => cmd.clone(),
                (None, None) => format!("etw://{kind:?}/{event_id}"),
            },
            EtwProviderKind::KernelNetwork | EtwProviderKind::WfpDrop => {
                match (&self.remote_addr, self.remote_port) {
                    (Some(ip), Some(port)) if ip.contains(':') => format!("[{ip}]:{port}"),
                    (Some(ip), Some(port)) => format!("{ip}:{port}"),
                    (Some(ip), None) => ip.clone(),
                    (None, _) => self
                        .process_image
                        .clone()
                        .unwrap_or_else(|| format!("etw://{kind:?}/{event_id}")),
                }
            }
            EtwProviderKind::KernelFile => self
                .file_name
                .clone()
                .unwrap_or_else(|| format!("etw://{kind:?}/{event_id}")),
            EtwProviderKind::KernelRegistry => self
                .key_name
                .clone()
                .unwrap_or_else(|| format!("etw://{kind:?}/{event_id}")),
            EtwProviderKind::DnsClient => self
                .query_name
                .clone()
                .unwrap_or_else(|| format!("etw://{kind:?}/{event_id}")),
            EtwProviderKind::PowerShellScriptBlock => self
                .file_name
                .clone()
                .or_else(|| self.command_line.clone())
                .unwrap_or_else(|| format!("etw://{kind:?}/{event_id}")),
        };
        truncate_chars(&raw, MAX_TDH_TARGET_CHARS)
    }
}

#[cfg(any(windows, test))]
pub(crate) fn apply_named_property(
    out: &mut DecodedEtwPayload,
    name: &str,
    in_type: u16,
    out_type: u16,
    raw: &[u8],
) {
    let key = name.trim().to_ascii_lowercase();
    match key.as_str() {
        "processid" | "pid" | "sourceprocessid" => {
            if let Some(val) = decode_u32_prop(raw) {
                out.claimed_pid = Some(val);
            }
        }
        "createtime" => {
            if let Some(val) = decode_u64_prop(raw) {
                out.create_time_100ns = Some(val);
            }
        }
        "parentprocessid" | "parentid" | "creatingprocessid" => {
            if let Some(val) = decode_u32_prop(raw) {
                out.parent_pid = Some(val);
            }
        }
        "imagefilename" | "imagename" | "application" | "hostapplication" => {
            if let Some(s) = decode_text_prop(raw, in_type) {
                out.process_image = Some(s);
            }
        }
        "commandline" | "scriptblocktext" | "scripttext" => {
            if let Some(s) = decode_text_prop(raw, in_type) {
                out.command_line = Some(truncate_chars(&s, MAX_TDH_TARGET_CHARS));
            }
        }
        "filename" | "openpath" | "path" | "targetfilename" => {
            if let Some(s) = decode_text_prop(raw, in_type) {
                out.file_name = Some(s);
            }
        }
        "keyname" | "basename" => {
            if let Some(s) = decode_text_prop(raw, in_type) {
                out.key_name = Some(s);
            }
        }
        "relativename" => {
            if let Some(rel) = decode_text_prop(raw, in_type) {
                out.key_name = Some(match &out.key_name {
                    Some(base) => format!("{base}\\{rel}"),
                    None => rel,
                });
            }
        }
        "queryname" => {
            if let Some(s) = decode_text_prop(raw, in_type) {
                out.query_name = Some(s);
            }
        }
        "daddr" | "destaddress" | "remoteaddress" | "ipaddress" => {
            if let Some((ip, maybe_port)) = decode_ip_or_sockaddr(raw, in_type, out_type) {
                out.remote_addr = Some(ip);
                if out.remote_port.is_none() {
                    out.remote_port = maybe_port;
                }
            }
        }
        "dport" | "destport" | "destinationport" | "remoteport" => {
            if let Some(port) = decode_port_prop(raw, out_type) {
                out.remote_port = Some(port);
            }
        }
        "currentdirectory" | "workingdirectory" => {
            if let Some(s) = decode_text_prop(raw, in_type) {
                out.cwd = Some(s);
            }
        }
        "usersid" | "sid" => {
            if let Some(s) = decode_text_prop(raw, in_type)
                && s.starts_with("S-1-")
            {
                out.user_sid = Some(s);
            }
        }
        "hashes" | "sha256" => {
            if let Some(s) = decode_text_prop(raw, in_type)
                && let Some(hex) = crate::win_attribution::extract_sha256_from_hashes(&s)
            {
                out.image_sha256 = Some(hex);
            }
        }
        _ => {}
    }
}

fn decode_classic_mof(
    kind: EtwProviderKind,
    event_id: u16,
    pointer_size: usize,
    bytes: &[u8],
) -> Option<DecodedEtwPayload> {
    let ptr_sz = if pointer_size == 4 { 4 } else { 8 };
    match kind {
        EtwProviderKind::KernelProcess if matches!(event_id, 1..=4) => {
            let claimed_pid = read_u32_le_at(bytes, ptr_sz)?;
            let parent_pid = read_u32_le_at(bytes, ptr_sz.saturating_add(4))?;
            let start = ptr_sz.saturating_mul(2).saturating_add(16);
            let mut cursor = skip_wbem_sid(bytes, start, ptr_sz)?;
            let image = read_ansi_z(bytes, &mut cursor);
            let cmd = read_utf16_z(bytes, cursor);
            Some(DecodedEtwPayload {
                claimed_pid: Some(claimed_pid),
                parent_pid: Some(parent_pid),
                process_image: image,
                command_line: cmd.map(|s| truncate_chars(&s, MAX_TDH_TARGET_CHARS)),
                ..DecodedEtwPayload::default()
            })
        }
        EtwProviderKind::KernelNetwork => {
            let claimed_pid = read_u32_le_at(bytes, 0)?;
            let is_ipv6 = matches!(event_id, 26..=34);
            if is_ipv6 {
                let ip_bytes = read_array_at::<16>(bytes, 8)?;
                let dport = u16::from_be_bytes(read_array_at::<2>(bytes, 40)?);
                Some(DecodedEtwPayload {
                    claimed_pid: Some(claimed_pid),
                    remote_addr: Some(Ipv6Addr::from(ip_bytes).to_string()),
                    remote_port: Some(dport),
                    ..DecodedEtwPayload::default()
                })
            } else {
                let ip_bytes = read_array_at::<4>(bytes, 8)?;
                let dport = u16::from_be_bytes(read_array_at::<2>(bytes, 16)?);
                Some(DecodedEtwPayload {
                    claimed_pid: Some(claimed_pid),
                    remote_addr: Some(Ipv4Addr::from(ip_bytes).to_string()),
                    remote_port: Some(dport),
                    ..DecodedEtwPayload::default()
                })
            }
        }
        _ => None,
    }
}

fn skip_wbem_sid(bytes: &[u8], offset: usize, ptr_sz: usize) -> Option<usize> {
    let word = read_u32_le_at(bytes, offset)?;
    if word == 0 {
        return Some(offset.saturating_add(4));
    }
    let sid_off = offset.saturating_add(ptr_sz.saturating_mul(2));
    let sub_auth_count = usize::from(*bytes.get(sid_off.saturating_add(1))?);
    if sub_auth_count > 15 {
        return None;
    }
    let end = sid_off
        .saturating_add(8)
        .saturating_add(sub_auth_count.saturating_mul(4));
    (end <= bytes.len()).then_some(end)
}

fn read_array_at<const N: usize>(bytes: &[u8], off: usize) -> Option<[u8; N]> {
    let slice = bytes.get(off..off.saturating_add(N))?;
    slice.try_into().ok()
}

fn read_u32_le_at(bytes: &[u8], off: usize) -> Option<u32> {
    read_array_at::<4>(bytes, off).map(u32::from_le_bytes)
}

fn read_ansi_z(bytes: &[u8], cursor: &mut usize) -> Option<String> {
    let tail = bytes.get(*cursor..)?;
    let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    let raw = tail.get(..nul)?;
    *cursor = (*cursor)
        .saturating_add(nul)
        .saturating_add(usize::from(nul < tail.len()));
    let trimmed = String::from_utf8_lossy(raw).trim().to_string();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn read_utf16_z(bytes: &[u8], offset: usize) -> Option<String> {
    let tail = bytes.get(offset..)?;
    let mut units = Vec::with_capacity(tail.len() / 2);
    for chunk in tail.as_chunks::<2>().0 {
        let code = u16::from_le_bytes(*chunk);
        if code == 0 {
            break;
        }
        units.push(code);
    }
    (!units.is_empty()).then(|| String::from_utf16_lossy(&units).trim().to_string())
}

fn decode_u32_prop(raw: &[u8]) -> Option<u32> {
    match raw.len() {
        4 => read_array_at::<4>(raw, 0).map(u32::from_le_bytes),
        8 => read_array_at::<8>(raw, 0).and_then(|arr| u32::try_from(u64::from_le_bytes(arr)).ok()),
        _ => None,
    }
}

fn decode_u64_prop(raw: &[u8]) -> Option<u64> {
    read_array_at::<8>(raw, 0)
        .filter(|_| raw.len() == 8)
        .map(u64::from_le_bytes)
}

fn decode_port_prop(raw: &[u8], out_type: u16) -> Option<u16> {
    match raw.len() {
        2 => read_array_at::<2>(raw, 0).map(|arr| {
            if out_type == TDH_OUT_PORT {
                u16::from_be_bytes(arr)
            } else {
                u16::from_le_bytes(arr)
            }
        }),
        4 if out_type == TDH_OUT_PORT => read_array_at::<2>(raw, 0).map(u16::from_be_bytes),
        4 => read_array_at::<4>(raw, 0).and_then(|arr| u16::try_from(u32::from_le_bytes(arr)).ok()),
        _ => None,
    }
}

fn decode_text_prop(raw: &[u8], in_type: u16) -> Option<String> {
    let is_ansi = matches!(
        in_type,
        TDH_IN_ANSISTRING
            | TDH_IN_MANIFEST_COUNTED_ANSI
            | TDH_IN_COUNTED_ANSI
            | TDH_IN_NONNULL_ANSI
    );
    if is_ansi {
        decode_utf8_clean(raw)
    } else if raw.len() >= 2 && raw.len().is_multiple_of(2) {
        read_utf16_z(raw, 0).or_else(|| decode_utf8_clean(raw))
    } else {
        decode_utf8_clean(raw)
    }
}

fn decode_utf8_clean(raw: &[u8]) -> Option<String> {
    let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let text = String::from_utf8_lossy(raw.get(..nul).unwrap_or(raw))
        .trim()
        .to_string();
    (!text.is_empty()).then_some(text)
}

fn decode_ip_or_sockaddr(raw: &[u8], in_type: u16, out_type: u16) -> Option<(String, Option<u16>)> {
    if (out_type == TDH_OUT_IPV4 || raw.len() == 4)
        && let Some(arr) = read_array_at::<4>(raw, 0)
        && raw.len() == 4
    {
        return Some((Ipv4Addr::from(arr).to_string(), None));
    }
    if (out_type == TDH_OUT_IPV6 || raw.len() == 16)
        && let Some(arr) = read_array_at::<16>(raw, 0)
        && raw.len() == 16
    {
        return Some((Ipv6Addr::from(arr).to_string(), None));
    }
    if out_type == TDH_OUT_SOCKETADDRESS && raw.len() >= 8 {
        let family = u16::from_le_bytes(read_array_at::<2>(raw, 0)?);
        let port = u16::from_be_bytes(read_array_at::<2>(raw, 2)?);
        if family == AF_INET_FAMILY {
            let arr = read_array_at::<4>(raw, 4)?;
            return Some((Ipv4Addr::from(arr).to_string(), Some(port)));
        }
        if family == AF_INET6_FAMILY && raw.len() >= 24 {
            let arr = read_array_at::<16>(raw, 8)?;
            return Some((Ipv6Addr::from(arr).to_string(), Some(port)));
        }
    }
    if !matches!(
        in_type,
        TDH_IN_UINT16 | TDH_IN_UINT32 | TDH_IN_UINT64 | TDH_IN_HEXINT32 | TDH_IN_HEXINT64
    ) {
        return decode_text_prop(raw, in_type).map(|ip| (ip, None));
    }
    None
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

pub(crate) fn decode_fallback_user_data(
    kind: EtwProviderKind,
    event_id: u16,
    pointer_size: usize,
    bytes: &[u8],
) -> Option<DecodedEtwPayload> {
    #[cfg(test)]
    if bytes.starts_with(SYNTHETIC_TLV_MAGIC) {
        return decode_tlv_payload(bytes);
    }
    decode_classic_mof(kind, event_id, pointer_size, bytes)
}

#[cfg(test)]
const SYNTHETIC_TLV_MAGIC: &[u8; 4] = b"GTDH";
#[cfg(test)]
pub(crate) const TAG_CLAIMED_PID: u8 = 1;
#[cfg(test)]
pub(crate) const TAG_PARENT_PID: u8 = 2;
#[cfg(test)]
pub(crate) const TAG_IMAGE_NAME: u8 = 3;
#[cfg(test)]
pub(crate) const TAG_COMMAND_LINE: u8 = 4;
#[cfg(test)]
pub(crate) const TAG_FILE_NAME: u8 = 5;
#[cfg(test)]
pub(crate) const TAG_KEY_NAME: u8 = 6;
#[cfg(test)]
pub(crate) const TAG_QUERY_NAME: u8 = 7;
#[cfg(test)]
pub(crate) const TAG_REMOTE_ADDR: u8 = 8;
#[cfg(test)]
pub(crate) const TAG_REMOTE_PORT: u8 = 9;

#[cfg(test)]
fn decode_tlv_payload(bytes: &[u8]) -> Option<DecodedEtwPayload> {
    let mut cursor = SYNTHETIC_TLV_MAGIC.len();
    let mut out = DecodedEtwPayload::default();
    while cursor < bytes.len() {
        let tag = *bytes.get(cursor)?;
        cursor = cursor.saturating_add(1);
        let len = usize::from(u16::from_le_bytes(read_array_at::<2>(bytes, cursor)?));
        cursor = cursor.saturating_add(2);
        let val = bytes.get(cursor..cursor.saturating_add(len))?;
        cursor = cursor.saturating_add(len);
        match tag {
            TAG_CLAIMED_PID => out.claimed_pid = decode_u32_prop(val),
            TAG_PARENT_PID => out.parent_pid = decode_u32_prop(val),
            TAG_IMAGE_NAME => out.process_image = decode_utf8_clean(val),
            TAG_COMMAND_LINE => out.command_line = decode_utf8_clean(val),
            TAG_FILE_NAME => out.file_name = decode_utf8_clean(val),
            TAG_KEY_NAME => out.key_name = decode_utf8_clean(val),
            TAG_QUERY_NAME => out.query_name = decode_utf8_clean(val),
            TAG_REMOTE_ADDR => {
                if let Some((ip, maybe_port)) = decode_ip_or_sockaddr(val, 0, TDH_OUT_IPV4) {
                    out.remote_addr = Some(ip);
                    if out.remote_port.is_none() {
                        out.remote_port = maybe_port;
                    }
                }
            }
            TAG_REMOTE_PORT => out.remote_port = decode_port_prop(val, TDH_OUT_PORT),
            _ => {}
        }
    }
    Some(out)
}

#[cfg(test)]
pub(crate) fn encode_synthetic_tlv(entries: &[(u8, &[u8])]) -> Vec<u8> {
    let mut buf = SYNTHETIC_TLV_MAGIC.to_vec();
    for (tag, val) in entries {
        buf.push(*tag);
        let len = u16::try_from(val.len()).expect("tlv len");
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(val);
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etw::{
        ClaimedPid, EtwNormalizationOutcome, LineageStanding, RawEtwRecord, normalize_etw_record,
    };
    use grdr_model::FindingClass;
    use jiff::Timestamp;

    #[test]
    fn synthetic_tdh_payload_detects_claimed_pid_spoof_and_extracts_targets() {
        let buf = encode_synthetic_tlv(&[
            (TAG_CLAIMED_PID, &4100u32.to_le_bytes()),
            (TAG_PARENT_PID, &1200u32.to_le_bytes()),
            (TAG_IMAGE_NAME, b"powershell.exe"),
            (TAG_COMMAND_LINE, b"powershell -enc AAA"),
            (TAG_QUERY_NAME, b"exfil.example"),
            (TAG_REMOTE_ADDR, &[198, 51, 100, 7]),
            (TAG_REMOTE_PORT, &443u16.to_be_bytes()),
        ]);
        let decoded = decode_fallback_user_data(EtwProviderKind::DnsClient, 3008, 8, &buf)
            .expect("tlv decode");
        assert_eq!(decoded.claimed_pid, Some(4100));
        assert_eq!(decoded.parent_pid, Some(1200));
        assert_eq!(decoded.process_image.as_deref(), Some("powershell.exe"));
        assert_eq!(decoded.remote_addr.as_deref(), Some("198.51.100.7"));
        assert_eq!(decoded.remote_port, Some(443));

        let record = RawEtwRecord {
            provider: EtwProviderKind::DnsClient,
            event_id: 3008,
            kernel_header_pid: 9999,
            claimed_pid: ClaimedPid::from_payload(decoded.claimed_pid, false),
            parent_pid: decoded.parent_pid.unwrap_or(0),
            process_image: decoded.process_image.clone().unwrap_or_default(),
            lineage: LineageStanding::Member,
            target: decoded.build_target(EtwProviderKind::DnsClient, 3008),
            session_id: "sess-spoof".into(),
            agent_name: "agent".into(),
            timestamp: Timestamp::UNIX_EPOCH,
            user_sid: None,
            cwd: None,
            image_sha256: None,
            contained: None,
        };
        assert_eq!(record.target, "exfil.example");
        assert!(matches!(
            normalize_etw_record(&record, "dev-1", "win"),
            EtwNormalizationOutcome::TamperFinding(f) if f.class == FindingClass::Tamper
        ));
    }

    #[test]
    fn classic_mof_kernel_process_and_network_extract_real_fields() {
        let mut proc_mof = Vec::new();
        proc_mof.extend_from_slice(&0xDEAD_BEEFu64.to_le_bytes());
        proc_mof.extend_from_slice(&7777u32.to_le_bytes());
        proc_mof.extend_from_slice(&3333u32.to_le_bytes());
        proc_mof.extend_from_slice(&1u32.to_le_bytes());
        proc_mof.extend_from_slice(&0u32.to_le_bytes());
        proc_mof.extend_from_slice(&0u64.to_le_bytes());
        proc_mof.extend_from_slice(&0u32.to_le_bytes());
        proc_mof.extend_from_slice(b"claude.exe\0");
        for unit in "claude --help\0".encode_utf16() {
            proc_mof.extend_from_slice(&unit.to_le_bytes());
        }
        let decoded_proc =
            decode_fallback_user_data(EtwProviderKind::KernelProcess, 1, 8, &proc_mof)
                .expect("mof process decode");
        assert_eq!(decoded_proc.claimed_pid, Some(7777));
        assert_eq!(decoded_proc.parent_pid, Some(3333));
        assert_eq!(decoded_proc.process_image.as_deref(), Some("claude.exe"));
        assert_eq!(decoded_proc.command_line.as_deref(), Some("claude --help"));
        assert_eq!(
            decoded_proc.build_target(EtwProviderKind::KernelProcess, 1),
            "claude.exe | claude --help"
        );

        let mut net_mof = Vec::new();
        net_mof.extend_from_slice(&8888u32.to_le_bytes());
        net_mof.extend_from_slice(&64u32.to_le_bytes());
        net_mof.extend_from_slice(&[93, 184, 216, 34]);
        net_mof.extend_from_slice(&[127, 0, 0, 1]);
        net_mof.extend_from_slice(&8443u16.to_be_bytes());
        let decoded_net =
            decode_fallback_user_data(EtwProviderKind::KernelNetwork, 12, 8, &net_mof)
                .expect("mof net decode");
        assert_eq!(decoded_net.claimed_pid, Some(8888));
        assert_eq!(
            decoded_net.build_target(EtwProviderKind::KernelNetwork, 12),
            "93.184.216.34:8443"
        );
    }

    #[test]
    fn apply_named_property_decodes_cross_platform_tdh_fields() {
        let mut proc_payload = DecodedEtwPayload::default();
        apply_named_property(
            &mut proc_payload,
            "ProcessId",
            TDH_IN_UINT32,
            0,
            &4242u32.to_le_bytes(),
        );
        apply_named_property(
            &mut proc_payload,
            "ParentProcessId",
            TDH_IN_UINT32,
            0,
            &101u32.to_le_bytes(),
        );
        apply_named_property(
            &mut proc_payload,
            "ImageFileName",
            TDH_IN_ANSISTRING,
            0,
            b"codex.exe\0",
        );
        let cmd_utf16: Vec<u8> = "codex run"
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        apply_named_property(&mut proc_payload, "CommandLine", 1, 0, &cmd_utf16);
        assert_eq!(proc_payload.claimed_pid, Some(4242));
        assert_eq!(proc_payload.parent_pid, Some(101));
        assert_eq!(proc_payload.process_image.as_deref(), Some("codex.exe"));
        assert_eq!(proc_payload.command_line.as_deref(), Some("codex run"));

        let mut reg_dns_net = DecodedEtwPayload::default();
        apply_named_property(
            &mut reg_dns_net,
            "FileName",
            TDH_IN_ANSISTRING,
            0,
            b"C:\\work\\a.txt\0",
        );
        apply_named_property(
            &mut reg_dns_net,
            "KeyName",
            TDH_IN_ANSISTRING,
            0,
            b"HKCU\\Software\0",
        );
        apply_named_property(
            &mut reg_dns_net,
            "RelativeName",
            TDH_IN_ANSISTRING,
            0,
            b"Run\0",
        );
        apply_named_property(
            &mut reg_dns_net,
            "QueryName",
            TDH_IN_ANSISTRING,
            0,
            b"api.example.net\0",
        );
        apply_named_property(
            &mut reg_dns_net,
            "daddr",
            TDH_IN_UINT32,
            TDH_OUT_IPV4,
            &[1, 1, 1, 1],
        );
        apply_named_property(
            &mut reg_dns_net,
            "dport",
            TDH_IN_UINT16,
            TDH_OUT_PORT,
            &443u16.to_be_bytes(),
        );
        assert_eq!(reg_dns_net.file_name.as_deref(), Some("C:\\work\\a.txt"));
        assert_eq!(reg_dns_net.key_name.as_deref(), Some("HKCU\\Software\\Run"));
        assert_eq!(reg_dns_net.query_name.as_deref(), Some("api.example.net"));
        assert_eq!(reg_dns_net.remote_addr.as_deref(), Some("1.1.1.1"));
        assert_eq!(reg_dns_net.remote_port, Some(443));
    }
}
