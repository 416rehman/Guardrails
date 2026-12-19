// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{FWP_E_ALREADY_EXISTS, HANDLE, LocalFree};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB,
    FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL,
    FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_TYPE, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_SID, FWP_UINT8,
    FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0,
    FWPM_CONDITION_ALE_PACKAGE_ID, FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_FLAGS,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FwpmFilterAdd0,
    FwpmFilterDeleteById0, FwpmFilterGetByKey0, FwpmFreeMemory0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, PSID, SID};
use windows_sys::core::GUID;

use crate::wfp::{WfpFilterAction, WfpFilterRule, WfpLayer, WfpPrincipalKey, WfpPrincipalMatch};
use crate::wfp_conditions::{WfpConditionSpec, rule_conditions};
use crate::win_wfp_sys::WfpCallError;

const SDDL_REVISION_1: u32 = 1;
const BROAD_WFP_SIDS: &[&str] = &["S-1-0-0", "S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-32-545"];

struct LocalAllocSid {
    sid: PSID,
}

struct LocalAllocSd {
    ptr: PSECURITY_DESCRIPTOR,
    size: u32,
}

/// Native buffers the conditions of one filter point into; they live until the filter is
/// added.
#[derive(Default)]
#[allow(
    clippy::vec_box,
    reason = "Conditions point into each box, so the values must not move when the Vec grows."
)]
struct ConditionBuffers {
    sids: Vec<LocalAllocSid>,
    sds: Vec<LocalAllocSd>,
    blobs: Vec<Box<FWP_BYTE_BLOB>>,
    v6_addresses: Vec<Box<FWP_BYTE_ARRAY16>>,
}

impl Drop for LocalAllocSid {
    fn drop(&mut self) {
        if !self.sid.is_null() {
            #[allow(
                unsafe_code,
                reason = "Release SID buffer allocated by ConvertStringSidToSidW."
            )]
            // SAFETY: self.sid came from ConvertStringSidToSidW and is freed once via LocalFree.
            unsafe {
                let _ = LocalFree(self.sid);
            }
            self.sid = null_mut();
        }
    }
}

impl Drop for LocalAllocSd {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            #[allow(
                unsafe_code,
                reason = "Release self-relative SECURITY_DESCRIPTOR allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW."
            )]
            // SAFETY: self.ptr came from ConvertStringSecurityDescriptorToSecurityDescriptorW and is freed once via LocalFree.
            unsafe {
                let _ = LocalFree(self.ptr);
            }
            self.ptr = null_mut();
        }
    }
}

impl LocalAllocSid {
    fn parse(sid_str: &str) -> Result<Self, WfpCallError> {
        validate_wfp_sid_str(sid_str)?;
        let wide = encode_utf16_nul(sid_str)?;
        let mut raw_sid: PSID = null_mut();
        #[allow(
            unsafe_code,
            reason = "Parse Windows SID string into native SID buffer."
        )]
        // SAFETY: wide is NUL-terminated UTF-16 and raw_sid receives LocalAlloc buffer on success.
        let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut raw_sid) };
        let guard = Self { sid: raw_sid };
        if ok == 0 || guard.sid.is_null() {
            return Err(WfpCallError::ConversionFailed {
                op: "ConvertStringSidToSidW",
                detail: format!("failed for `{sid_str}`"),
            });
        }
        Ok(guard)
    }
}

impl LocalAllocSd {
    fn for_user_match_sid(sid_str: &str) -> Result<Self, WfpCallError> {
        let _verified = LocalAllocSid::parse(sid_str)?;
        let sddl = format!("O:SYG:SYD:(A;;CC;;;{sid_str})");
        let wide_sddl = encode_utf16_nul(&sddl)?;
        let mut raw_sd: PSECURITY_DESCRIPTOR = null_mut();
        let mut sd_size: u32 = 0;
        #[allow(
            unsafe_code,
            reason = "Build self-relative SECURITY_DESCRIPTOR granting FWP_ACTRL_MATCH_FILTER for ALE user condition."
        )]
        // SAFETY: wide_sddl is validated canonical SID SDDL; raw_sd receives LocalAlloc self-relative descriptor.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut raw_sd,
                &mut sd_size,
            )
        };
        let guard = Self {
            ptr: raw_sd,
            size: sd_size,
        };
        if ok == 0 || guard.ptr.is_null() || guard.size == 0 {
            return Err(WfpCallError::ConversionFailed {
                op: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                detail: format!("failed for `{sid_str}` (size={})", guard.size),
            });
        }
        Ok(guard)
    }
}

pub(crate) fn validate_wfp_sid_str(sid_str: &str) -> Result<(), WfpCallError> {
    if sid_str.contains('\0') {
        return Err(WfpCallError::InvalidInput(
            "Windows SID contains interior NUL byte".to_string(),
        ));
    }
    if sid_str != sid_str.trim() {
        return Err(WfpCallError::InvalidInput(format!(
            "Windows SID `{sid_str}` must not contain surrounding whitespace"
        )));
    }
    if BROAD_WFP_SIDS.contains(&sid_str) {
        return Err(WfpCallError::InvalidInput(format!(
            "broad Windows SID `{sid_str}` is prohibited for principal-scoped WFP rules"
        )));
    }
    let rest = sid_str.strip_prefix("S-1-").ok_or_else(|| {
        WfpCallError::InvalidInput(format!("invalid Windows SID format `{sid_str}`"))
    })?;
    if rest.is_empty()
        || !rest.split('-').all(|seg| {
            !seg.is_empty()
                && seg.bytes().all(|b| b.is_ascii_digit())
                && (seg == "0" || !seg.starts_with('0'))
        })
    {
        return Err(WfpCallError::InvalidInput(format!(
            "non-canonical Windows SID format `{sid_str}`"
        )));
    }
    grdr_os_service::validate_windows_sid(sid_str)
        .map(|_| ())
        .map_err(|err| WfpCallError::InvalidInput(err.to_string()))
}

pub(crate) fn encode_utf16_nul(value: &str) -> Result<Vec<u16>, WfpCallError> {
    if value.contains('\0') {
        return Err(WfpCallError::InvalidInput(
            "WFP string contains interior NUL byte".to_string(),
        ));
    }
    let mut out: Vec<u16> = value.encode_utf16().collect();
    out.push(0);
    Ok(out)
}

fn condition(
    field: GUID,
    match_type: FWP_MATCH_TYPE,
    value: FWP_CONDITION_VALUE0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: value,
    }
}

fn encode_conditions(
    specs: &[WfpConditionSpec],
    bufs: &mut ConditionBuffers,
) -> Result<Vec<FWPM_FILTER_CONDITION0>, WfpCallError> {
    let mut out = Vec::with_capacity(specs.len());
    for spec in specs {
        out.push(match spec {
            WfpConditionSpec::Principal(WfpPrincipalMatch::PackageId { package_sid }) => {
                let guard = LocalAllocSid::parse(package_sid)?;
                let sid = guard.sid.cast::<SID>();
                bufs.sids.push(guard);
                condition(
                    FWPM_CONDITION_ALE_PACKAGE_ID,
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_SID,
                        Anonymous: FWP_CONDITION_VALUE0_0 { sid },
                    },
                )
            }
            WfpConditionSpec::Principal(WfpPrincipalMatch::TokenUser { sid }) => {
                let guard = LocalAllocSd::for_user_match_sid(sid)?;
                let mut blob = Box::new(FWP_BYTE_BLOB {
                    size: guard.size,
                    data: guard.ptr.cast::<u8>(),
                });
                let sd = std::ptr::addr_of_mut!(*blob);
                bufs.sds.push(guard);
                bufs.blobs.push(blob);
                condition(
                    FWPM_CONDITION_ALE_USER_ID,
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { sd },
                    },
                )
            }
            WfpConditionSpec::RemotePort { port } => condition(
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_MATCH_EQUAL,
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *port },
                },
            ),
            WfpConditionSpec::LoopbackOnly => condition(
                FWPM_CONDITION_FLAGS,
                FWP_MATCH_FLAGS_ALL_SET,
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                },
            ),
            WfpConditionSpec::IpProtocol { protocol } => condition(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_EQUAL,
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: *protocol },
                },
            ),
            WfpConditionSpec::RemoteAddressV4 { host_order } => condition(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_EQUAL,
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint32: *host_order,
                    },
                },
            ),
            WfpConditionSpec::RemoteAddressV6 { bytes } => {
                let mut address = Box::new(FWP_BYTE_ARRAY16 {
                    byteArray16: *bytes,
                });
                let byte_array16 = std::ptr::addr_of_mut!(*address);
                bufs.v6_addresses.push(address);
                condition(
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_ARRAY16_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            byteArray16: byte_array16,
                        },
                    },
                )
            }
        });
    }
    Ok(out)
}

pub(crate) fn deterministic_persistent_filter_key(rule: &WfpFilterRule) -> GUID {
    let mut hasher = grdr_crypto::Sha256Hasher::new();
    hasher.update(b"grdr.wfp.filter.v1\0");
    hasher.update(rule.rule_name.as_bytes());
    hasher.update(&[0]);
    let layer_tag: u8 = match rule.layer {
        WfpLayer::AleAuthConnectV4 => 1,
        WfpLayer::AleAuthConnectV6 => 2,
        WfpLayer::AleAuthRecvAcceptV4 => 3,
        WfpLayer::AleAuthRecvAcceptV6 => 4,
    };
    hasher.update(&[layer_tag]);
    let (principal_kind, principal_sid) = match &rule.principal {
        WfpPrincipalKey::SandboxSid { sid } => (1u8, sid.as_str()),
        WfpPrincipalKey::AppContainerPackageSid { package_sid } => (2u8, package_sid.as_str()),
        WfpPrincipalKey::ServiceSid { service_sid } => (3u8, service_sid.as_str()),
    };
    hasher.update(&[principal_kind]);
    hasher.update(principal_sid.as_bytes());
    hasher.update(&[0]);
    let action_tag: u8 = match rule.action {
        WfpFilterAction::HardBlock => 1,
        WfpFilterAction::AllowLoopbackProxyOnly => 2,
    };
    hasher.update(&[action_tag]);
    let digest = hasher.finalize_digest();
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
        ..,
    ] = digest;
    GUID {
        data1: u32::from_be_bytes([b0, b1, b2, b3]),
        data2: u16::from_be_bytes([b4, b5]),
        data3: (u16::from_be_bytes([b6, b7]) & 0x0fff) | 0x5000,
        data4: [(b8 & 0x3f) | 0x80, b9, b10, b11, b12, b13, b14, b15],
    }
}

/// A persistent filter BFE already holds under a key: its id and the content digest the
/// installer stored in its provider data.
struct ExistingFilter {
    id: u64,
    content_digest: Vec<u8>,
}

fn find_existing_filter(engine: HANDLE, filter_key: &GUID) -> Option<ExistingFilter> {
    let mut existing = std::mem::MaybeUninit::<*mut FWPM_FILTER0>::uninit();
    #[allow(
        unsafe_code,
        reason = "Query BFE for existing persistent WFP filter by deterministic key."
    )]
    // SAFETY: engine is open and existing receives an optional BFE-allocated FWPM_FILTER0.
    let rc = unsafe { FwpmFilterGetByKey0(engine, filter_key, existing.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    #[allow(
        unsafe_code,
        reason = "Read filter pointer written by successful FwpmFilterGetByKey0 call."
    )]
    // SAFETY: rc == 0 guarantees FwpmFilterGetByKey0 initialized the out-pointer.
    let existing_ptr = std::ptr::NonNull::new(unsafe { existing.assume_init() })?;
    #[allow(
        unsafe_code,
        reason = "Read filterId and provider data from validated non-null FWPM_FILTER0 and free BFE allocation."
    )]
    // SAFETY: existing_ptr is non-null from FwpmFilterGetByKey0 success and freed once below;
    // providerData describes `size` readable bytes inside that allocation.
    unsafe {
        let filter = existing_ptr.as_ref();
        let blob = &filter.providerData;
        let content_digest = if blob.data.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts(blob.data, usize::try_from(blob.size).unwrap_or(0)).to_vec()
        };
        let id = filter.filterId;
        let mut free_target = existing_ptr.as_ptr().cast::<core::ffi::c_void>();
        FwpmFreeMemory0(&mut free_target);
        Some(ExistingFilter { id, content_digest })
    }
}

/// Digest of everything a rule installs: its fields, its provider and its sublayer. A stored
/// filter with another digest is out of date and is replaced, not reused.
pub(crate) fn rule_content_digest(
    rule: &WfpFilterRule,
    provider_guid: &GUID,
    sublayer_guid: &GUID,
) -> Result<[u8; 32], WfpCallError> {
    let encoded = serde_json::to_vec(rule)
        .map_err(|err| WfpCallError::InvalidInput(format!("encode WFP rule: {err}")))?;
    let mut hasher = grdr_crypto::Sha256Hasher::new();
    hasher.update(b"grdr.wfp.content.v1\0");
    hasher.update(&encoded);
    for guid in [provider_guid, sublayer_guid] {
        hasher.update(&guid.data1.to_be_bytes());
        hasher.update(&guid.data2.to_be_bytes());
        hasher.update(&guid.data3.to_be_bytes());
        hasher.update(&guid.data4);
    }
    Ok(hasher.finalize_digest())
}

pub(crate) fn install_single_filter(
    engine: HANDLE,
    rule: &WfpFilterRule,
    provider_guid: GUID,
    sublayer_guid: GUID,
) -> Result<u64, WfpCallError> {
    let deterministic_key = rule
        .persistent
        .then(|| deterministic_persistent_filter_key(rule));
    let mut content_digest = rule_content_digest(rule, &provider_guid, &sublayer_guid)?;
    if let Some(ref key) = deterministic_key
        && let Some(existing) = find_existing_filter(engine, key)
    {
        if existing.content_digest == content_digest {
            return Ok(existing.id);
        }
        #[allow(unsafe_code, reason = "Delete an out-of-date persistent filter.")]
        // SAFETY: engine is open and existing.id came from FwpmFilterGetByKey0 just now.
        let delete_rc = unsafe { FwpmFilterDeleteById0(engine, existing.id) };
        if delete_rc != 0 {
            return Err(WfpCallError::from_status(
                "FwpmFilterDeleteById0",
                delete_rc,
            ));
        }
    }

    let brand = crate::brand_config::load_windows_brand_config()
        .map_err(|err| WfpCallError::InvalidInput(err.to_string()))?;
    let mut name = encode_utf16_nul(&rule.rule_name)?;
    let mut desc = encode_utf16_nul(&brand.wfp_rule_description)?;
    let mut prov_key = provider_guid;
    let mut weight_val = rule.weight;

    let action_type = match rule.action {
        WfpFilterAction::HardBlock => FWP_ACTION_BLOCK,
        WfpFilterAction::AllowLoopbackProxyOnly => FWP_ACTION_PERMIT,
    };
    let specs = rule_conditions(rule).map_err(|err| WfpCallError::InvalidInput(err.to_string()))?;
    let mut bufs = ConditionBuffers::default();
    let mut conditions = encode_conditions(&specs, &mut bufs)?;
    let condition_count = u32::try_from(conditions.len()).map_err(|_| {
        WfpCallError::InvalidInput(format!(
            "WFP filter `{}` condition count {} exceeds u32",
            rule.rule_name,
            conditions.len()
        ))
    })?;

    let mut filter_id: u64 = 0;
    #[allow(
        unsafe_code,
        reason = "Install ALE WFP filter keyed on principal user security descriptor or package SID."
    )]
    // SAFETY: every pointer in FWPM_FILTER0 and conditions refers to name, desc, prov_key,
    // weight_val, conditions or bufs, all alive and unaliased across FwpmFilterAdd0.
    let rc = unsafe {
        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
        if let Some(key) = deterministic_key {
            filter.filterKey = key;
        }
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: desc.as_mut_ptr(),
        };
        filter.flags = if rule.persistent {
            FWPM_FILTER_FLAG_PERSISTENT
        } else {
            0
        };
        filter.providerKey = &mut prov_key;
        if rule.persistent {
            filter.providerData = FWP_BYTE_BLOB {
                size: u32::try_from(content_digest.len()).unwrap_or(0),
                data: content_digest.as_mut_ptr(),
            };
        }
        filter.layerKey = map_layer_guid(rule.layer);
        filter.subLayerKey = sublayer_guid;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: &mut weight_val,
            },
        };
        filter.numFilterConditions = condition_count;
        filter.filterCondition = conditions.as_mut_ptr();
        filter.action = FWPM_ACTION0 {
            r#type: action_type,
            Anonymous: std::mem::zeroed(),
        };
        FwpmFilterAdd0(engine, &filter, null_mut(), &mut filter_id)
    };
    drop(bufs);
    if rc == u32::from_ne_bytes(FWP_E_ALREADY_EXISTS.to_ne_bytes())
        && let Some(ref key) = deterministic_key
        && let Some(existing) = find_existing_filter(engine, key)
        && existing.content_digest == content_digest
    {
        return Ok(existing.id);
    }
    if rc != 0 {
        return Err(WfpCallError::from_status("FwpmFilterAdd0", rc));
    }
    Ok(filter_id)
}

const fn map_layer_guid(layer: WfpLayer) -> GUID {
    match layer {
        WfpLayer::AleAuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        WfpLayer::AleAuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        WfpLayer::AleAuthRecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        WfpLayer::AleAuthRecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn guid_parts(g: GUID) -> (u32, u16, u16, [u8; 8]) {
        (g.data1, g.data2, g.data3, g.data4)
    }

    #[test]
    fn parses_valid_windows_sids_and_builds_principal_conditions() {
        for sid in [
            "S-1-5-18",
            "S-1-15-2-1001",
            "S-1-15-2-0-1-2-3-4-5-6",
            "S-1-15-2-1-2-3-4-5-6-7-8",
            "S-1-5-80-1234567890-1-2-3-4",
            "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15",
        ] {
            let parsed = LocalAllocSid::parse(sid).expect("valid SID must parse natively");
            assert!(!parsed.sid.is_null());
        }

        let sd = LocalAllocSd::for_user_match_sid("S-1-5-18")
            .expect("valid user SID must build match security descriptor");
        assert!(!sd.ptr.is_null());
        assert!(sd.size > 0);

        let mut bufs = ConditionBuffers::default();
        let encoded = encode_conditions(
            &[
                WfpConditionSpec::Principal(WfpPrincipalMatch::PackageId {
                    package_sid: "S-1-15-2-1-2-3-4-5-6-7-8".into(),
                }),
                WfpConditionSpec::Principal(WfpPrincipalMatch::TokenUser {
                    sid: "S-1-5-80-1234567890-1-2-3-4".into(),
                }),
            ],
            &mut bufs,
        )
        .expect("principal conditions must build");
        let [package, user] = encoded.as_slice() else {
            panic!("two conditions expected");
        };
        assert_eq!(
            guid_parts(package.fieldKey),
            guid_parts(FWPM_CONDITION_ALE_PACKAGE_ID)
        );
        assert_eq!(package.conditionValue.r#type, FWP_SID);
        assert_eq!(
            guid_parts(user.fieldKey),
            guid_parts(FWPM_CONDITION_ALE_USER_ID)
        );
        assert_eq!(user.conditionValue.r#type, FWP_SECURITY_DESCRIPTOR_TYPE);
        #[allow(
            unsafe_code,
            reason = "Verify self-relative security descriptor blob inside live scope."
        )]
        // SAFETY: the sd pointer refers to a blob owned by bufs, alive for this scope.
        let blob = unsafe { &*user.conditionValue.Anonymous.sd };
        assert!(blob.size > 0);
        assert!(!blob.data.is_null());
    }

    #[test]
    fn encodes_tcp_and_exact_loopback_address_conditions_per_family() {
        let mut bufs = ConditionBuffers::default();
        let encoded = encode_conditions(
            &[
                WfpConditionSpec::IpProtocol { protocol: 6 },
                WfpConditionSpec::RemoteAddressV4 {
                    host_order: 0x7F00_0001,
                },
                WfpConditionSpec::RemoteAddressV6 {
                    bytes: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                },
                WfpConditionSpec::LoopbackOnly,
            ],
            &mut bufs,
        )
        .expect("conditions");
        let [protocol, v4, v6, loopback] = encoded.as_slice() else {
            panic!("four conditions expected");
        };
        assert_eq!(
            guid_parts(protocol.fieldKey),
            guid_parts(FWPM_CONDITION_IP_PROTOCOL)
        );
        assert_eq!(protocol.conditionValue.r#type, FWP_UINT8);
        assert_eq!(
            guid_parts(v4.fieldKey),
            guid_parts(FWPM_CONDITION_IP_REMOTE_ADDRESS)
        );
        assert_eq!(v4.conditionValue.r#type, FWP_UINT32);
        assert_eq!(v6.conditionValue.r#type, FWP_BYTE_ARRAY16_TYPE);
        #[allow(unsafe_code, reason = "Read the IPv6 address the condition points at.")]
        // SAFETY: byteArray16 points into bufs, alive for this scope.
        let v6_bytes = unsafe { (*v6.conditionValue.Anonymous.byteArray16).byteArray16 };
        assert_eq!(v6_bytes.last(), Some(&1));
        assert_eq!(loopback.matchType, FWP_MATCH_FLAGS_ALL_SET);
    }

    #[test]
    fn rejects_malformed_or_non_canonical_sids_fail_closed() {
        for bad in [
            "",
            "S-1-",
            "S-1--1001",
            "S-1-15-",
            "S-2-1-0",
            "O:LA",
            "S-1-15-2-1001;bad",
            "S-1-5",
            " S-1-5-18",
            "S-1-5-18 ",
            "\tS-1-5-18",
            "S-1-5-18\n",
            "S-1-5-18\0",
            "S-1-5-018",
            "S-1-05-18",
            "S-1-5-00",
            "S-1-15-02-1001",
            "S-1-281474976710656-1",
            "S-1-5-4294967296",
            "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
            "S-1-0-0",
            "S-1-1-0",
            "S-1-5-7",
            "S-1-5-11",
            "S-1-5-32-545",
        ] {
            assert!(
                validate_wfp_sid_str(bad).is_err(),
                "expected validate_wfp_sid_str `{bad}` to reject"
            );
            assert!(
                LocalAllocSid::parse(bad).is_err(),
                "expected SID `{bad}` to be rejected"
            );
            assert!(
                LocalAllocSd::for_user_match_sid(bad).is_err(),
                "expected SDDL match builder to reject `{bad}`"
            );
        }
    }

    #[test]
    fn persistent_service_filter_keys_are_deterministic_and_layer_distinct() {
        let service_sid = "S-1-5-80-123-456".to_string();
        let plan = crate::wfp::plan_service_wfp_filters(&[service_sid]).expect("service wfp plan");
        assert_eq!(plan.rules.len(), 2);
        let k0 = guid_parts(deterministic_persistent_filter_key(&plan.rules[0]));
        let k0_repeat = guid_parts(deterministic_persistent_filter_key(&plan.rules[0]));
        let k1 = guid_parts(deterministic_persistent_filter_key(&plan.rules[1]));
        assert_eq!(k0, k0_repeat);
        assert_ne!(k0, k1);
    }

    #[test]
    fn any_changed_rule_field_changes_the_content_digest_but_not_the_key() {
        let plan = crate::wfp::plan_service_wfp_filters(&["S-1-5-80-123-456".to_string()])
            .expect("service wfp plan");
        let rule = plan.rules[0].clone();
        let provider = GUID::from_u128(1);
        let sublayer = GUID::from_u128(2);
        let base = rule_content_digest(&rule, &provider, &sublayer).expect("digest");
        let mut heavier = rule.clone();
        heavier.weight = heavier.weight.saturating_add(1);
        let mut other_port = rule.clone();
        other_port.remote_port = Some(443);
        assert_ne!(
            base,
            rule_content_digest(&heavier, &provider, &sublayer).unwrap()
        );
        assert_ne!(
            base,
            rule_content_digest(&other_port, &provider, &sublayer).unwrap()
        );
        assert_ne!(
            base,
            rule_content_digest(&rule, &provider, &provider).unwrap()
        );
        assert_eq!(
            guid_parts(deterministic_persistent_filter_key(&rule)),
            guid_parts(deterministic_persistent_filter_key(&heavier))
        );
    }
}
