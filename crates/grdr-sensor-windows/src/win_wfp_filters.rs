// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_TYPE,
    FWP_SECURITY_DESCRIPTOR_TYPE, FWP_SID, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64,
    FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_ALE_PACKAGE_ID, FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_FLAGS,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FwpmFilterAdd0,
    FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, PSID, SID};
use windows_sys::core::GUID;

use crate::wfp::{WfpFilterAction, WfpFilterRule, WfpLayer, WfpPrincipalMatch};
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

struct FwpAppIdBlob {
    ptr: *mut FWP_BYTE_BLOB,
}

impl Drop for FwpAppIdBlob {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            #[allow(
                unsafe_code,
                reason = "Release FWP_BYTE_BLOB allocated by FwpmGetAppIdFromFileName0."
            )]
            // SAFETY: self.ptr came from FwpmGetAppIdFromFileName0 and is freed once via FwpmFreeMemory0.
            unsafe {
                let mut target = self.ptr.cast::<core::ffi::c_void>();
                FwpmFreeMemory0(&mut target);
            }
            self.ptr = null_mut();
        }
    }
}

impl FwpAppIdBlob {
    fn from_path(app_path: &str) -> Result<Self, WfpCallError> {
        crate::wfp::validate_wfp_app_path(std::path::Path::new(app_path))
            .map_err(|err| WfpCallError::InvalidInput(err.to_string()))?;
        let wide = encode_utf16_nul(app_path)?;
        let mut raw_blob: *mut FWP_BYTE_BLOB = null_mut();
        #[allow(
            unsafe_code,
            reason = "Resolve executable image path to WFP ALE_APP_ID blob."
        )]
        // SAFETY: wide is NUL-terminated UTF-16 and raw_blob receives BFE-allocated FWP_BYTE_BLOB.
        let rc = unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut raw_blob) };
        let guard = Self { ptr: raw_blob };
        if rc != 0 {
            return Err(WfpCallError::from_status("FwpmGetAppIdFromFileName0", rc));
        }
        if guard.ptr.is_null() {
            return Err(WfpCallError::ConversionFailed {
                op: "FwpmGetAppIdFromFileName0",
                detail: format!("returned null blob for `{app_path}`"),
            });
        }
        Ok(guard)
    }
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
    app_ids: Vec<FwpAppIdBlob>,
    blobs: Vec<Box<FWP_BYTE_BLOB>>,
    v6_addresses: Vec<Box<FWP_BYTE_ARRAY16>>,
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
            WfpConditionSpec::AppId { app_path } => {
                let guard = FwpAppIdBlob::from_path(app_path)?;
                let byte_blob = guard.ptr;
                bufs.app_ids.push(guard);
                condition(
                    FWPM_CONDITION_ALE_APP_ID,
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            byteBlob: byte_blob,
                        },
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

pub(crate) fn install_single_filter(
    engine: HANDLE,
    rule: &WfpFilterRule,
    provider_guid: GUID,
    sublayer_guid: GUID,
) -> Result<u64, WfpCallError> {
    let brand = crate::brand_config::load_windows_brand_config()
        .map_err(|err| WfpCallError::InvalidInput(err.to_string()))?;
    let mut name = encode_utf16_nul(&rule.rule_name)?;
    let mut desc = encode_utf16_nul(&brand.wfp_rule_description)?;
    let mut prov_key = provider_guid;
    let mut weight_val = rule.weight;

    let action_type = match rule.action {
        WfpFilterAction::HardBlock => FWP_ACTION_BLOCK,
        WfpFilterAction::AllowLoopbackProxyOnly | WfpFilterAction::AllowServiceChildEgress => {
            FWP_ACTION_PERMIT
        }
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
    fn encodes_service_sid_and_app_id_conditions_for_live_executable() {
        use crate::wfp::{WfpPrincipalKey, WfpTraffic};
        let exe = std::env::current_exe().expect("test executable path");
        let rule = WfpFilterRule {
            rule_name: "grdr-child-egress-permit-uplink-test".into(),
            layer: WfpLayer::AleAuthConnectV4,
            principal: WfpPrincipalKey::ServiceSidAndAppId {
                service_sid: "S-1-5-80-1234567890-1-2-3-4".into(),
                app_path: exe.to_string_lossy().into_owned(),
            },
            action: WfpFilterAction::AllowServiceChildEgress,
            weight: 200,
            persistent: false,
            remote_port: None,
            traffic: WfpTraffic::Any,
            protocol: None,
            remote_address: None,
        };
        let specs = rule_conditions(&rule).expect("rule conditions");
        let mut bufs = ConditionBuffers::default();
        let encoded = encode_conditions(&specs, &mut bufs).expect("encode app id condition");
        let [user, app_id] = encoded.as_slice() else {
            panic!("expected ALE_USER_ID and ALE_APP_ID conditions");
        };
        assert_eq!(
            guid_parts(user.fieldKey),
            guid_parts(FWPM_CONDITION_ALE_USER_ID)
        );
        assert_eq!(
            guid_parts(app_id.fieldKey),
            guid_parts(FWPM_CONDITION_ALE_APP_ID)
        );
        assert_eq!(app_id.conditionValue.r#type, FWP_BYTE_BLOB_TYPE);
        #[allow(unsafe_code, reason = "Verify returned ALE_APP_ID blob is non-empty.")]
        // SAFETY: byteBlob is owned by bufs.app_ids, alive for this scope.
        let blob = unsafe { &*app_id.conditionValue.Anonymous.byteBlob };
        assert!(blob.size > 0 && !blob.data.is_null());
        assert!(FwpAppIdBlob::from_path(r"relative\missing.exe").is_err());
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
}
