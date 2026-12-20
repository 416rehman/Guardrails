// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pure SDDL validation helpers for machine-wide managed agent settings directories and files.

use crate::PeerError;
use crate::win_acl_sddl::{
    SDDL_ACE_FIELDS, ace_grants_write, ace_has_flag, is_broad_sddl_trustee,
    is_privileged_os_filesystem_sid, sddl_ace_bodies,
};

const WIN_WRITE_ACCESS_MASK: u32 = 0x500D_0156;
const WIN_READ_DATA_MASK: u32 = 0x0012_0089;
const WIN_GENERIC_READ_MASK: u32 = 0x8000_0000;
const WIN_GENERIC_ALL_MASK: u32 = 0x1000_0000;
const PROGRAM_DATA_CREATE_ACCESS: u32 = 0x116;
#[cfg(any(windows, test))]
const POLICY_KEY_PREFIX: &str = "Software\\Policies\\";

/// Validates the DACL of `C:\ProgramData` (which grants `BUILTIN\Users` container-inherit create
/// rights without object inheritance). Managed subdirectories below it enforce strict DACLs.
pub(crate) fn validate_program_data_dacl(sddl: &str) -> Result<(), PeerError> {
    if sddl.contains("NO_ACCESS_CONTROL") || !sddl.starts_with("D:") {
        return Err(PeerError::PathUnsafe(
            "DACL missing or grants unrestricted access".to_string(),
        ));
    }
    for ace_body in sddl_ace_bodies(sddl)? {
        let mut fields = ace_body.splitn(SDDL_ACE_FIELDS, ';');
        let ace_type = fields.next().unwrap_or("");
        let ace_flags = fields.next().unwrap_or("");
        let rights = fields.next().unwrap_or("");
        let _obj_guid = fields.next();
        let _inherit_guid = fields.next();
        let trustee = fields.next().unwrap_or("");

        if !matches!(ace_type, "A" | "OA" | "XA" | "ZA") || !ace_grants_write(rights) {
            continue;
        }
        let inherit_only = ace_has_flag(ace_flags, b"IO");
        if is_privileged_os_filesystem_sid(trustee)
            || (inherit_only && matches!(trustee, "CO" | "CG" | "S-1-3-0" | "S-1-3-1"))
            || is_program_data_users_create_ace(trustee, ace_flags, rights)
        {
            continue;
        }
        if is_broad_sddl_trustee(trustee) {
            return Err(PeerError::PathUnsafe(format!(
                "untrusted broad write ACE for principal {trustee}"
            )));
        }
        return Err(PeerError::PathForeign);
    }
    Ok(())
}

/// Returns `true` only when a protected DACL grants non-inherit-only read access to interactive
/// users without denying it.
pub(crate) fn dacl_grants_users_read(sddl: &str) -> bool {
    if sddl.contains("NO_ACCESS_CONTROL") || !sddl.starts_with("D:P") {
        return false;
    }
    let Ok(bodies) = sddl_ace_bodies(sddl) else {
        return false;
    };
    let mut granted = false;
    for ace_body in bodies {
        let mut fields = ace_body.splitn(SDDL_ACE_FIELDS, ';');
        let ace_type = fields.next().unwrap_or("");
        let ace_flags = fields.next().unwrap_or("");
        let rights = fields.next().unwrap_or("");
        let _obj_guid = fields.next();
        let _inherit_guid = fields.next();
        let trustee = fields.next().unwrap_or("");

        if ace_has_flag(ace_flags, b"IO") || !is_interactive_user_group_trustee(trustee) {
            continue;
        }
        if matches!(ace_type, "D" | "OD") {
            return false;
        }
        if matches!(ace_type, "A" | "OA") && ace_grants_read(rights) {
            granted = true;
        }
    }
    granted
}

/// Ensures a machine policy registry lookup stays strictly under `HKLM\Software\Policies\`.
#[cfg(any(windows, test))]
pub(crate) fn validate_machine_policy_query(
    subkey: &str,
    value_name: &str,
) -> Result<(), PeerError> {
    if subkey.is_empty()
        || value_name.is_empty()
        || subkey.chars().any(|c| c == '\0' || c.is_control())
        || value_name.chars().any(|c| c == '\0' || c.is_control())
        || subkey.contains('/')
        || subkey.starts_with('\\')
        || subkey.ends_with('\\')
    {
        return Err(PeerError::Unverifiable(
            "invalid machine policy registry query".into(),
        ));
    }
    let Some(prefix) = subkey.get(..POLICY_KEY_PREFIX.len()) else {
        return Err(PeerError::Unverifiable(
            "machine policy registry subkey must live under Software\\Policies\\".into(),
        ));
    };
    if !prefix.eq_ignore_ascii_case(POLICY_KEY_PREFIX) {
        return Err(PeerError::Unverifiable(
            "machine policy registry subkey must live under Software\\Policies\\".into(),
        ));
    }
    let Some(suffix) = subkey.get(POLICY_KEY_PREFIX.len()..) else {
        return Err(PeerError::Unverifiable(
            "machine policy registry subkey is incomplete".into(),
        ));
    };
    if suffix.is_empty()
        || suffix
            .split('\\')
            .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
    {
        return Err(PeerError::Unverifiable(
            "machine policy registry subkey contains empty or traversal segments".into(),
        ));
    }
    Ok(())
}

fn is_interactive_user_group_trustee(trustee: &str) -> bool {
    matches!(
        trustee,
        "BU" | "S-1-5-32-545" | "AU" | "S-1-5-11" | "WD" | "S-1-1-0"
    )
}

fn is_program_data_users_create_ace(trustee: &str, ace_flags: &str, rights: &str) -> bool {
    if !matches!(trustee, "BU" | "S-1-5-32-545") || !program_data_flags_allowed(ace_flags) {
        return false;
    }
    if let Some(hex) = rights
        .strip_prefix("0x")
        .or_else(|| rights.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16).is_ok_and(|mask| {
            mask != 0 && (mask & WIN_WRITE_ACCESS_MASK & !PROGRAM_DATA_CREATE_ACCESS) == 0
        });
    }
    let bytes = rights.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return false;
    }
    bytes.as_chunks::<2>().0.iter().all(|pair| {
        matches!(
            pair,
            b"DC" | b"LC" | b"RP" | b"CR" | b"RC" | b"LO" | b"SW" | b"FR" | b"FX"
        )
    })
}

fn program_data_flags_allowed(flags: &str) -> bool {
    let bytes = flags.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return false;
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .all(|pair| matches!(pair, b"CI" | b"NP" | b"ID"))
}

fn ace_grants_read(rights: &str) -> bool {
    if rights.is_empty() {
        return false;
    }
    if let Some(hex) = rights
        .strip_prefix("0x")
        .or_else(|| rights.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16).is_ok_and(|mask| {
            (mask & WIN_READ_DATA_MASK) == WIN_READ_DATA_MASK
                || (mask & (WIN_GENERIC_READ_MASK | WIN_GENERIC_ALL_MASK)) != 0
        });
    }
    let bytes = rights.as_bytes();
    bytes.len().is_multiple_of(2)
        && bytes
            .as_chunks::<2>()
            .0
            .iter()
            .any(|pair| matches!(pair, b"FR" | b"GR" | b"FA" | b"GA"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_data_policy_accepts_stock_bu_create_and_rejects_broad_or_object_inherited_aces() {
        let stock_symbolic = "D:PAI(A;OICIIO;GA;;;CO)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;CI;DCLCRPCR;;;BU)";
        assert!(validate_program_data_dacl(stock_symbolic).is_ok());

        let stock_hex = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;CI;0x100116;;;S-1-5-32-545)";
        assert!(validate_program_data_dacl(stock_hex).is_ok());

        for rejected in [
            "D:PAI(A;OICI;FA;;;SY)(A;;0x116;;;WD)",
            "D:PAI(A;OICI;FA;;;SY)(A;;DCLCRPCR;;;WD)",
            "D:PAI(A;OICI;FA;;;SY)(A;;0x116;;;AN)",
            "D:PAI(A;OICI;FA;;;SY)(A;;0x116;;;AC)",
            "D:PAI(A;OICI;FA;;;SY)(A;;0x116;;;AU)",
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;0x116;;;BU)",
            "D:PAI(A;OICI;FA;;;SY)(A;OI;DCLCRPCR;;;BU)",
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;DCLCRPCR;;;BU)",
            "D:PAI(A;OICI;FA;;;SY)(A;CI;0x1301bf;;;BU)",
            "D:PAI(A;OICI;FA;;;SY)(A;CI;FA;;;BU)",
            "D:PAI(A;OICI;FA;;;SY)(A;;0x116;;;S-1-5-21-100-200-300-1001)",
        ] {
            assert!(
                validate_program_data_dacl(rejected).is_err(),
                "must reject ProgramData SDDL {rejected}"
            );
        }
    }

    #[test]
    fn managed_file_readability_requires_protected_dacl_with_user_read() {
        assert!(dacl_grants_users_read(
            "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)"
        ));
        assert!(dacl_grants_users_read(
            "D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x120089;;;S-1-5-32-545)"
        ));
        assert!(!dacl_grants_users_read("D:P(A;;FA;;;SY)(A;;FA;;;BA)"));
        assert!(!dacl_grants_users_read("D:(A;;FA;;;SY)(A;;FR;;;BU)"));
        assert!(!dacl_grants_users_read("D:P(D;;FR;;;BU)(A;;FR;;;BU)"));
    }

    #[test]
    fn machine_policy_query_rejects_empty_root_outside_policies_and_traversal() {
        for (subkey, value) in [
            ("", "Settings"),
            ("Software\\Policies", "Settings"),
            ("Software\\Policies\\", "Settings"),
            ("Software\\Microsoft\\Windows", "Settings"),
            ("Software\\Policies\\..\\Other", "Settings"),
            ("Software\\Policies\\Vendor", ""),
            ("Software/Policies/Vendor", "Settings"),
        ] {
            assert!(
                validate_machine_policy_query(subkey, value).is_err(),
                "must reject ({subkey}, {value})"
            );
        }
        assert!(
            validate_machine_policy_query("Software\\Policies\\ClaudeCode", "Settings").is_ok()
        );
    }
}
