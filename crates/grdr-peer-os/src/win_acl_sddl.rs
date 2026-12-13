// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Pure SDDL parsing and Windows trustee classification for filesystem ancestors vs Guardrails spool and private-file policies.

use grdr_wire::windows_identity::{
    DeclaredWindowsIdentities, SID_LOCAL_SYSTEM, SID_TRUSTED_INSTALLER,
};

use crate::PeerError;

/// `type;flags;rights;object;inherited-object;trustee;condition`
pub(crate) const SDDL_ACE_FIELDS: usize = 7;
// Generic/standard/file-specific write, append, delete, DAC, owner, and take-control bits.
const WIN_WRITE_ACCESS_MASK: u32 = 0x500D_0156;
// Read+execute plus container create/append/write-EA/write-attributes permitted on Windows
// %ProgramData% for BUILTIN\Users; excludes DELETE (0x10000), FILE_DELETE_CHILD (0x40),
// WRITE_DAC (0x40000), WRITE_OWNER (0x80000), and Generic Write/All.
const PROGRAM_DATA_USERS_ALLOWED_MASK: u32 = 0x0012_01BF;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DirectoryDaclPolicy {
    Standard,
    SharedProgramDataRoot,
}

pub(crate) fn build_restricted_handle_sddl(
    ace_flags: &str,
    caller_sid: &str,
) -> Result<String, PeerError> {
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    build_restricted_handle_sddl_for(ace_flags, caller_sid, identities)
}

pub(crate) fn build_restricted_handle_sddl_for(
    ace_flags: &str,
    caller_sid: &str,
    identities: &DeclaredWindowsIdentities,
) -> Result<String, PeerError> {
    if !is_valid_sddl_sid(caller_sid) {
        return Err(PeerError::Unverifiable(
            "unexpected characters in current process SID".to_string(),
        ));
    }
    let daemon_sid = identities
        .daemon()
        .map(|d| d.account_sid.as_str())
        .ok_or_else(|| {
            PeerError::Unverifiable("declared Windows daemon identity missing".to_string())
        })?;
    let daemon_trustee = if daemon_sid == SID_LOCAL_SYSTEM {
        "SY"
    } else {
        daemon_sid
    };
    let caller_ace = if caller_sid == daemon_sid {
        String::new()
    } else {
        format!("(A;{ace_flags};FA;;;{caller_sid})")
    };
    Ok(format!(
        "D:P(A;{ace_flags};FA;;;{daemon_trustee})(A;{ace_flags};FA;;;BA){caller_ace}"
    ))
}

#[must_use]
pub(crate) fn is_valid_sddl_sid(sid: &str) -> bool {
    sid.starts_with("S-1-")
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'S' | b'-'))
}

#[must_use]
pub(crate) fn parse_owner_sddl_token(sddl: &str) -> Option<&str> {
    sddl.strip_prefix("O:")
        .filter(|token| !token.is_empty() && !token.contains(':'))
}

/// Administrators, OS TrustedInstaller, and declared Guardrails service identities; used only for
/// OS filesystem ancestor checks where Windows components may be owned by TrustedInstaller.
#[must_use]
pub(crate) fn is_privileged_os_filesystem_sid(sid: &str) -> bool {
    let Ok(identities) = DeclaredWindowsIdentities::embedded() else {
        return false;
    };
    is_privileged_os_filesystem_sid_for(sid, identities)
}

#[must_use]
pub(crate) fn is_privileged_os_filesystem_sid_for(
    sid: &str,
    identities: &DeclaredWindowsIdentities,
) -> bool {
    matches!(sid, "S-1-5-32-544" | "BA" | "LA" | SID_TRUSTED_INSTALLER)
        || identities.is_trusted_service_sid(sid)
}

/// Administrators and declared Guardrails service identities; never admits `TrustedInstaller` or
/// undeclared service accounts into spool/private-file peer trust.
#[cfg(test)]
#[must_use]
pub(crate) fn is_trusted_guardrails_service_principal(sid: &str) -> bool {
    let Ok(identities) = DeclaredWindowsIdentities::embedded() else {
        return false;
    };
    is_trusted_guardrails_service_principal_for(sid, identities)
}

#[must_use]
pub(crate) fn is_trusted_guardrails_service_principal_for(
    sid: &str,
    identities: &DeclaredWindowsIdentities,
) -> bool {
    matches!(sid, "S-1-5-32-544" | "BA" | "LA") || identities.is_trusted_service_sid(sid)
}

#[must_use]
pub(crate) fn is_bucket_privileged_trustee_for(
    sid: &str,
    identities: &DeclaredWindowsIdentities,
) -> bool {
    matches!(sid, "S-1-5-32-544" | "BA") || identities.is_trusted_service_sid(sid)
}

#[must_use]
pub(crate) fn is_foreign_daemon_lock_owner_for(
    lock_owner_sid: &str,
    bucket_owner_sid: &str,
    identities: &DeclaredWindowsIdentities,
) -> bool {
    is_valid_sddl_sid(lock_owner_sid)
        && is_valid_sddl_sid(bucket_owner_sid)
        && !lock_owner_sid.eq_ignore_ascii_case(bucket_owner_sid)
        && is_bucket_privileged_trustee_for(lock_owner_sid, identities)
}

#[must_use]
pub(crate) fn is_declared_guardrails_service_sid_for(
    sid: &str,
    identities: &DeclaredWindowsIdentities,
) -> bool {
    sid.starts_with("S-1-5-80-") && is_valid_sddl_sid(sid) && identities.is_trusted_service_sid(sid)
}

#[must_use]
pub(crate) fn private_file_principal(sid: &str, caller_sid: Option<&str>) -> bool {
    let Ok(identities) = DeclaredWindowsIdentities::embedded() else {
        return caller_sid == Some(sid);
    };
    private_file_principal_for(sid, caller_sid, identities)
}

#[must_use]
pub(crate) fn private_file_principal_for(
    sid: &str,
    caller_sid: Option<&str>,
    identities: &DeclaredWindowsIdentities,
) -> bool {
    matches!(sid, "S-1-5-32-544" | "BA" | "LA")
        || identities.is_trusted_service_sid(sid)
        || caller_sid == Some(sid)
}

pub(crate) fn validate_private_file_dacl(
    sddl: &str,
    caller_sid: Option<&str>,
) -> Result<(), PeerError> {
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    validate_private_file_dacl_for(sddl, caller_sid, identities)
}

pub(crate) fn validate_private_file_dacl_for(
    sddl: &str,
    caller_sid: Option<&str>,
    identities: &DeclaredWindowsIdentities,
) -> Result<(), PeerError> {
    let Some(header) = sddl
        .strip_prefix("D:")
        .map(|rest| rest.split('(').next().unwrap_or_default())
    else {
        return Err(PeerError::PathUnsafe(
            "Private file requires a DACL.".into(),
        ));
    };
    if sddl.contains("NO_ACCESS_CONTROL") || !header.contains('P') {
        return Err(PeerError::PathUnsafe(
            "Private file requires a protected DACL (SE_DACL_PROTECTED).".into(),
        ));
    }
    for body in sddl_ace_bodies(sddl)? {
        let mut fields = body.splitn(SDDL_ACE_FIELDS, ';');
        let kind = fields.next().unwrap_or_default();
        let flags = fields.next().unwrap_or_default();
        let trustee = fields.nth(3).unwrap_or_default();
        if matches!(kind, "D" | "OD" | "XD" | "ZD") || ace_has_flag(flags, b"IO") {
            continue;
        }
        if !matches!(trustee, "OW" | "S-1-3-4")
            && !private_file_principal_for(trustee, caller_sid, identities)
        {
            return Err(PeerError::PathForeign);
        }
    }
    Ok(())
}

pub(crate) fn validate_owner_sid(
    owner_sid: &str,
    owner_sddl_token: Option<&str>,
    caller_sid: Option<&str>,
    protected: bool,
) -> Result<(), PeerError> {
    if is_privileged_os_filesystem_sid(owner_sid)
        || owner_sddl_token.is_some_and(is_privileged_os_filesystem_sid)
    {
        return Ok(());
    }
    if !protected && caller_sid.is_some_and(|caller| caller == owner_sid) {
        return Ok(());
    }
    Err(PeerError::PathForeign)
}

pub(crate) fn validate_dacl_sddl(
    sddl: &str,
    owner_sid: &str,
    owner_sddl_token: Option<&str>,
    caller_sid: Option<&str>,
    protected: bool,
) -> Result<(), PeerError> {
    validate_dacl_sddl_with_policy(
        sddl,
        owner_sid,
        owner_sddl_token,
        caller_sid,
        protected,
        DirectoryDaclPolicy::Standard,
    )
}

pub(crate) fn validate_program_data_root_dacl_sddl(
    sddl: &str,
    owner_sid: &str,
    owner_sddl_token: Option<&str>,
) -> Result<(), PeerError> {
    validate_dacl_sddl_with_policy(
        sddl,
        owner_sid,
        owner_sddl_token,
        None,
        true,
        DirectoryDaclPolicy::SharedProgramDataRoot,
    )
}

fn validate_dacl_sddl_with_policy(
    sddl: &str,
    owner_sid: &str,
    owner_sddl_token: Option<&str>,
    caller_sid: Option<&str>,
    protected: bool,
    policy: DirectoryDaclPolicy,
) -> Result<(), PeerError> {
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

        if !matches!(ace_type, "A" | "OA" | "XA" | "ZA") {
            continue;
        }
        if !ace_grants_write(rights) {
            continue;
        }
        let inherit_only = ace_has_flag(ace_flags, b"IO");
        if is_trusted_write_trustee(
            trustee,
            owner_sid,
            owner_sddl_token,
            caller_sid,
            protected,
            inherit_only,
        ) {
            continue;
        }
        if policy == DirectoryDaclPolicy::SharedProgramDataRoot
            && is_shared_program_data_users_ace(ace_type, ace_flags, rights, trustee)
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

fn has_only_container_ace_flags(flags: &str) -> bool {
    let bytes = flags.as_bytes();
    bytes.len().is_multiple_of(2)
        && bytes
            .as_chunks::<2>()
            .0
            .iter()
            .all(|pair| matches!(pair, b"CI" | b"NP" | b"IO" | b"ID"))
}

fn sddl_file_right_bit(token: &[u8; 2]) -> Option<u32> {
    match token {
        b"CC" => Some(0x0000_0001),
        b"DC" => Some(0x0000_0002),
        b"LC" => Some(0x0000_0004),
        b"SW" => Some(0x0000_0008),
        b"RP" => Some(0x0000_0010),
        b"WP" => Some(0x0000_0020),
        b"DT" => Some(0x0000_0040),
        b"LO" => Some(0x0000_0080),
        b"CR" => Some(0x0000_0100),
        b"SD" => Some(0x0001_0000),
        b"RC" => Some(0x0002_0000),
        b"WD" => Some(0x0004_0000),
        b"WO" => Some(0x0008_0000),
        b"FA" => Some(0x001F_01FF),
        b"FR" => Some(0x0012_0089),
        b"FW" => Some(0x0012_0116),
        b"FX" => Some(0x0012_00A0),
        b"GA" => Some(0x1000_0000),
        b"GX" => Some(0x2000_0000),
        b"GW" => Some(0x4000_0000),
        b"GR" => Some(0x8000_0000),
        _ => None,
    }
}

fn sddl_file_rights_mask(rights: &str) -> Option<u32> {
    if rights.is_empty() {
        return None;
    }
    if let Some(hex) = rights
        .strip_prefix("0x")
        .or_else(|| rights.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16).ok();
    }
    let bytes = rights.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut mask = 0u32;
    for pair in bytes.as_chunks::<2>().0 {
        mask |= sddl_file_right_bit(pair)?;
    }
    Some(mask)
}

fn is_shared_program_data_users_ace(
    ace_type: &str,
    ace_flags: &str,
    rights: &str,
    trustee: &str,
) -> bool {
    if ace_type != "A" || !matches!(trustee, "BU" | "S-1-5-32-545") {
        return false;
    }
    if !has_only_container_ace_flags(ace_flags) {
        return false;
    }
    sddl_file_rights_mask(rights).is_some_and(|mask| (mask & !PROGRAM_DATA_USERS_ALLOWED_MASK) == 0)
}

/// The body of every top-level ACE in an SDDL string. Conditional ACEs (`XA`, `ZA`, `XD`, ...)
/// carry a parenthesised, possibly quoted expression, so ACEs are delimited by depth rather than
/// by the next `(`.
pub(crate) fn sddl_ace_bodies(sddl: &str) -> Result<Vec<&str>, PeerError> {
    let malformed = || PeerError::PathUnsafe("malformed SDDL ACE".to_string());
    let mut bodies = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut quoted = false;
    for (index, byte) in sddl.bytes().enumerate() {
        match byte {
            b'"' if depth > 0 => quoted = !quoted,
            _ if quoted => {}
            b'(' => {
                if depth == 0 {
                    start = index.checked_add(1).ok_or_else(malformed)?;
                }
                depth = depth.checked_add(1).ok_or_else(malformed)?;
            }
            b')' => {
                depth = depth.checked_sub(1).ok_or_else(malformed)?;
                if depth == 0 {
                    bodies.push(sddl.get(start..index).ok_or_else(malformed)?);
                }
            }
            _ => {}
        }
    }
    if depth != 0 || quoted {
        return Err(malformed());
    }
    Ok(bodies)
}

#[must_use]
pub(crate) fn is_broad_sddl_trustee(trustee: &str) -> bool {
    matches!(
        trustee,
        "WD" | "AN"
            | "AU"
            | "BU"
            | "IU"
            | "NU"
            | "SU"
            | "DU"
            | "AC"
            | "S-1-1-0"
            | "S-1-5-7"
            | "S-1-5-11"
            | "S-1-5-32-545"
            | "S-1-15-2-1"
    )
}

fn is_trusted_write_trustee(
    trustee: &str,
    owner_sid: &str,
    owner_sddl_token: Option<&str>,
    caller_sid: Option<&str>,
    protected: bool,
    inherit_only: bool,
) -> bool {
    if is_privileged_os_filesystem_sid(trustee) {
        return true;
    }
    if inherit_only && matches!(trustee, "CO" | "CG" | "S-1-3-0" | "S-1-3-1") {
        return true;
    }
    if !protected {
        if caller_sid.is_some_and(|caller| caller == trustee) {
            return true;
        }
        if matches!(trustee, "OW" | "S-1-3-4")
            && (is_privileged_os_filesystem_sid(owner_sid)
                || owner_sddl_token.is_some_and(is_privileged_os_filesystem_sid)
                || caller_sid.is_some_and(|caller| caller == owner_sid))
        {
            return true;
        }
    }
    false
}

#[must_use]
pub(crate) fn ace_has_flag(flags: &str, target: &[u8; 2]) -> bool {
    let bytes = flags.as_bytes();
    bytes.len().is_multiple_of(2) && bytes.as_chunks::<2>().0.iter().any(|pair| pair == target)
}

#[must_use]
pub(crate) fn ace_grants_write(rights: &str) -> bool {
    if rights.is_empty() {
        return false;
    }
    if let Some(hex) = rights
        .strip_prefix("0x")
        .or_else(|| rights.strip_prefix("0X"))
    {
        return match u32::from_str_radix(hex, 16) {
            Ok(mask) => (mask & WIN_WRITE_ACCESS_MASK) != 0,
            Err(_) => true,
        };
    }
    let bytes = rights.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return true;
    }
    bytes.as_chunks::<2>().0.iter().any(|pair| {
        matches!(
            pair,
            b"FA" | b"FW" | b"GA" | b"GW" | b"WD" | b"WO" | b"SD" | b"DC" | b"CC" | b"WP"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_declared_guardrails_service_sid(sid: &str) -> bool {
        let Ok(identities) = DeclaredWindowsIdentities::embedded() else {
            return false;
        };
        is_declared_guardrails_service_sid_for(sid, identities)
    }

    #[test]
    fn private_file_refuses_read_access_for_other_accounts() {
        let service = "S-1-5-21-100-200-300-1001";
        assert!(
            validate_private_file_dacl(
                &format!("D:P(A;;FA;;;SY)(A;;FR;;;{service})"),
                Some(service)
            )
            .is_ok()
        );
        assert!(
            validate_private_file_dacl(
                &format!("D:PAI(A;;FA;;;SY)(A;;FR;;;{service})"),
                Some(service)
            )
            .is_ok()
        );
        assert!(
            validate_private_file_dacl(
                &format!("D:AI(A;ID;FA;;;SY)(A;ID;FR;;;{service})"),
                Some(service)
            )
            .is_err()
        );
        assert!(validate_private_file_dacl("D:(A;;FA;;;SY)", Some(service)).is_err());
        assert!(validate_private_file_dacl("D:P(A;;FA;;;SY)(A;;FR;;;AU)", Some(service)).is_err());
        assert!(validate_private_file_dacl("D:P(A;;FA;;;SY)(A;;FR;;;NS)", Some(service)).is_err());
        assert!(validate_private_file_dacl("D:NO_ACCESS_CONTROL", Some(service)).is_err());
    }

    #[test]
    fn trusted_installer_and_undeclared_local_system_are_refused_outside_os_ancestors() {
        assert!(is_privileged_os_filesystem_sid(SID_TRUSTED_INSTALLER));
        assert!(!is_trusted_guardrails_service_principal(
            SID_TRUSTED_INSTALLER
        ));
        assert!(!is_declared_guardrails_service_sid(SID_TRUSTED_INSTALLER));

        assert!(!private_file_principal(SID_TRUSTED_INSTALLER, None));
        assert_eq!(
            validate_private_file_dacl(
                &format!("D:P(A;;FA;;;BA)(A;;FR;;;{SID_TRUSTED_INSTALLER})"),
                None,
            ),
            Err(PeerError::PathForeign)
        );

        let brand = include_str!("../../../contracts/interface/brand/brand.toml");
        let custom = r#"{
          "schema": "grdr.windows.services.v1alpha1",
          "services": [
            {
              "role": "daemon",
              "brand_key": "windows_daemon_service",
              "account_kind": "local_service",
              "start_type": "auto",
              "sid_type": "unrestricted",
              "network": "none",
              "outbound_network": false
            }
          ]
        }"#;
        let ids = DeclaredWindowsIdentities::from_manifests(brand, custom).unwrap();
        assert!(!private_file_principal_for("SY", None, &ids));
        assert!(!private_file_principal_for(
            grdr_wire::windows_identity::SID_LOCAL_SYSTEM,
            None,
            &ids
        ));
        assert!(private_file_principal_for("LS", None, &ids));
        assert!(private_file_principal_for(
            grdr_wire::windows_identity::SID_LOCAL_SERVICE,
            None,
            &ids
        ));
        assert_eq!(
            validate_private_file_dacl_for("D:P(A;;FA;;;SY)(A;;FA;;;BA)", None, &ids),
            Err(PeerError::PathForeign)
        );
        assert!(validate_private_file_dacl_for("D:P(A;;FA;;;LS)(A;;FA;;;BA)", None, &ids).is_ok());
        let custom_sddl =
            build_restricted_handle_sddl_for("", "S-1-5-21-100-200-300-1001", &ids).unwrap();
        assert!(!custom_sddl.contains(";;;SY)"));
        assert!(custom_sddl.contains(";;;S-1-5-19)"));
        assert!(
            validate_private_file_dacl_for(&custom_sddl, Some("S-1-5-21-100-200-300-1001"), &ids)
                .is_ok()
        );
    }

    #[test]
    fn restricted_handle_sddl_uses_embedded_daemon_and_rejects_malformed_caller() {
        let user_sid = "S-1-5-21-100-200-300-1001";
        let user_sddl = build_restricted_handle_sddl("OICI", user_sid).expect("user SDDL");
        assert_eq!(
            user_sddl,
            format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user_sid})")
        );
        assert!(validate_private_file_dacl(&user_sddl, Some(user_sid)).is_ok());

        let daemon_sddl =
            build_restricted_handle_sddl("", grdr_wire::windows_identity::SID_LOCAL_SYSTEM)
                .expect("daemon SDDL");
        assert_eq!(daemon_sddl, "D:P(A;;FA;;;SY)(A;;FA;;;BA)");
        assert!(validate_private_file_dacl(&daemon_sddl, None).is_ok());

        assert!(matches!(
            build_restricted_handle_sddl("OICI", "S-1-5-18;injected"),
            Err(PeerError::Unverifiable(_))
        ));
    }

    #[test]
    fn conditional_allow_aces_with_broad_write_fail_closed() {
        for sddl in [
            r#"D:P(A;;FA;;;SY)(XA;;FA;;;WD;(@User.department == "eng"))"#,
            "D:P(A;;FA;;;SY)(ZA;;GW;;;AU;(Member_of {SID(BA)}))",
            r#"D:P(A;;FA;;;SY)(XA;;FA;;;S-1-5-21-7-8-9-1001;(@User.tag == ")("))"#,
        ] {
            assert!(
                validate_dacl_sddl(sddl, "S-1-5-18", Some("SY"), None, true).is_err(),
                "{sddl}"
            );
        }
        assert!(
            validate_dacl_sddl(
                "D:P(A;;FA;;;SY)(XA;;FA;;;BA;(Member_of {SID(BA)}))(XA;;0x1200a9;;;AU;(Exists x))",
                "S-1-5-18",
                Some("SY"),
                None,
                true,
            )
            .is_ok()
        );
        assert_eq!(
            sddl_ace_bodies(r#"D:(XA;;FR;;;AU;(@User.a == ")"))(A;;FA;;;SY)"#).expect("aces"),
            [r#"XA;;FR;;;AU;(@User.a == ")")"#, "A;;FA;;;SY"]
        );
        for malformed in [
            "D:(A;;FA;;;SY",
            "D:(A;;FA;;;SY))",
            r#"D:(XA;;FA;;;SY;(@User.a == "x))"#,
        ] {
            assert!(sddl_ace_bodies(malformed).is_err(), "{malformed}");
        }
        assert!(
            validate_private_file_dacl(
                "D:P(A;;FA;;;SY)(XA;;FR;;;WD;(Exists x))",
                Some("S-1-5-21-7-8-9-1001")
            )
            .is_err()
        );
    }

    #[test]
    fn sddl_write_classification_distinguishes_read_from_write_and_broad_principals() {
        assert!(!ace_grants_write("FRFX"));
        assert!(!ace_grants_write("0x1200a9"));
        assert!(ace_grants_write("FA"));
        assert!(ace_grants_write("GW"));
        assert!(ace_grants_write("0x1301bf"));
        assert!(ace_grants_write("0x40000000"));

        assert!(
            validate_dacl_sddl(
                "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;AU)",
                "S-1-5-18",
                Some("SY"),
                None,
                true,
            )
            .is_ok()
        );
        assert!(
            validate_dacl_sddl(
                "D:(A;;FA;;;SY)(A;;FW;;;WD)",
                "S-1-5-18",
                Some("SY"),
                Some("S-1-5-21-100-200"),
                false,
            )
            .is_err()
        );
        assert!(
            validate_dacl_sddl(
                "D:(A;;FA;;;SY)(A;;FA;;;S-1-5-21-100-200)",
                "S-1-5-18",
                Some("SY"),
                Some("S-1-5-21-100-200"),
                true,
            )
            .is_err()
        );
        assert!(
            validate_dacl_sddl(
                "D:(A;;FA;;;SY)(A;;FA;;;S-1-5-21-100-200)",
                "S-1-5-21-100-200",
                Some("S-1-5-21-100-200"),
                Some("S-1-5-21-100-200"),
                false,
            )
            .is_ok()
        );
    }

    #[test]
    fn local_admin_sddl_la_and_owner_token_are_accepted_while_foreign_500_fails_closed() {
        let local_admin_numeric = "S-1-5-21-100-200-300-500";
        let foreign_admin_numeric = "S-1-5-21-999-888-777-500";
        let local_caller = "S-1-5-21-100-200-300-1001";

        assert!(is_privileged_os_filesystem_sid("LA"));
        assert!(is_trusted_guardrails_service_principal("LA"));
        assert_eq!(parse_owner_sddl_token("O:LA"), Some("LA"));
        assert_eq!(
            parse_owner_sddl_token("O:S-1-5-21-999-888-777-500"),
            Some(foreign_admin_numeric)
        );
        for malformed in ["", "D:P", "O:", "O:LA:extra"] {
            assert_eq!(parse_owner_sddl_token(malformed), None);
            assert_eq!(
                validate_owner_sid(
                    local_admin_numeric,
                    parse_owner_sddl_token(malformed),
                    None,
                    true,
                ),
                Err(PeerError::PathForeign)
            );
        }

        let la_token = parse_owner_sddl_token("O:LA");
        assert!(validate_owner_sid(local_admin_numeric, la_token, None, true).is_ok());
        assert!(
            validate_owner_sid(local_admin_numeric, la_token, Some(local_caller), false).is_ok()
        );
        assert!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;LA)",
                local_admin_numeric,
                la_token,
                Some(local_caller),
                false,
            )
            .is_ok()
        );
        assert!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;LA)(A;;FA;;;OW)",
                local_admin_numeric,
                la_token,
                Some(local_caller),
                false,
            )
            .is_ok()
        );
        assert!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;LA)",
                local_admin_numeric,
                la_token,
                None,
                true,
            )
            .is_ok()
        );
        assert_eq!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;;FA;;;OW)",
                local_admin_numeric,
                la_token,
                None,
                true,
            ),
            Err(PeerError::PathForeign)
        );

        let foreign_token = parse_owner_sddl_token("O:S-1-5-21-999-888-777-500");
        assert_eq!(
            validate_owner_sid(foreign_admin_numeric, foreign_token, None, true),
            Err(PeerError::PathForeign)
        );
        assert_eq!(
            validate_owner_sid(
                foreign_admin_numeric,
                foreign_token,
                Some(local_caller),
                false,
            ),
            Err(PeerError::PathForeign)
        );
        assert_eq!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;;FA;;;OW)",
                foreign_admin_numeric,
                foreign_token,
                Some(local_caller),
                false,
            ),
            Err(PeerError::PathForeign)
        );
    }

    #[test]
    fn unprivileged_and_broad_sddl_trustees_fail_closed() {
        let foreign_user = "S-1-5-21-100-200-300-1001";
        for sid in ["LG", "BU", "WD", foreign_user] {
            assert!(!is_privileged_os_filesystem_sid(sid));
            assert!(!is_trusted_guardrails_service_principal(sid));
            assert_eq!(
                validate_owner_sid(sid, Some(sid), None, true),
                Err(PeerError::PathForeign)
            );
            assert_eq!(
                validate_owner_sid(sid, Some(sid), Some("S-1-5-21-100-200-300-500"), false),
                Err(PeerError::PathForeign)
            );
        }

        assert_eq!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;LG)",
                "S-1-5-18",
                Some("SY"),
                Some("S-1-5-21-100-200-300-500"),
                false,
            ),
            Err(PeerError::PathForeign)
        );
        assert!(matches!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BU)",
                "S-1-5-18",
                Some("SY"),
                Some("S-1-5-21-100-200-300-500"),
                false,
            ),
            Err(PeerError::PathUnsafe(_))
        ));
        assert!(matches!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;WD)",
                "S-1-5-18",
                Some("SY"),
                Some("S-1-5-21-100-200-300-500"),
                false,
            ),
            Err(PeerError::PathUnsafe(_))
        ));
        assert_eq!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-100-200-300-1001)",
                "S-1-5-18",
                Some("SY"),
                Some("S-1-5-21-100-200-300-500"),
                false,
            ),
            Err(PeerError::PathForeign)
        );
        assert_eq!(
            validate_dacl_sddl(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-100-200-300-1001)",
                "S-1-5-18",
                Some("SY"),
                Some(foreign_user),
                true,
            ),
            Err(PeerError::PathForeign)
        );
    }

    #[test]
    fn foreign_service_sid_and_undeclared_builtin_services_are_refused_in_acls() {
        let spooler = grdr_wire::windows_identity::derive_windows_service_sid("Spooler").unwrap();
        let declared_engine =
            grdr_wire::windows_identity::derive_windows_service_sid("grdr-engine").unwrap();
        assert!(is_privileged_os_filesystem_sid(&declared_engine));
        assert!(is_trusted_guardrails_service_principal(&declared_engine));
        assert!(is_declared_guardrails_service_sid(&declared_engine));
        assert!(validate_owner_sid(&declared_engine, None, None, true).is_ok());

        for denied in [spooler.as_str(), "S-1-5-19", "LS", "S-1-5-20", "NS"] {
            assert!(!is_privileged_os_filesystem_sid(denied), "{denied}");
            assert!(!is_trusted_guardrails_service_principal(denied), "{denied}");
            assert!(
                validate_owner_sid(denied, Some(denied), None, true).is_err(),
                "owner {denied} should fail closed"
            );
            let dacl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{denied})");
            assert!(
                validate_dacl_sddl(&dacl, "S-1-5-18", Some("SY"), None, true).is_err(),
                "write ACE for {denied} should fail closed"
            );
        }

        let brand = include_str!("../../../contracts/interface/brand/brand.toml");
        let custom = r#"{
          "schema": "grdr.windows.services.v1alpha1",
          "services": [
            {
              "role": "daemon",
              "brand_key": "windows_daemon_service",
              "account_kind": "local_system",
              "start_type": "auto",
              "sid_type": "unrestricted",
              "network": "none",
              "outbound_network": false
            },
            {
              "role": "uplink",
              "brand_key": "windows_uplink_service",
              "account_kind": "local_service",
              "start_type": "demand",
              "sid_type": "restricted",
              "network": "outbound_server_and_updates",
              "outbound_network": true
            }
          ]
        }"#;
        let ids = DeclaredWindowsIdentities::from_manifests(brand, custom).unwrap();
        assert!(is_privileged_os_filesystem_sid_for("S-1-5-19", &ids));
        assert!(is_privileged_os_filesystem_sid_for("LS", &ids));
        assert!(is_trusted_guardrails_service_principal_for(
            "S-1-5-19", &ids
        ));
        assert!(!is_privileged_os_filesystem_sid_for("S-1-5-20", &ids));
        assert!(!is_privileged_os_filesystem_sid_for("NS", &ids));
    }

    #[test]
    fn program_data_root_dacl_allows_only_bounded_users_container_create_ace() {
        let program_data_sddl = "D:PAI(A;OICIIO;GA;;;CO)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;CI;DCLCRPCR;;;BU)";
        assert!(validate_dacl_sddl(program_data_sddl, "S-1-5-18", Some("SY"), None, true).is_err());
        assert!(
            validate_program_data_root_dacl_sddl(program_data_sddl, "S-1-5-18", Some("SY")).is_ok()
        );
        let numeric_bu =
            "D:PAI(A;OICIIO;GA;;;CO)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;CI;0x116;;;S-1-5-32-545)";
        assert!(validate_program_data_root_dacl_sddl(numeric_bu, "S-1-5-18", Some("SY")).is_ok());

        for dangerous in [
            "D:PAI(A;OICI;FA;;;SY)(A;CI;DCLCDTRP;;;BU)",
            "D:PAI(A;OICI;FA;;;SY)(A;CI;DCLCRPCRSD;;;BU)",
            "D:PAI(A;OICI;FA;;;SY)(A;CI;DCLCRPCRWD;;;BU)",
            "D:PAI(A;OICI;FA;;;SY)(A;CI;DCLCRPCRWO;;;BU)",
            "D:PAI(A;OICI;FA;;;SY)(A;CI;FA;;;BU)",
            "D:PAI(A;OICI;FA;;;SY)(A;CI;GW;;;BU)",
            "D:PAI(A;OICI;FA;;;SY)(A;CI;0x156;;;BU)",
            "D:PAI(A;OICI;FA;;;SY)(A;CI;0x10116;;;BU)",
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;DCLCRPCR;;;BU)",
            "D:PAI(A;OICI;FA;;;SY)(XA;CI;DCLCRPCR;;;BU;(Exists x))",
            "D:PAI(A;OICI;FA;;;SY)(A;CI;DCLCRPCR;;;WD)",
            "D:PAI(A;OICI;FA;;;SY)(A;CI;DCLCRPCR;;;AU)",
        ] {
            assert!(
                validate_program_data_root_dacl_sddl(dangerous, "S-1-5-18", Some("SY")).is_err(),
                "must fail closed on dangerous ProgramData ACL: {dangerous}"
            );
        }
    }

    #[test]
    fn foreign_daemon_lock_owner_matches_daemon_or_admin_only_when_differing_from_bucket() {
        let embedded = DeclaredWindowsIdentities::embedded().expect("embedded identities");
        let daemon_svc_sid = &embedded.daemon().expect("daemon").service_sid;
        let user_sid = "S-1-5-21-100-200-300-1001";
        let other_user_sid = "S-1-5-21-100-200-300-1002";

        assert!(is_foreign_daemon_lock_owner_for(
            grdr_wire::windows_identity::SID_LOCAL_SYSTEM,
            user_sid,
            embedded,
        ));
        assert!(is_foreign_daemon_lock_owner_for(
            daemon_svc_sid,
            user_sid,
            embedded,
        ));
        assert!(is_foreign_daemon_lock_owner_for(
            "S-1-5-32-544",
            user_sid,
            embedded,
        ));
        assert!(is_foreign_daemon_lock_owner_for(
            grdr_wire::windows_identity::SID_LOCAL_SYSTEM,
            "S-1-5-32-544",
            embedded,
        ));

        assert!(!is_foreign_daemon_lock_owner_for(
            grdr_wire::windows_identity::SID_LOCAL_SYSTEM,
            grdr_wire::windows_identity::SID_LOCAL_SYSTEM,
            embedded,
        ));
        assert!(!is_foreign_daemon_lock_owner_for(
            "S-1-5-32-544",
            "S-1-5-32-544",
            embedded,
        ));
        assert!(!is_foreign_daemon_lock_owner_for(
            user_sid, user_sid, embedded,
        ));
        assert!(!is_foreign_daemon_lock_owner_for(
            other_user_sid,
            user_sid,
            embedded,
        ));
        assert!(!is_foreign_daemon_lock_owner_for(
            SID_TRUSTED_INSTALLER,
            user_sid,
            embedded,
        ));

        let brand = include_str!("../../../contracts/interface/brand/brand.toml");
        let custom = r#"{
          "schema": "grdr.windows.services.v1alpha1",
          "services": [
            {
              "role": "daemon",
              "brand_key": "windows_daemon_service",
              "account_kind": "local_service",
              "start_type": "auto",
              "sid_type": "unrestricted",
              "network": "none",
              "outbound_network": false
            }
          ]
        }"#;
        let custom_ids = DeclaredWindowsIdentities::from_manifests(brand, custom).unwrap();
        assert!(is_foreign_daemon_lock_owner_for(
            grdr_wire::windows_identity::SID_LOCAL_SERVICE,
            user_sid,
            &custom_ids,
        ));
        assert!(!is_foreign_daemon_lock_owner_for(
            grdr_wire::windows_identity::SID_LOCAL_SYSTEM,
            user_sid,
            &custom_ids,
        ));
    }
}
