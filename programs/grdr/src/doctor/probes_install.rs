// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! How this machine's programs were installed, who updates them, and whether they keep slots
//! (`docs/design/24` section 5).

use grdr_wire::install_descriptor::{
    DescriptorState, InstallMethod, detect_install_method, has_verified_brand_package_identity,
    read_descriptor_beside,
};
use grdr_wire::install_layout::{install_layout_for, load_brand_install_names};

use crate::doctor::codes::{CODE_DOC_INSTALL_ATTENTION, CODE_DOC_INSTALL_OK};
use crate::doctor::model::{
    AssuranceRequirement, DoctorProbeContext, DoctorSectionDetails, DoctorSectionReport,
    DoctorSectionState, InstallFacts, InstallSlotState,
};
use crate::version::UpdateAuthorityKind;

impl InstallFacts {
    /// Reads the descriptor beside this program and the process's package identity.
    #[must_use]
    pub fn from_system() -> Self {
        let exe = std::env::current_exe().ok();
        let descriptor = exe
            .as_deref()
            .map_or(DescriptorState::Absent, read_descriptor_beside);
        let package_full_name = grdr_peer_os::win_package::current_package_full_name();
        let admin_protected_exe = exe
            .as_deref()
            .and_then(std::path::Path::parent)
            .is_some_and(grdr_peer_os::fs_open::is_admin_protected_dir);
        let effective_descriptor = effective_descriptor_for(
            descriptor,
            package_full_name.as_deref(),
            admin_protected_exe,
        );
        let install_method = match (exe.as_deref(), load_brand_install_names()) {
            (Some(exe), Some(names)) => detect_install_method(
                exe,
                &install_layout_for(grdr_wire::data_dirs::current_platform(), &names),
                effective_descriptor,
            ),
            _ => InstallMethod::Unknown,
        };
        Self {
            install_method,
            descriptor,
            package_full_name,
        }
    }
}

fn effective_descriptor_for(
    descriptor: DescriptorState,
    package_full_name: Option<&str>,
    admin_protected_exe: bool,
) -> DescriptorState {
    match descriptor {
        DescriptorState::Present(d)
            if (d.install_method == InstallMethod::Msix
                && !has_verified_brand_package_identity(package_full_name))
                || (d.install_method != InstallMethod::Msix && !admin_protected_exe) =>
        {
            DescriptorState::Absent
        }
        other => other,
    }
}

pub fn probe_install(ctx: &DoctorProbeContext<'_>) -> DoctorSectionReport {
    install_section(
        ctx.install,
        ctx.version_report.update_authority,
        ctx.version_report.active_slot.as_deref(),
    )
}

fn install_section(
    facts: &InstallFacts,
    authority: UpdateAuthorityKind,
    active_slot: Option<&str>,
) -> DoctorSectionReport {
    let slot_state = match (authority, active_slot) {
        (UpdateAuthorityKind::SelfManaged, Some(slot)) => InstallSlotState::Active {
            slot: slot.to_owned(),
        },
        _ => InstallSlotState::None,
    };
    let verified_msix = has_verified_brand_package_identity(facts.package_full_name.as_deref());
    let verified_package_name = facts.package_full_name.as_deref().filter(|_| verified_msix);
    let package =
        verified_package_name.map_or_else(String::new, |name| format!(" (package {name})"));
    let packaged_without_identity = facts.descriptor.descriptor().is_some_and(|descriptor| {
        descriptor.install_method == InstallMethod::Msix && !verified_msix
    });

    let (state, reason_code, summary, fix) = if facts.descriptor == DescriptorState::Invalid {
        (
            DoctorSectionState::Advisory,
            CODE_DOC_INSTALL_ATTENTION,
            "The install descriptor beside the programs cannot be read, so updates stay managed by the package."
                .to_owned(),
            Some(format!(
                "Repair or reinstall {} from its signed package.",
                crate::brand::brand_short_name()
            )),
        )
    } else if packaged_without_identity {
        (
            DoctorSectionState::Advisory,
            CODE_DOC_INSTALL_ATTENTION,
            format!(
                "The programs belong to a package, but this process runs without its identity (update authority: {}).",
                authority.as_str()
            ),
            Some(
                "Start `grdr` by its name from a new terminal instead of from the package folder."
                    .to_owned(),
            ),
        )
    } else {
        (
            DoctorSectionState::Pass,
            CODE_DOC_INSTALL_OK,
            format!(
                "Installed by {}{package}; update authority: {}.",
                facts.install_method.as_str(),
                authority.as_str()
            ),
            None,
        )
    };

    DoctorSectionReport {
        id: "install".to_owned(),
        title: "Install Method & Update Authority".to_owned(),
        state,
        severity: state.severity(),
        requirement: AssuranceRequirement::AdvisoryOnly,
        reason_code: reason_code.to_owned(),
        summary,
        fix,
        details: DoctorSectionDetails::Install {
            install_method: facts.install_method,
            package_full_name: verified_package_name.map(str::to_owned),
            update_authority: authority,
            slot_state,
        },
    }
}

#[cfg(test)]
mod tests {
    use grdr_wire::install_descriptor::InstallDescriptor;
    use grdr_wire::install_layout::UpdateAuthorityKind as WireAuthority;

    use super::*;

    fn msix_facts(package: Option<&str>) -> InstallFacts {
        InstallFacts {
            install_method: InstallMethod::Msix,
            descriptor: DescriptorState::Present(InstallDescriptor {
                install_method: InstallMethod::Msix,
                update_authority: WireAuthority::Managed,
            }),
            package_full_name: package.map(str::to_owned),
        }
    }

    fn brand_package_full_name() -> String {
        format!(
            "{}_1.0.0.0_x64__abc",
            grdr_schema::brand::embedded()
                .expect("embedded brand")
                .os_identity
                .windows_package_name
        )
    }

    #[test]
    fn a_packaged_install_reports_msix_managed_and_no_slots() {
        let pkg = brand_package_full_name();
        let facts = msix_facts(Some(&pkg));
        let section = install_section(&facts, UpdateAuthorityKind::Managed, None);
        assert_eq!(section.state, DoctorSectionState::Pass);
        assert_eq!(section.reason_code, CODE_DOC_INSTALL_OK);
        assert!(section.summary.contains("msix"));
        assert!(section.summary.contains(&pkg));
        let json = serde_json::to_value(&section.details).expect("details json");
        assert_eq!(json["kind"], "install");
        assert_eq!(json["install_method"], "msix");
        assert_eq!(json["package_full_name"], pkg);
        assert_eq!(json["update_authority"], "managed");
        assert_eq!(json["slot_state"]["kind"], "none");
    }

    #[test]
    fn a_mismatched_package_identity_is_refused_as_advisory() {
        let facts = msix_facts(Some("Other.Vendor_1.0.0.0_x64__abc"));
        let section = install_section(&facts, UpdateAuthorityKind::Managed, None);
        assert_eq!(section.state, DoctorSectionState::Advisory);
        assert_eq!(section.reason_code, CODE_DOC_INSTALL_ATTENTION);
        assert!(!section.summary.contains("Other.Vendor"));
        let json = serde_json::to_value(&section.details).expect("details json");
        assert!(json.get("package_full_name").is_none());
    }

    #[test]
    fn a_non_msix_descriptor_requires_an_admin_protected_dir() {
        let msi = DescriptorState::Present(InstallDescriptor {
            install_method: InstallMethod::Msi,
            update_authority: WireAuthority::Managed,
        });
        assert_eq!(
            effective_descriptor_for(msi, None, false),
            DescriptorState::Absent
        );
        assert_eq!(effective_descriptor_for(msi, None, true), msi);

        let msix = DescriptorState::Present(InstallDescriptor {
            install_method: InstallMethod::Msix,
            update_authority: WireAuthority::Managed,
        });
        let pkg = brand_package_full_name();
        assert_eq!(
            effective_descriptor_for(msix, None, true),
            DescriptorState::Absent
        );
        assert_eq!(
            effective_descriptor_for(msix, Some("Other.Vendor_1.0.0.0_x64__abc"), true),
            DescriptorState::Absent
        );
        assert_eq!(effective_descriptor_for(msix, Some(&pkg), false), msix);
        assert_eq!(
            effective_descriptor_for(DescriptorState::Invalid, None, false),
            DescriptorState::Invalid
        );
    }

    #[test]
    fn a_self_updating_install_names_its_active_slot() {
        let facts = InstallFacts {
            install_method: InstallMethod::Msi,
            descriptor: DescriptorState::Absent,
            package_full_name: None,
        };
        let section = install_section(&facts, UpdateAuthorityKind::SelfManaged, Some("a"));
        assert_eq!(section.state, DoctorSectionState::Pass);
        let json = serde_json::to_value(&section.details).expect("details json");
        assert_eq!(json["install_method"], "msi");
        assert_eq!(json["update_authority"], "self");
        assert_eq!(
            json["slot_state"],
            serde_json::json!({"kind": "active", "slot": "a"})
        );
        assert!(json.get("package_full_name").is_none());
    }

    #[test]
    fn a_managed_install_keeps_no_slots_whatever_its_journal_records() {
        let facts = msix_facts(Some("Vendor.Product_1.0.0.0_x64__abc"));
        let section = install_section(&facts, UpdateAuthorityKind::Managed, Some("slot_a"));
        let json = serde_json::to_value(&section.details).expect("details json");
        assert_eq!(json["slot_state"]["kind"], "none");
    }

    #[test]
    fn an_unreadable_descriptor_is_an_advisory_with_a_repair_fix() {
        let facts = InstallFacts {
            install_method: InstallMethod::Unknown,
            descriptor: DescriptorState::Invalid,
            package_full_name: None,
        };
        let section = install_section(&facts, UpdateAuthorityKind::Managed, None);
        assert_eq!(section.state, DoctorSectionState::Advisory);
        assert_eq!(section.reason_code, CODE_DOC_INSTALL_ATTENTION);
        assert!(section.fix.is_some());
    }

    #[test]
    fn a_package_process_without_identity_is_an_advisory() {
        let section = install_section(&msix_facts(None), UpdateAuthorityKind::Managed, None);
        assert_eq!(section.state, DoctorSectionState::Advisory);
        assert_eq!(section.reason_code, CODE_DOC_INSTALL_ATTENTION);
        assert!(section.summary.contains("without its identity"));
    }
}
