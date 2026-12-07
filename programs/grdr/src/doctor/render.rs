// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Verdict-first human output renderer and versioned JSON contract validator for `grdr doctor`.

use grdr_model::InstallProfile;

use crate::brand::brand_paths;
use crate::cli_term::TermKit;
use crate::doctor::model::{
    DOCTOR_SCHEMA_VERSION, DoctorReport, DoctorSectionDetails, DoctorSectionReport,
    DoctorSectionState, DoctorVerdict, ProcessObservationDetails, tamper_grade_label,
};

pub fn compute_verdict(
    profile: InstallProfile,
    sections: &[DoctorSectionReport],
) -> (DoctorVerdict, String, Option<String>) {
    let failing: Vec<&DoctorSectionReport> = sections
        .iter()
        .filter(|s| s.state == DoctorSectionState::Fail)
        .collect();
    let advisories: Vec<&DoctorSectionReport> = sections
        .iter()
        .filter(|s| s.state == DoctorSectionState::Advisory)
        .collect();

    if !failing.is_empty() {
        let first_fix = failing.iter().find_map(|s| s.fix.clone());
        let daemon_or_service_down = failing
            .iter()
            .any(|s| s.id == "service" || s.id == "daemon");
        let names: Vec<&str> = failing.iter().map(|s| s.id.as_str()).collect();
        let lead = if daemon_or_service_down {
            match first_fix.as_deref() {
                Some(fix) => format!("Protection is not running: {fix}"),
                None => format!(
                    "Protection is not running ({} failing check(s): {}).",
                    failing.len(),
                    names.join(", ")
                ),
            }
        } else {
            match first_fix.as_deref() {
                Some(fix) => format!(
                    "Protection is incomplete ({} check(s) failed: {}): {fix}",
                    failing.len(),
                    names.join(", ")
                ),
                None => format!(
                    "Protection is incomplete ({} check(s) failed: {}).",
                    failing.len(),
                    names.join(", ")
                ),
            }
        };
        return (DoctorVerdict::NotProtected, lead, first_fix);
    }

    if !advisories.is_empty() {
        let first_fix = advisories.iter().find_map(|s| s.fix.clone());
        let names: Vec<&str> = advisories.iter().map(|s| s.id.as_str()).collect();
        let lead = format!(
            "Protection is active with {} advisory check(s) ({}).",
            advisories.len(),
            names.join(", ")
        );
        return (DoctorVerdict::Degraded, lead, first_fix);
    }

    let profile_str = match profile {
        InstallProfile::Protected => "Protected profile, tamper grade: admin",
        InstallProfile::User => "User profile, tamper grade: user",
    };
    (
        DoctorVerdict::Ready,
        format!("Protection is active ({profile_str})."),
        None,
    )
}

pub fn print_human_report(report: &DoctorReport, plain: bool) {
    let term = TermKit::new(plain);
    let product = brand_paths().map_or(grdr_strings::BRAND_NAME, |p| p.product_name);
    let verdict_badge = match report.verdict {
        DoctorVerdict::Ready => term.badge("OK"),
        DoctorVerdict::Degraded => term.badge("WARN"),
        DoctorVerdict::NotProtected => term.badge("ERROR"),
    };

    println!(
        "{verdict_badge} {}",
        grdr_strings::sanitize_untrusted_text(&report.verdict_line)
    );
    println!(
        "{}",
        term.kv(
            "Device",
            &format!(
                "{} ({} / {}, {:?}, tamper: {})",
                report.device_name,
                report.os,
                report.arch,
                report.install_profile,
                tamper_grade_label(report.tamper_grade)
            )
        )
    );
    println!(
        "{}",
        term.kv(
            "Summary",
            &format!(
                "{product} ({} section(s), {} agent(s), {} MCP server(s))",
                report.sections.len(),
                report.discovered_agent_count,
                report.discovered_mcp_count
            )
        )
    );

    for section in &report.sections {
        let badge = match section.state {
            DoctorSectionState::Pass => term.badge("OK"),
            DoctorSectionState::Advisory => term.badge("WARN"),
            DoctorSectionState::Fail => term.badge("ERROR"),
            DoctorSectionState::NotApplicable => term.badge("N/A"),
        };
        println!(
            "  {badge} {:<10} [{}] {}",
            section.id,
            section.reason_code,
            grdr_strings::sanitize_untrusted_text(&section.summary)
        );
        if let Some(ref fix) = section.fix {
            println!(
                "             Fix: {}",
                grdr_strings::sanitize_untrusted_text(fix)
            );
        }
        print_section_subdetails(section);
    }
}

fn print_section_subdetails(section: &DoctorSectionReport) {
    match &section.details {
        DoctorSectionDetails::Hooks { agents, .. } if !agents.is_empty() => {
            for agent in agents {
                println!(
                    "             - {} [{}] health={:?} assurance={}",
                    grdr_strings::sanitize_untrusted_text(&agent.agent_name),
                    grdr_strings::sanitize_untrusted_text(&agent.agent_id),
                    agent.hook_health,
                    agent.assurance_level.label()
                );
            }
        }
        DoctorSectionDetails::Processes(ProcessObservationDetails::Observed { groups, .. })
            if !groups.is_empty() =>
        {
            for group in groups {
                println!(
                    "             - {} [{}] x{} ({:?})",
                    grdr_strings::sanitize_untrusted_text(&group.agent_name),
                    grdr_strings::sanitize_untrusted_text(&group.agent_kind),
                    group.process_count,
                    group.surface
                );
            }
        }
        _ => {}
    }
}

/// Validates a serialized `DoctorReport` JSON value against the `grdr.doctor.v1` contract.
pub fn validate_doctor_report_json(doc: &serde_json::Value) -> Result<(), String> {
    let obj = doc
        .as_object()
        .ok_or_else(|| "doctor report root must be a JSON object".to_owned())?;

    if obj.get("schema_version").and_then(|v| v.as_str()) != Some(DOCTOR_SCHEMA_VERSION) {
        return Err(format!(
            "schema_version must equal `{DOCTOR_SCHEMA_VERSION}`"
        ));
    }

    for key in ["device_name", "os", "arch", "verdict_line", "checked_at"] {
        let ok = obj
            .get(key)
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty());
        if !ok {
            return Err(format!("missing or empty required string field `{key}`"));
        }
    }

    let valid_verdict = matches!(
        obj.get("verdict").and_then(|v| v.as_str()),
        Some("ready" | "degraded" | "not_protected")
    );
    if !valid_verdict {
        return Err("invalid or missing `verdict` enum value".to_owned());
    }

    let valid_tamper = matches!(
        obj.get("tamper_grade").and_then(|v| v.as_str()),
        Some("user" | "admin" | "platform")
    );
    if !valid_tamper {
        return Err("invalid or missing `tamper_grade` enum value".to_owned());
    }

    let valid_severity = matches!(
        obj.get("worst_severity").and_then(|v| v.as_str()),
        Some("info" | "advisory" | "error")
    );
    if !valid_severity {
        return Err("invalid or missing `worst_severity` enum value".to_owned());
    }

    let sections = obj
        .get("sections")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "missing `sections` array".to_owned())?;
    if sections.is_empty() {
        return Err("`sections` array must contain at least one section".to_owned());
    }

    for (idx, sec) in sections.iter().enumerate() {
        validate_section_json(idx, sec)?;
    }
    Ok(())
}

fn validate_section_json(idx: usize, sec: &serde_json::Value) -> Result<(), String> {
    let obj = sec
        .as_object()
        .ok_or_else(|| format!("sections[{idx}] must be an object"))?;
    for key in ["id", "title", "reason_code", "summary"] {
        let ok = obj
            .get(key)
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty());
        if !ok {
            return Err(format!("sections[{idx}] missing required string `{key}`"));
        }
    }
    let code = obj
        .get("reason_code")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !is_valid_grdr_code(code) {
        return Err(format!(
            "sections[{idx}].reason_code `{code}` is not a valid GRDR-<AREA>-<NNNN> code"
        ));
    }
    let valid_state = matches!(
        obj.get("state").and_then(|v| v.as_str()),
        Some("pass" | "advisory" | "fail" | "not_applicable")
    );
    if !valid_state {
        return Err(format!("sections[{idx}] has invalid `state`"));
    }
    let valid_sev = matches!(
        obj.get("severity").and_then(|v| v.as_str()),
        Some("info" | "advisory" | "error")
    );
    if !valid_sev {
        return Err(format!("sections[{idx}] has invalid `severity`"));
    }
    let valid_req = matches!(
        obj.get("requirement").and_then(|v| v.as_str()),
        Some("required" | "required_when_configured" | "advisory_only")
    );
    if !valid_req {
        return Err(format!("sections[{idx}] has invalid `requirement`"));
    }
    let has_details_kind = obj
        .get("details")
        .and_then(|v| v.get("kind"))
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty());
    if !has_details_kind {
        return Err(format!("sections[{idx}].details missing tagged `kind`"));
    }
    Ok(())
}

fn is_valid_grdr_code(code: &str) -> bool {
    let Some(rest) = code.strip_prefix("GRDR-") else {
        return false;
    };
    let Some((area, digits)) = rest.split_once('-') else {
        return false;
    };
    !area.is_empty()
        && area
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && digits.len() == 4
        && digits.bytes().all(|b| b.is_ascii_digit())
}
