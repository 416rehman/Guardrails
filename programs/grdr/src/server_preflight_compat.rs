// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_compat::{
    SemVer, UpgradePreflightStatus, evaluate_upgrade_preflight, load_embedded_lifecycle_contract,
};

use crate::server_preflight::probe_types::{
    CODE_STORAGE, CheckOutcome, PreflightCheck, PreflightOptions, mk_check,
};

pub(super) fn check_upgrade_compat(opts: &PreflightOptions<'_>, checks: &mut Vec<PreflightCheck>) {
    if let Err(err) = load_embedded_lifecycle_contract() {
        checks.push(mk_check(
            "PF-14",
            "lifecycle_contract",
            CheckOutcome::Fail,
            err.to_string(),
            Some(CODE_STORAGE.into()),
            Some("Restore valid lifecycle.toml release lifecycle metadata."),
        ));
        return;
    }

    let Some(target_raw) = opts.target_version else {
        return;
    };

    let target_ver = match SemVer::parse(target_raw.trim()) {
        Ok(ver) => ver,
        Err(err) => {
            checks.push(mk_check(
                "PF-14",
                "upgrade_target",
                CheckOutcome::Fail,
                err.to_string(),
                Some(CODE_STORAGE.into()),
                Some("Pass a semantic version for --target such as 0.2.0."),
            ));
            return;
        }
    };

    let from_ver = match opts.from_version {
        Some(raw) => match SemVer::parse(raw.trim()) {
            Ok(ver) => Some(ver),
            Err(err) => {
                checks.push(mk_check(
                    "PF-14",
                    "upgrade_from_version",
                    CheckOutcome::Fail,
                    err.to_string(),
                    Some(CODE_STORAGE.into()),
                    Some("Pass a semantic version for --from-version such as 0.1.0."),
                ));
                return;
            }
        },
        None => None,
    };

    let parsed_hops = if opts.upgrade_hops.is_empty() {
        None
    } else {
        let mut parsed = Vec::with_capacity(opts.upgrade_hops.len());
        for raw in opts.upgrade_hops {
            match SemVer::parse(raw.trim()) {
                Ok(ver) => parsed.push(ver),
                Err(err) => {
                    checks.push(mk_check(
                        "PF-14",
                        "upgrade_hops",
                        CheckOutcome::Fail,
                        err.to_string(),
                        Some(CODE_STORAGE.into()),
                        Some("Provide comma-separated semver hops such as 0.1.0,0.3.0."),
                    ));
                    return;
                }
            }
        }
        Some(parsed)
    };

    let eval = match evaluate_upgrade_preflight(from_ver, target_ver, parsed_hops.as_deref(), true)
    {
        Ok(eval) => eval,
        Err(err) => {
            checks.push(mk_check(
                "PF-14",
                "upgrade_compatibility",
                CheckOutcome::Fail,
                err.to_string(),
                Some(err.code().to_owned()),
                Some("Verify lifecycle.toml, contracts/support.toml, and contracts/upgrade-path.json."),
            ));
            return;
        }
    };

    for row in eval.checks {
        let (outcome, remedy) = match row.status {
            UpgradePreflightStatus::Compatible => (CheckOutcome::Pass, None),
            UpgradePreflightStatus::CompatibleWithWarnings => {
                (CheckOutcome::Warn, Some(row.remediation.clone()))
            }
            UpgradePreflightStatus::Incompatible => {
                (CheckOutcome::Fail, Some(row.remediation.clone()))
            }
        };
        let detail = if row.warnings.is_empty() {
            format!(
                "{} {} -> {} ({}): {}",
                row.component,
                row.current_version,
                row.target_version,
                row.supported_range,
                row.remediation
            )
        } else {
            format!(
                "{} {} -> {} ({}): {}",
                row.component,
                row.current_version,
                row.target_version,
                row.supported_range,
                row.warnings.join("; ")
            )
        };
        checks.push(PreflightCheck {
            id: Some("PF-14".to_owned()),
            name: format!("compat_{}", row.component.replace('-', "_")),
            outcome,
            detail,
            code: row.error_code,
            remedy,
        });
    }
}
