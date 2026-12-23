// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;

use crate::UpdateReport;

pub fn update_report_to_proto(
    r: &UpdateReport,
) -> grdr_proto::canonical::fleet::ReportUpdateRequest {
    grdr_proto::canonical::fleet::ReportUpdateRequest {
        device_id: r.device_id.clone(),
        report_id: r.report_id.clone(),
        channel: r.channel.clone(),
        outcome: r.outcome.as_str().to_owned(),
        from_version: r.from_version.clone(),
        target_version: r.target_version.clone(),
        active_slot: r.active_slot.clone(),
        authority: r.authority.as_str().to_owned(),
        reason_code: r.reason_code.clone(),
        reason: r.reason.clone(),
        reported_at: Some(grdr_proto::canonical::common_types::ProtoTimestamp {
            seconds: r.reported_at.as_second(),
            nanos: r.reported_at.subsec_nanosecond(),
        }),
    }
}

pub fn proto_to_update_report(
    r: grdr_proto::canonical::fleet::ReportUpdateRequest,
) -> Result<UpdateReport, String> {
    let outcome = r
        .outcome
        .parse::<crate::update::UpdateAttemptOutcome>()
        .map_err(|e| e.to_string())?;
    let authority = r
        .authority
        .parse::<crate::update::UpdateAuthority>()
        .map_err(|e| e.to_string())?;
    let reported_at = match r.reported_at {
        Some(ts) => Timestamp::new(ts.seconds, ts.nanos).map_err(|e| e.to_string())?,
        None => Timestamp::UNIX_EPOCH,
    };
    Ok(UpdateReport {
        device_id: r.device_id,
        report_id: r.report_id,
        channel: r.channel,
        outcome,
        from_version: r.from_version,
        target_version: r.target_version,
        active_slot: r.active_slot,
        authority,
        reason_code: r.reason_code,
        reason: r.reason,
        reported_at,
    })
}
