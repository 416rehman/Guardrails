// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Strict parser for `grdr.schedule-windows.v1` lists (`packs/lists/schedule-windows.yaml`).

use std::collections::{BTreeMap, BTreeSet};

use grdr_discover::yaml::{YamlValue, parse_yaml};
use jiff::Timestamp;
use jiff::tz::{Offset, TimeZone};

use super::PolicyError;
use super::caps::cached_limits;
use super::schedule::{
    MaintenanceRange, ScheduleWindow, ScheduleWindowCatalog, WeeklyHours, WindowShape,
};
use crate::analyze::pack_io::pack_list_max_bytes;

const SCHEDULE_FORMAT: &str = "grdr.schedule-windows.v1";
const CATALOG_LABEL: &str = "schedule-windows";
const CATALOG_KEYS: &[&str] = &["format", "pack_id", "windows"];
const KIND_RECURRING: &str = "recurring";
const KIND_MAINTENANCE: &str = "maintenance";
const DEFAULT_ZONE: &str = "UTC";
const WEEKLY_KEYS: &[&str] = &["name", "kind", "timezone", "days", "start", "end"];
const MAINTENANCE_KEYS: &[&str] = &["name", "kind", "ranges"];
const RANGE_KEYS: &[&str] = &["from", "to"];
const DAY_NAMES: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
const MINUTES_PER_HOUR: u16 = 60;
const HOURS_PER_DAY: u16 = 24;
const MINUTES_PER_DAY: u16 = 1_440;
const SECONDS_PER_MINUTE: i32 = 60;
const SECONDS_PER_HOUR: i32 = 3_600;

pub(super) fn parse_catalog(yaml: &str) -> Result<ScheduleWindowCatalog, PolicyError> {
    let limits = cached_limits()?;
    let max_bytes = pack_list_max_bytes().map_err(|detail| invalid(CATALOG_LABEL, detail))?;
    if u64::try_from(yaml.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(invalid(
            CATALOG_LABEL,
            "list exceeds the pack list byte limit",
        ));
    }
    let doc = parse_yaml(yaml).map_err(|err| invalid(CATALOG_LABEL, err.to_string()))?;
    let root = doc
        .as_map()
        .ok_or_else(|| invalid(CATALOG_LABEL, "schedule catalogue must be a mapping"))?;
    reject_unknown_keys(CATALOG_LABEL, root, CATALOG_KEYS)?;
    if text_field(CATALOG_LABEL, root, "format")? != Some(SCHEDULE_FORMAT) {
        return Err(invalid(
            CATALOG_LABEL,
            format!("`format` must be `{SCHEDULE_FORMAT}`"),
        ));
    }
    let _pack_id = text_field(CATALOG_LABEL, root, "pack_id")?;
    let entries = root
        .get("windows")
        .and_then(YamlValue::as_seq)
        .ok_or_else(|| invalid(CATALOG_LABEL, "`windows` must be a list"))?;
    let max_windows = limits.packs.schedule_windows_per_layer_max;
    if entries.len() > max_windows {
        return Err(invalid(
            CATALOG_LABEL,
            format!(
                "catalogue defines {} windows, exceeding limit {max_windows}",
                entries.len()
            ),
        ));
    }
    let max_ranges = limits.packs.schedule_ranges_per_window_max;
    let windows = entries
        .iter()
        .map(|entry| parse_window(entry, max_ranges))
        .collect::<Result<Vec<_>, _>>()?;
    ScheduleWindowCatalog::from_windows(windows)
}

fn invalid(window: &str, detail: impl Into<String>) -> PolicyError {
    PolicyError::ScheduleInvalid {
        window: window.into(),
        detail: detail.into(),
    }
}

fn parse_window(entry: &YamlValue, max_ranges: usize) -> Result<ScheduleWindow, PolicyError> {
    let fields = entry
        .as_map()
        .ok_or_else(|| invalid(CATALOG_LABEL, "each window must be a mapping"))?;
    let name = fields
        .get("name")
        .and_then(YamlValue::as_str)
        .filter(|name| is_window_name(name))
        .ok_or_else(|| {
            invalid(
                CATALOG_LABEL,
                "`name` must be lower-case letters, digits, `.`, `_` or `-`",
            )
        })?;
    let kind = text_field(name, fields, "kind")?.unwrap_or(KIND_RECURRING);
    let shape = match kind {
        KIND_RECURRING => {
            reject_unknown_keys(name, fields, WEEKLY_KEYS)?;
            WindowShape::Weekly(parse_weekly(name, fields)?)
        }
        KIND_MAINTENANCE => {
            reject_unknown_keys(name, fields, MAINTENANCE_KEYS)?;
            WindowShape::Maintenance(parse_ranges(name, fields, max_ranges)?)
        }
        other => {
            return Err(invalid(
                name,
                format!("`kind` must be `{KIND_RECURRING}` or `{KIND_MAINTENANCE}`, not `{other}`"),
            ));
        }
    };
    Ok(ScheduleWindow::new(name.into(), shape))
}

fn is_window_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

fn reject_unknown_keys(
    window: &str,
    fields: &BTreeMap<String, YamlValue>,
    allowed: &[&str],
) -> Result<(), PolicyError> {
    match fields.keys().find(|key| !allowed.contains(&key.as_str())) {
        Some(key) => Err(invalid(window, format!("unknown key `{key}`"))),
        None => Ok(()),
    }
}

fn text_field<'a>(
    window: &str,
    fields: &'a BTreeMap<String, YamlValue>,
    key: &str,
) -> Result<Option<&'a str>, PolicyError> {
    fields
        .get(key)
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| invalid(window, format!("`{key}` must be a string")))
        })
        .transpose()
}

fn required_text<'a>(
    window: &str,
    fields: &'a BTreeMap<String, YamlValue>,
    key: &str,
) -> Result<&'a str, PolicyError> {
    text_field(window, fields, key)?.ok_or_else(|| invalid(window, format!("`{key}` is required")))
}

fn parse_weekly(
    window: &str,
    fields: &BTreeMap<String, YamlValue>,
) -> Result<WeeklyHours, PolicyError> {
    let raw_zone = text_field(window, fields, "timezone")?.unwrap_or(DEFAULT_ZONE);
    let (zone, zone_label) = parse_zone(raw_zone)
        .map_err(|detail| invalid(window, format!("timezone `{raw_zone}`: {detail}")))?;
    let day_entries = fields
        .get("days")
        .and_then(YamlValue::as_seq)
        .ok_or_else(|| invalid(window, "`days` must be a list of day names"))?;
    let days = day_entries
        .iter()
        .map(|entry| {
            let day = entry
                .as_str()
                .ok_or_else(|| invalid(window, "`days` entries must be strings"))?;
            parse_day(day).ok_or_else(|| invalid(window, format!("unknown day `{day}`")))
        })
        .collect::<Result<BTreeSet<u8>, _>>()?;
    if days.is_empty() {
        return Err(invalid(window, "`days` must name at least one day"));
    }
    let start_minute = parse_time(required_text(window, fields, "start")?)
        .filter(|minute| *minute < MINUTES_PER_DAY)
        .ok_or_else(|| invalid(window, "`start` must be `HH:MM` before 24:00"))?;
    let end_minute = parse_time(required_text(window, fields, "end")?)
        .ok_or_else(|| invalid(window, "`end` must be `HH:MM` up to 24:00"))?;
    if start_minute == end_minute {
        return Err(invalid(window, "`start` and `end` must differ"));
    }
    Ok(WeeklyHours {
        zone,
        zone_label,
        days,
        start_minute,
        end_minute,
    })
}

fn parse_day(name: &str) -> Option<u8> {
    let position = DAY_NAMES
        .iter()
        .position(|day| day.eq_ignore_ascii_case(name))?;
    u8::try_from(position).ok()?.checked_add(1)
}

fn parse_time(text: &str) -> Option<u16> {
    let (hours, minutes) = text.split_once(':')?;
    let hours = two_digits(hours)?;
    let minutes = two_digits(minutes)?;
    let total = hours.checked_mul(MINUTES_PER_HOUR)?.checked_add(minutes)?;
    (minutes < MINUTES_PER_HOUR && total <= MINUTES_PER_DAY).then_some(total)
}

fn two_digits(text: &str) -> Option<u16> {
    (text.len() == 2 && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

fn parse_zone(label: &str) -> Result<(TimeZone, String), String> {
    if label.eq_ignore_ascii_case(DEFAULT_ZONE) {
        return Ok((TimeZone::UTC, DEFAULT_ZONE.into()));
    }
    if label.starts_with(['+', '-']) {
        let seconds = parse_fixed_offset(label)
            .ok_or("a fixed offset is `+HH:MM` or `-HH:MM` below 24:00")?;
        if seconds == 0 {
            return Ok((TimeZone::UTC, DEFAULT_ZONE.into()));
        }
        let zone = Offset::from_seconds(seconds)
            .map(TimeZone::fixed)
            .map_err(|err| err.to_string())?;
        return Ok((zone, label.into()));
    }
    let zone = TimeZone::get(label).map_err(|err| err.to_string())?;
    let canonical = zone.iana_name().unwrap_or(label).into();
    Ok((zone, canonical))
}

/// `+HH:MM` or `-HH:MM`, in seconds east of UTC.
fn parse_fixed_offset(label: &str) -> Option<i32> {
    let (sign, rest) = match label.split_at_checked(1)? {
        ("+", rest) => (1_i32, rest),
        ("-", rest) => (-1_i32, rest),
        _ => return None,
    };
    let (hours, minutes) = rest.split_once(':')?;
    let hours = i32::from(two_digits(hours).filter(|hours| *hours < HOURS_PER_DAY)?);
    let minutes = i32::from(two_digits(minutes).filter(|minutes| *minutes < MINUTES_PER_HOUR)?);
    let magnitude = hours
        .checked_mul(SECONDS_PER_HOUR)?
        .checked_add(minutes.checked_mul(SECONDS_PER_MINUTE)?)?;
    sign.checked_mul(magnitude)
}

fn parse_ranges(
    window: &str,
    fields: &BTreeMap<String, YamlValue>,
    max_ranges: usize,
) -> Result<Vec<MaintenanceRange>, PolicyError> {
    let entries = fields
        .get("ranges")
        .and_then(YamlValue::as_seq)
        .ok_or_else(|| invalid(window, "`ranges` must be a list"))?;
    if entries.len() > max_ranges {
        return Err(invalid(
            window,
            format!(
                "window defines {} ranges, exceeding limit {max_ranges}",
                entries.len()
            ),
        ));
    }
    entries
        .iter()
        .map(|entry| {
            let range = entry
                .as_map()
                .ok_or_else(|| invalid(window, "each range must be a mapping"))?;
            reject_unknown_keys(window, range, RANGE_KEYS)?;
            let from = parse_instant(window, range, "from")?;
            let to = parse_instant(window, range, "to")?;
            if from >= to {
                return Err(invalid(window, "a range must end after it starts"));
            }
            Ok(MaintenanceRange { from, to })
        })
        .collect()
}

fn parse_instant(
    window: &str,
    range: &BTreeMap<String, YamlValue>,
    key: &str,
) -> Result<Timestamp, PolicyError> {
    let raw = required_text(window, range, key)?;
    if !is_strict_rfc3339(raw) {
        return Err(invalid(
            window,
            format!("`{key}` must be an RFC 3339 timestamp"),
        ));
    }
    raw.parse()
        .map_err(|_| invalid(window, format!("`{key}` must be an RFC 3339 timestamp")))
}

fn is_strict_rfc3339(raw: &str) -> bool {
    let Some((date, time_and_offset)) = raw.split_once(['T', 't']) else {
        return false;
    };
    let date_bytes = date.as_bytes();
    if date_bytes.len() != 10
        || date_bytes.get(4) != Some(&b'-')
        || date_bytes.get(7) != Some(&b'-')
        || !date_bytes
            .iter()
            .enumerate()
            .all(|(idx, b)| idx == 4 || idx == 7 || b.is_ascii_digit())
    {
        return false;
    }
    let Some(body) = time_and_offset.as_bytes().get(..8) else {
        return false;
    };
    if body.get(2) != Some(&b':')
        || body.get(5) != Some(&b':')
        || !body
            .iter()
            .enumerate()
            .all(|(idx, b)| idx == 2 || idx == 5 || b.is_ascii_digit())
    {
        return false;
    }
    let mut rest = time_and_offset.get(8..).unwrap_or("");
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return false;
        }
        rest = after_dot.get(digits..).unwrap_or("");
    }
    if rest == "Z" || rest == "z" {
        return true;
    }
    parse_fixed_offset(rest).is_some()
}
