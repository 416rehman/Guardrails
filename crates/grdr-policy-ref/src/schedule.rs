// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Independent reference of the Cedar `ScheduleContext`: plain integer arithmetic on Unix seconds,
//! so it shares no date library or code with `grdr-core`. Only fixed UTC offsets are modelled.

use std::collections::BTreeSet;

const SECONDS_PER_DAY: i64 = 86_400;
const SECONDS_PER_MINUTE: i64 = 60;
const MINUTES_PER_DAY: i64 = 1_440;
const SECONDS_PER_HOUR: i64 = 3_600;
const THURSDAY_ISO: i64 = 4;
const DAYS_PER_WEEK: i64 = 7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefWindowSpec {
    Weekly {
        offset_seconds: i64,
        /// ISO weekdays, Monday is 1.
        days: BTreeSet<u8>,
        start_minute: i64,
        end_minute: i64,
    },
    Maintenance {
        /// Half-open `[from, to)` Unix second ranges.
        ranges: Vec<(i64, i64)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefWindow {
    pub name: String,
    pub spec: RefWindowSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefScheduleContext {
    pub window_tags: BTreeSet<String>,
    pub utc_hour: u8,
    pub utc_weekday: u8,
    pub in_maintenance: bool,
}

/// Derives the schedule context of `unix_seconds` from the windows alone.
pub fn ref_schedule_context(windows: &[RefWindow], unix_seconds: i64) -> RefScheduleContext {
    let active: Vec<&RefWindow> = windows
        .iter()
        .filter(|window| is_active(&window.spec, unix_seconds))
        .collect();
    RefScheduleContext {
        window_tags: active.iter().map(|window| window.name.clone()).collect(),
        utc_hour: to_u8(hour_of_day(unix_seconds)),
        utc_weekday: to_u8(iso_weekday(unix_seconds)),
        in_maintenance: active
            .iter()
            .any(|window| matches!(window.spec, RefWindowSpec::Maintenance { .. })),
    }
}

fn is_active(spec: &RefWindowSpec, unix_seconds: i64) -> bool {
    match spec {
        RefWindowSpec::Maintenance { ranges } => ranges
            .iter()
            .any(|(from, to)| *from <= unix_seconds && unix_seconds < *to),
        RefWindowSpec::Weekly {
            offset_seconds,
            days,
            start_minute,
            end_minute,
        } => {
            let local = unix_seconds.saturating_add(*offset_seconds);
            let minute = minute_of_day(local);
            let weekday = iso_weekday(local);
            let length = if end_minute > start_minute {
                end_minute.saturating_sub(*start_minute)
            } else {
                end_minute
                    .saturating_add(MINUTES_PER_DAY)
                    .saturating_sub(*start_minute)
            };
            let opened_today = days.contains(&to_u8(weekday))
                && minute >= *start_minute
                && minute.saturating_sub(*start_minute) < length;
            let yesterday = if weekday <= 1 {
                DAYS_PER_WEEK
            } else {
                weekday.saturating_sub(1)
            };
            let opened_yesterday = days.contains(&to_u8(yesterday))
                && minute
                    .saturating_add(MINUTES_PER_DAY)
                    .saturating_sub(*start_minute)
                    < length;
            opened_today || opened_yesterday
        }
    }
}

fn minute_of_day(local_seconds: i64) -> i64 {
    local_seconds
        .rem_euclid(SECONDS_PER_DAY)
        .div_euclid(SECONDS_PER_MINUTE)
}

fn hour_of_day(unix_seconds: i64) -> i64 {
    unix_seconds
        .rem_euclid(SECONDS_PER_DAY)
        .div_euclid(SECONDS_PER_HOUR)
}

/// 1970-01-01 was a Thursday.
fn iso_weekday(local_seconds: i64) -> i64 {
    local_seconds
        .div_euclid(SECONDS_PER_DAY)
        .saturating_add(THURSDAY_ISO)
        .saturating_sub(1)
        .rem_euclid(DAYS_PER_WEEK)
        .saturating_add(1)
}

fn to_u8(value: i64) -> u8 {
    u8::try_from(value).unwrap_or(u8::MAX)
}
