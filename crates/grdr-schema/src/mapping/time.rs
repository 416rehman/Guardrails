// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

const SECONDS_PER_DAY: i64 = 86_400;
const MILLIS_PER_SECOND: i64 = 1_000;
const NANOS_PER_MILLI: u32 = 1_000_000;
const MAX_FRACTION_DIGITS: usize = 9;

/// Milliseconds since the Unix epoch for an RFC 3339 timestamp, as the kit's ProtoJSON profile
/// writes it (`2026-12-01T10:00:00.123456789Z`). A numeric offset is applied; anything else is
/// `None`.
pub(crate) fn rfc3339_to_epoch_ms(text: &str) -> Option<i64> {
    let (date, rest) = text.split_once(['T', 't'])?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: i64 = date_parts.next()?.parse().ok()?;
    let day: i64 = date_parts.next()?.parse().ok()?;
    if date_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let (clock, offset_seconds) = split_offset(rest)?;
    let (hms, fraction) = match clock.split_once('.') {
        Some((hms, fraction)) => (hms, fraction),
        None => (clock, ""),
    };
    let mut clock_parts = hms.split(':');
    let hour: i64 = clock_parts.next()?.parse().ok()?;
    let minute: i64 = clock_parts.next()?.parse().ok()?;
    let second: i64 = clock_parts.next()?.parse().ok()?;
    if clock_parts.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let seconds = days_from_civil(year, month, day)?
        .checked_mul(SECONDS_PER_DAY)?
        .checked_add(hour.checked_mul(3600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?
        .checked_sub(offset_seconds)?;
    seconds
        .checked_mul(MILLIS_PER_SECOND)?
        .checked_add(i64::from(fraction_millis(fraction)?))
}

fn split_offset(rest: &str) -> Option<(&str, i64)> {
    if let Some(clock) = rest.strip_suffix(['Z', 'z']) {
        return Some((clock, 0));
    }
    let sign_at = rest.rfind(['+', '-'])?;
    let (clock, offset) = rest.split_at(sign_at);
    let sign: i64 = if offset.starts_with('-') { -1 } else { 1 };
    let (hours, minutes) = offset.get(1..)?.split_once(':')?;
    let hours: i64 = hours.parse().ok()?;
    let minutes: i64 = minutes.parse().ok()?;
    let total = hours
        .checked_mul(3600)?
        .checked_add(minutes.checked_mul(60)?)?;
    Some((clock, sign.checked_mul(total)?))
}

fn fraction_millis(fraction: &str) -> Option<u32> {
    if fraction.is_empty() {
        return Some(0);
    }
    if fraction.len() > MAX_FRACTION_DIGITS || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let padded = format!("{fraction:0<width$}", width = MAX_FRACTION_DIGITS);
    let nanos: u32 = padded.parse().ok()?;
    nanos.checked_div(NANOS_PER_MILLI)
}

/// Days from 1970-01-01 to the proleptic Gregorian date (Hinnant's `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let shifted_year = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = shifted_year.div_euclid(400);
    let year_of_era = shifted_year.checked_sub(era.checked_mul(400)?)?;
    let month_from_march = if month > 2 {
        month.checked_sub(3)?
    } else {
        month.checked_add(9)?
    };
    let day_of_year = month_from_march
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(day)?
        .checked_sub(1)?;
    let day_of_era = year_of_era
        .checked_mul(365)?
        .checked_add(year_of_era.checked_div(4)?)?
        .checked_sub(year_of_era.checked_div(100)?)?
        .checked_add(day_of_year)?;
    era.checked_mul(146_097)?
        .checked_add(day_of_era)?
        .checked_sub(719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_timestamps_convert_to_epoch_milliseconds() {
        assert_eq!(rfc3339_to_epoch_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            rfc3339_to_epoch_ms("2026-12-01T10:00:00.123456789Z"),
            Some(1_796_119_200_123)
        );
        assert_eq!(
            rfc3339_to_epoch_ms("2000-02-29T23:59:59Z"),
            Some(951_868_799_000)
        );
    }

    #[test]
    fn offsets_shift_the_instant() {
        assert_eq!(
            rfc3339_to_epoch_ms("2026-12-01T12:00:00+02:00"),
            rfc3339_to_epoch_ms("2026-12-01T10:00:00Z")
        );
        assert_eq!(
            rfc3339_to_epoch_ms("2026-12-01T08:00:00-02:00"),
            rfc3339_to_epoch_ms("2026-12-01T10:00:00Z")
        );
    }

    #[test]
    fn malformed_timestamps_are_none() {
        for bad in [
            "",
            "2026-12-01",
            "2026-13-01T00:00:00Z",
            "2026-12-01T25:00:00Z",
            "x",
        ] {
            assert_eq!(rfc3339_to_epoch_ms(bad), None, "{bad}");
        }
    }
}
