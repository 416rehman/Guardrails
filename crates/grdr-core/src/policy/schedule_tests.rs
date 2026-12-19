// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Schedule window parsing, deterministic context derivation, boundary search and layer merging.

use grdr_model::LayerKind;
use jiff::Timestamp;

use super::PolicyError;
use super::layers::PolicyLayerSpec;
use super::schedule::{
    ScheduleWindowCatalog, default_schedule_window_catalog, merge_layer_windows,
};

fn at(rfc3339: &str) -> Timestamp {
    rfc3339.parse().expect("test timestamp")
}

fn catalog(yaml: &str) -> ScheduleWindowCatalog {
    ScheduleWindowCatalog::from_yaml(yaml).expect("test catalogue")
}

fn weekly(name: &str, timezone: &str, days: &str, start: &str, end: &str) -> String {
    format!(
        "format: grdr.schedule-windows.v1\nwindows:\n  - name: {name}\n    timezone: \"{timezone}\"\n    days: [{days}]\n    start: \"{start}\"\n    end: \"{end}\"\n"
    )
}

fn tags(catalog: &ScheduleWindowCatalog, instant: &str) -> Vec<String> {
    catalog
        .context_at(at(instant))
        .window_tags
        .into_iter()
        .collect()
}

fn layer(kind: LayerKind, yaml: &str) -> PolicyLayerSpec {
    PolicyLayerSpec {
        layer: kind,
        entries: Vec::new(),
        schedule_windows: catalog(yaml).into_windows(),
    }
}

#[test]
fn shipped_catalogue_declares_business_hours_and_an_empty_change_freeze() {
    let shipped = default_schedule_window_catalog().expect("shipped catalogue");
    let names: Vec<&str> = shipped.windows().map(|w| w.name()).collect();
    assert_eq!(names, ["business-hours", "change-freeze"]);

    assert_eq!(tags(shipped, "2023-11-13T10:00:00Z"), ["business-hours"]);
    assert!(tags(shipped, "2023-11-13T20:00:00Z").is_empty());
    assert!(
        !shipped
            .context_at(at("2023-11-13T10:00:00Z"))
            .in_maintenance
    );
}

#[test]
fn context_fields_derive_from_the_timestamp_alone() {
    let shipped = default_schedule_window_catalog().expect("shipped catalogue");
    let monday = shipped.context_at(at("2023-11-13T10:30:00Z"));
    assert_eq!((monday.utc_hour, monday.utc_weekday), (10, 1));
    let sunday = shipped.context_at(at("2023-11-19T23:59:59Z"));
    assert_eq!((sunday.utc_hour, sunday.utc_weekday), (23, 7));
    assert_eq!(
        shipped.context_at(at("2023-11-13T10:30:00Z")),
        shipped.context_at(at("2023-11-13T10:30:00Z"))
    );
}

#[test]
fn editing_yaml_alone_moves_the_window_edges() {
    let cases = [
        ("09:00", "17:00", "2023-11-13T08:59:59Z", false),
        ("09:00", "17:00", "2023-11-13T09:00:00Z", true),
        ("09:00", "17:00", "2023-11-13T16:59:59Z", true),
        ("09:00", "17:00", "2023-11-13T17:00:00Z", false),
        ("06:00", "14:00", "2023-11-13T08:59:59Z", true),
        ("06:00", "14:00", "2023-11-13T16:00:00Z", false),
        ("00:00", "24:00", "2023-11-13T23:59:59Z", true),
    ];
    for (start, end, instant, expected) in cases {
        let hours = catalog(&weekly("hours", "UTC", "mon", start, end));
        assert_eq!(
            !tags(&hours, instant).is_empty(),
            expected,
            "{start}-{end} at {instant}"
        );
    }
}

#[test]
fn only_listed_days_are_active() {
    let weekend = catalog(&weekly("weekend", "UTC", "Sat, SUN", "00:00", "24:00"));
    assert!(tags(&weekend, "2023-11-13T12:00:00Z").is_empty());
    assert_eq!(tags(&weekend, "2023-11-18T12:00:00Z"), ["weekend"]);
    assert_eq!(tags(&weekend, "2023-11-19T12:00:00Z"), ["weekend"]);
}

#[test]
fn a_window_that_crosses_midnight_carries_into_the_next_day() {
    let night = catalog(&weekly("night-shift", "UTC", "mon", "22:00", "06:00"));
    assert_eq!(tags(&night, "2023-11-13T23:00:00Z"), ["night-shift"]);
    assert_eq!(tags(&night, "2023-11-14T05:59:59Z"), ["night-shift"]);
    assert!(tags(&night, "2023-11-14T06:00:00Z").is_empty());
    assert!(tags(&night, "2023-11-13T05:00:00Z").is_empty());
    assert!(tags(&night, "2023-11-13T21:59:59Z").is_empty());
}

#[test]
fn a_fixed_offset_shifts_the_local_day() {
    let local = catalog(&weekly("local-hours", "+02:00", "mon", "09:00", "17:00"));
    assert!(tags(&local, "2023-11-13T06:59:59Z").is_empty());
    assert_eq!(tags(&local, "2023-11-13T07:00:00Z"), ["local-hours"]);
    assert!(tags(&local, "2023-11-13T15:00:00Z").is_empty());

    let west = catalog(&weekly("west-hours", "-05:30", "mon", "09:00", "10:00"));
    assert_eq!(tags(&west, "2023-11-13T14:30:00Z"), ["west-hours"]);
}

#[test]
fn an_iana_zone_follows_daylight_saving_time() {
    let new_york = catalog(&weekly(
        "ny-hours",
        "America/New_York",
        "mon",
        "09:00",
        "17:00",
    ));
    assert!(tags(&new_york, "2023-11-13T13:59:59Z").is_empty());
    assert_eq!(tags(&new_york, "2023-11-13T14:00:00Z"), ["ny-hours"]);

    let summer = catalog(&weekly(
        "ny-hours",
        "America/New_York",
        "mon",
        "09:00",
        "17:00",
    ));
    assert!(tags(&summer, "2023-07-10T12:59:59Z").is_empty());
    assert_eq!(tags(&summer, "2023-07-10T13:00:00Z"), ["ny-hours"]);
}

#[test]
fn maintenance_ranges_tag_the_window_and_flag_maintenance() {
    let freeze = catalog(
        "format: grdr.schedule-windows.v1\nwindows:\n  - name: change-freeze\n    kind: maintenance\n    ranges:\n      - from: \"2023-12-22T00:00:00Z\"\n        to: \"2024-01-02T00:00:00+00:00\"\n",
    );
    assert!(!freeze.context_at(at("2023-12-21T23:59:59Z")).in_maintenance);
    let inside = freeze.context_at(at("2023-12-25T12:00:00Z"));
    assert!(inside.in_maintenance);
    assert_eq!(
        inside.window_tags.into_iter().collect::<Vec<_>>(),
        ["change-freeze"]
    );
    assert!(!freeze.context_at(at("2024-01-02T00:00:00Z")).in_maintenance);
}

#[test]
fn a_recurring_window_never_sets_in_maintenance() {
    let shipped = default_schedule_window_catalog().expect("shipped catalogue");
    let ctx = shipped.context_at(at("2023-11-13T10:00:00Z"));
    assert!(!ctx.window_tags.is_empty());
    assert!(!ctx.in_maintenance);
}

#[test]
fn the_first_change_is_the_next_window_edge_inside_the_horizon() {
    let shipped = default_schedule_window_catalog().expect("shipped catalogue");
    let from = at("2023-11-13T16:59:30Z");
    assert_eq!(
        shipped.first_change_in(from, at("2023-11-13T17:00:30Z")),
        Some(at("2023-11-13T17:00:00Z"))
    );
    assert_eq!(
        shipped.first_change_in(from, at("2023-11-13T16:59:59Z")),
        None
    );
}

#[test]
fn the_utc_hour_rolling_over_counts_as_a_change() {
    let shipped = default_schedule_window_catalog().expect("shipped catalogue");
    assert_eq!(
        shipped.first_change_in(at("2023-11-13T10:59:30Z"), at("2023-11-13T11:00:30Z")),
        Some(at("2023-11-13T11:00:00Z"))
    );
    assert_eq!(
        shipped.first_change_in(at("2023-11-13T10:10:00Z"), at("2023-11-13T10:11:00Z")),
        None
    );
}

#[test]
fn an_off_minute_maintenance_bound_is_found() {
    let freeze = catalog(
        "format: grdr.schedule-windows.v1\nwindows:\n  - name: change-freeze\n    kind: maintenance\n    ranges:\n      - from: \"2023-11-13T10:00:30Z\"\n        to: \"2023-11-13T11:00:00Z\"\n",
    );
    assert_eq!(
        freeze.first_change_in(at("2023-11-13T10:00:00Z"), at("2023-11-13T10:01:00Z")),
        Some(at("2023-11-13T10:00:30Z"))
    );
}

#[test]
fn a_daylight_saving_shift_inside_the_horizon_is_found() {
    let new_york = catalog(&weekly(
        "ny-night",
        "America/New_York",
        "sun",
        "00:00",
        "24:00",
    ));
    assert_eq!(
        new_york.first_change_in(at("2023-11-05T04:59:30Z"), at("2023-11-05T05:00:30Z")),
        Some(at("2023-11-05T05:00:00Z"))
    );
}

#[test]
fn malformed_catalogues_are_refused_with_the_window_and_reason() {
    let header = "format: grdr.schedule-windows.v1\nwindows:\n";
    let cases = [
        (
            "format: wrong\nwindows: []\n".to_owned(),
            "schedule-windows",
            "format",
        ),
        (
            "format: grdr.schedule-windows.v1\n".to_owned(),
            "schedule-windows",
            "windows",
        ),
        (
            format!(
                "{header}  - name: Bad_Name\n    days: [mon]\n    start: \"09:00\"\n    end: \"17:00\"\n"
            ),
            "schedule-windows",
            "name",
        ),
        (
            format!("{header}  - name: w\n    kind: sometimes\n"),
            "w",
            "kind",
        ),
        (
            format!(
                "{header}  - name: w\n    days: [mon]\n    start: \"09:00\"\n    end: \"17:00\"\n    strat: \"1\"\n"
            ),
            "w",
            "unknown key `strat`",
        ),
        (
            format!(
                "{header}  - name: w\n    days: [mon]\n    start: \"9:00\"\n    end: \"17:00\"\n"
            ),
            "w",
            "start",
        ),
        (
            format!(
                "{header}  - name: w\n    days: [mon]\n    start: \"24:00\"\n    end: \"17:00\"\n"
            ),
            "w",
            "start",
        ),
        (
            format!(
                "{header}  - name: w\n    days: [mon]\n    start: \"09:00\"\n    end: \"24:01\"\n"
            ),
            "w",
            "end",
        ),
        (
            format!(
                "{header}  - name: w\n    days: [mon]\n    start: \"09:00\"\n    end: \"09:00\"\n"
            ),
            "w",
            "differ",
        ),
        (
            format!(
                "{header}  - name: w\n    days: [funday]\n    start: \"09:00\"\n    end: \"17:00\"\n"
            ),
            "w",
            "unknown day `funday`",
        ),
        (
            format!(
                "{header}  - name: w\n    days: []\n    start: \"09:00\"\n    end: \"17:00\"\n"
            ),
            "w",
            "days",
        ),
        (
            format!(
                "{header}  - name: w\n    timezone: \"Mars/Olympus\"\n    days: [mon]\n    start: \"09:00\"\n    end: \"17:00\"\n"
            ),
            "w",
            "Mars/Olympus",
        ),
        (
            format!(
                "{header}  - name: w\n    timezone: \"+25:00\"\n    days: [mon]\n    start: \"09:00\"\n    end: \"17:00\"\n"
            ),
            "w",
            "a fixed offset is",
        ),
        (
            format!(
                "{header}  - name: m\n    kind: maintenance\n    ranges:\n      - from: \"2024-01-02T00:00:00Z\"\n        to: \"2024-01-01T00:00:00Z\"\n"
            ),
            "m",
            "end after it starts",
        ),
        (
            format!(
                "{header}  - name: m\n    kind: maintenance\n    ranges:\n      - from: \"yesterday\"\n        to: \"2024-01-01T00:00:00Z\"\n"
            ),
            "m",
            "RFC 3339",
        ),
        (
            format!(
                "{header}  - name: m\n    kind: maintenance\n    days: [mon]\n    ranges: []\n"
            ),
            "m",
            "unknown key `days`",
        ),
        (
            format!(
                "{header}  - name: w\n    kind: maintenance\n    ranges: []\n  - name: w\n    kind: maintenance\n    ranges: []\n"
            ),
            "w",
            "more than once",
        ),
    ];
    for (yaml, window, reason) in cases {
        match ScheduleWindowCatalog::from_yaml(&yaml) {
            Err(PolicyError::ScheduleInvalid {
                window: got,
                detail,
            }) => {
                assert_eq!(got, window, "{yaml}");
                assert!(
                    detail.contains(reason),
                    "`{detail}` lacks `{reason}` for {yaml}"
                );
            }
            other => panic!("expected ScheduleInvalid for {yaml}, got {other:?}"),
        }
    }
}

#[test]
fn the_organisation_layer_replaces_the_shipped_hours() {
    let shipped = default_schedule_window_catalog().expect("shipped catalogue");
    let org = layer(
        LayerKind::Org,
        &weekly("business-hours", "UTC", "mon", "20:00", "23:00"),
    );
    let merged = merge_layer_windows(shipped, &[org]).expect("org replaces baseline");
    assert!(tags(&merged, "2023-11-13T10:00:00Z").is_empty());
    assert_eq!(tags(&merged, "2023-11-13T21:00:00Z"), ["business-hours"]);
    assert_eq!(merged.windows().count(), 2);
}

#[test]
fn layers_add_new_windows_but_cannot_redefine_owned_ones() {
    let shipped = default_schedule_window_catalog().expect("shipped catalogue");
    let org = layer(
        LayerKind::Org,
        &weekly("support-hours", "UTC", "mon", "08:00", "12:00"),
    );
    let group_new = layer(
        LayerKind::Group,
        &weekly("team-hours", "UTC", "tue", "08:00", "12:00"),
    );
    let merged = merge_layer_windows(shipped, &[org.clone(), group_new]).expect("additions");
    assert_eq!(merged.windows().count(), 4);

    for (kind, name) in [
        (LayerKind::Group, "business-hours"),
        (LayerKind::User, "business-hours"),
        (LayerKind::Group, "support-hours"),
    ] {
        let clash = layer(kind, &weekly(name, "UTC", "mon", "00:00", "24:00"));
        let err = merge_layer_windows(shipped, &[org.clone(), clash])
            .expect_err("redefinition must be refused");
        assert!(
            matches!(&err, PolicyError::LayerViolation { rule_id, .. } if rule_id == name),
            "{err:?}"
        );
    }
}

#[test]
fn two_layers_defining_the_same_new_window_are_refused() {
    let shipped = default_schedule_window_catalog().expect("shipped catalogue");
    let first = layer(
        LayerKind::Org,
        &weekly("support-hours", "UTC", "mon", "08:00", "12:00"),
    );
    let second = layer(
        LayerKind::Org,
        &weekly("support-hours", "UTC", "tue", "08:00", "12:00"),
    );
    assert!(matches!(
        merge_layer_windows(shipped, &[first, second]),
        Err(PolicyError::LayerViolation { .. })
    ));
}
