// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Named schedule windows and the Cedar `ScheduleContext` derived from a recorded timestamp
//! (`D-05`, `P14`, `docs/design/12-policy-engine.md` section 2).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use grdr_model::LayerKind;
use jiff::Timestamp;
use jiff::civil::Weekday;
use jiff::tz::TimeZone;

use super::PolicyError;
use super::layers::{PolicyLayerSpec, layer_kind_label};
use super::schedule_yaml::parse_catalog;

const SECONDS_PER_MINUTE: i64 = 60;
const MINUTES_PER_HOUR: u16 = 60;
const SUNDAY: u8 = 7;

pub(crate) const EMBEDDED_SCHEDULE_WINDOWS_YAML: &str =
    include_str!("../../../../packs/lists/schedule-windows.yaml");

/// The `context.schedule` record of the runtime Cedar schema: every field is a pure function of
/// the decision timestamp and the window catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleContext {
    pub window_tags: BTreeSet<String>,
    pub utc_hour: u8,
    /// ISO weekday, Monday is 1 and Sunday is 7.
    pub utc_weekday: u8,
    pub in_maintenance: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WeeklyHours {
    pub(crate) zone: TimeZone,
    pub(crate) zone_label: String,
    pub(crate) days: BTreeSet<u8>,
    pub(crate) start_minute: u16,
    pub(crate) end_minute: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MaintenanceRange {
    pub(crate) from: Timestamp,
    pub(crate) to: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WindowShape {
    Weekly(WeeklyHours),
    Maintenance(Vec<MaintenanceRange>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleWindow {
    name: String,
    shape: WindowShape,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScheduleWindowCatalog {
    windows: BTreeMap<String, ScheduleWindow>,
}

impl WeeklyHours {
    fn is_active_at(&self, at: Timestamp) -> bool {
        let local = self.zone.to_datetime(at);
        let day = iso_weekday(local.weekday());
        let minute = minute_of_day(local.hour(), local.minute());
        let opened_today = self.days.contains(&day) && minute >= self.start_minute;
        if self.start_minute < self.end_minute {
            return opened_today && minute < self.end_minute;
        }
        let carried_over = self.days.contains(&previous_weekday(day)) && minute < self.end_minute;
        opened_today || carried_over
    }
}

impl MaintenanceRange {
    fn contains(&self, at: Timestamp) -> bool {
        self.from <= at && at < self.to
    }
}

impl ScheduleWindow {
    pub(crate) fn new(name: String, shape: WindowShape) -> Self {
        Self { name, shape }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn is_maintenance(&self) -> bool {
        matches!(self.shape, WindowShape::Maintenance(_))
    }

    pub fn is_active_at(&self, at: Timestamp) -> bool {
        match &self.shape {
            WindowShape::Weekly(hours) => hours.is_active_at(at),
            WindowShape::Maintenance(ranges) => ranges.iter().any(|range| range.contains(at)),
        }
    }

    /// Stable text of every field that affects a decision, hashed into the bundle.
    pub(crate) fn canonical(&self) -> String {
        match &self.shape {
            WindowShape::Weekly(hours) => format!(
                "weekly:{}:{}:{:?}:{}-{}",
                self.name, hours.zone_label, hours.days, hours.start_minute, hours.end_minute
            ),
            WindowShape::Maintenance(ranges) => {
                let spans: Vec<String> = ranges
                    .iter()
                    .map(|range| format!("{}/{}", range.from, range.to))
                    .collect();
                format!("maintenance:{}:{}", self.name, spans.join(","))
            }
        }
    }
}

impl ScheduleWindowCatalog {
    pub fn from_yaml(yaml: &str) -> Result<Self, PolicyError> {
        parse_catalog(yaml)
    }

    pub fn from_windows(windows: Vec<ScheduleWindow>) -> Result<Self, PolicyError> {
        let mut by_name = BTreeMap::new();
        for window in windows {
            let name = window.name.clone();
            if by_name.insert(name.clone(), window).is_some() {
                return Err(PolicyError::ScheduleInvalid {
                    window: name,
                    detail: "window name is defined more than once".into(),
                });
            }
        }
        Ok(Self { windows: by_name })
    }

    pub fn into_windows(self) -> Vec<ScheduleWindow> {
        self.windows.into_values().collect()
    }

    pub fn windows(&self) -> impl Iterator<Item = &ScheduleWindow> {
        self.windows.values()
    }

    pub fn context_at(&self, at: Timestamp) -> ScheduleContext {
        let utc = TimeZone::UTC.to_datetime(at);
        let active: Vec<&ScheduleWindow> = self
            .windows
            .values()
            .filter(|window| window.is_active_at(at))
            .collect();
        ScheduleContext {
            window_tags: active.iter().map(|window| window.name.clone()).collect(),
            utc_hour: utc.hour().unsigned_abs(),
            utc_weekday: iso_weekday(utc.weekday()),
            in_maintenance: active.iter().any(|window| window.is_maintenance()),
        }
    }

    /// The first instant in `(from, until]` at which the context differs from the one at `from`.
    /// The context only changes on a whole minute or at an explicit maintenance bound.
    pub(crate) fn first_change_in(&self, from: Timestamp, until: Timestamp) -> Option<Timestamp> {
        let unchanged = self.context_at(from);
        let first_minute = from
            .as_second()
            .div_euclid(SECONDS_PER_MINUTE)
            .saturating_add(1)
            .saturating_mul(SECONDS_PER_MINUTE);
        let mut instants: Vec<Timestamp> = std::iter::successors(Some(first_minute), |second| {
            second.checked_add(SECONDS_PER_MINUTE)
        })
        .take_while(|second| *second <= until.as_second())
        .filter_map(|second| Timestamp::from_second(second).ok())
        .collect();
        instants.extend(self.maintenance_bounds_in(from, until));
        instants.sort_unstable();
        instants.dedup();
        instants
            .into_iter()
            .find(|at| self.context_at(*at) != unchanged)
    }

    pub(crate) fn canonical(&self) -> String {
        self.windows
            .values()
            .map(ScheduleWindow::canonical)
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn maintenance_bounds_in(
        &self,
        from: Timestamp,
        until: Timestamp,
    ) -> impl Iterator<Item = Timestamp> {
        self.windows
            .values()
            .filter_map(|window| match &window.shape {
                WindowShape::Maintenance(ranges) => Some(ranges),
                WindowShape::Weekly(_) => None,
            })
            .flatten()
            .flat_map(|range| [range.from, range.to])
            .filter(move |bound| *bound > from && *bound <= until)
    }
}

/// The catalogue shipped in `packs/lists/schedule-windows.yaml`, used when no layer overrides it.
pub fn default_schedule_window_catalog() -> Result<&'static ScheduleWindowCatalog, PolicyError> {
    static CACHE: OnceLock<Result<ScheduleWindowCatalog, PolicyError>> = OnceLock::new();
    CACHE
        .get_or_init(|| ScheduleWindowCatalog::from_yaml(EMBEDDED_SCHEDULE_WINDOWS_YAML))
        .as_ref()
        .map_err(Clone::clone)
}

/// Layers add windows to the shipped baseline. Only the organisation layer may replace a baseline
/// window (its working hours); no layer may redefine a window an earlier layer already owns, so a
/// narrower layer cannot move a window that a rule above it relies on.
pub(crate) fn merge_layer_windows(
    baseline: &ScheduleWindowCatalog,
    layers: &[PolicyLayerSpec],
) -> Result<ScheduleWindowCatalog, PolicyError> {
    let mut owned: BTreeMap<String, (LayerKind, ScheduleWindow)> = baseline
        .windows
        .iter()
        .map(|(name, window)| (name.clone(), (LayerKind::Provider, window.clone())))
        .collect();
    let mut ordered: Vec<&PolicyLayerSpec> = layers.iter().collect();
    ordered.sort_by_key(|spec| spec.layer);
    for spec in ordered {
        for window in &spec.schedule_windows {
            let may_define = owned.get(&window.name).is_none_or(|(owner, _)| {
                *owner == LayerKind::Provider && spec.layer <= LayerKind::Org
            });
            if !may_define {
                return Err(PolicyError::LayerViolation {
                    layer: layer_kind_label(spec.layer).into(),
                    rule_id: window.name.clone(),
                    detail: "schedule window is already defined by an earlier layer".into(),
                });
            }
            owned.insert(window.name.clone(), (spec.layer, window.clone()));
        }
    }
    Ok(ScheduleWindowCatalog {
        windows: owned
            .into_iter()
            .map(|(name, (_, window))| (name, window))
            .collect(),
    })
}

fn iso_weekday(day: Weekday) -> u8 {
    day.to_monday_one_offset().unsigned_abs()
}

fn previous_weekday(day: u8) -> u8 {
    if day <= 1 {
        SUNDAY
    } else {
        day.saturating_sub(1)
    }
}

fn minute_of_day(hour: i8, minute: i8) -> u16 {
    u16::from(hour.unsigned_abs())
        .saturating_mul(MINUTES_PER_HOUR)
        .saturating_add(u16::from(minute.unsigned_abs()))
}
