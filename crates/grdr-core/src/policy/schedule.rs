// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Named schedule windows and the Cedar `ScheduleContext` derived from a recorded timestamp
//! (`D-05`, `P14`, `docs/design/12-policy-engine.md` section 2).
//!
//! `jiff` uses platform defaults: Windows and `wasm32` targets bundle tzdb, while Linux and macOS
//! read system `/usr/share/zoneinfo`. IANA zone names can therefore resolve differently across
//! hosts with different tzdata versions; `UTC` and fixed offsets are identical everywhere.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use grdr_model::LayerKind;
use jiff::Timestamp;
use jiff::civil::Weekday;
use jiff::tz::TimeZone;

use super::PolicyError;
use super::caps::cached_limits;
use super::engine_types::push_len;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WindowOwner {
    ShippedBaseline,
    Layer(LayerKind),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnedScheduleWindow {
    owner: WindowOwner,
    window: ScheduleWindow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleWindow {
    name: String,
    shape: WindowShape,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScheduleWindowCatalog {
    windows: BTreeMap<String, OwnedScheduleWindow>,
}

impl WindowOwner {
    fn may_set_maintenance(self) -> bool {
        matches!(
            self,
            Self::ShippedBaseline | Self::Layer(LayerKind::Provider | LayerKind::Org)
        )
    }

    fn canonical_label(self) -> String {
        match self {
            Self::ShippedBaseline => "baseline".into(),
            Self::Layer(kind) => format!("layer:{}", layer_kind_label(kind)),
        }
    }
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

    pub(crate) fn range_count(&self) -> usize {
        match &self.shape {
            WindowShape::Weekly(_) => 0,
            WindowShape::Maintenance(ranges) => ranges.len(),
        }
    }

    pub fn is_active_at(&self, at: Timestamp) -> bool {
        match &self.shape {
            WindowShape::Weekly(hours) => hours.is_active_at(at),
            WindowShape::Maintenance(ranges) => ranges.iter().any(|range| range.contains(at)),
        }
    }

    /// Stable length-prefixed encoding of every field that affects a decision, hashed into the bundle.
    pub(crate) fn canonical(&self) -> String {
        let mut buf = String::new();
        match &self.shape {
            WindowShape::Weekly(hours) => {
                push_len(&mut buf, "weekly");
                push_len(&mut buf, &self.name);
                push_len(&mut buf, &hours.zone_label);
                let days = hours
                    .days
                    .iter()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                push_len(&mut buf, &days);
                push_len(&mut buf, &hours.start_minute.to_string());
                push_len(&mut buf, &hours.end_minute.to_string());
            }
            WindowShape::Maintenance(ranges) => {
                push_len(&mut buf, "maintenance");
                push_len(&mut buf, &self.name);
                push_len(&mut buf, &ranges.len().to_string());
                for range in ranges {
                    push_len(&mut buf, &range.from.to_string());
                    push_len(&mut buf, &range.to.to_string());
                }
            }
        }
        buf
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
            let entry = OwnedScheduleWindow {
                owner: WindowOwner::ShippedBaseline,
                window,
            };
            if by_name.insert(name.clone(), entry).is_some() {
                return Err(PolicyError::ScheduleInvalid {
                    window: name,
                    detail: "window name is defined more than once".into(),
                });
            }
        }
        Ok(Self { windows: by_name })
    }

    #[cfg(test)]
    pub(crate) fn insert_with_owner(&mut self, owner: WindowOwner, window: ScheduleWindow) {
        self.windows
            .insert(window.name.clone(), OwnedScheduleWindow { owner, window });
    }

    pub fn into_windows(self) -> Vec<ScheduleWindow> {
        self.windows.into_values().map(|e| e.window).collect()
    }

    pub fn windows(&self) -> impl Iterator<Item = &ScheduleWindow> {
        self.windows.values().map(|e| &e.window)
    }

    pub fn context_at(&self, at: Timestamp) -> ScheduleContext {
        let utc = TimeZone::UTC.to_datetime(at);
        let mut window_tags = BTreeSet::new();
        let mut in_maintenance = false;
        for entry in self.windows.values() {
            if entry.window.is_active_at(at) {
                window_tags.insert(entry.window.name.clone());
                if entry.window.is_maintenance() && entry.owner.may_set_maintenance() {
                    in_maintenance = true;
                }
            }
        }
        ScheduleContext {
            window_tags,
            utc_hour: utc.hour().unsigned_abs(),
            utc_weekday: iso_weekday(utc.weekday()),
            in_maintenance,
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
        let mut buf = String::new();
        push_len(&mut buf, &self.windows.len().to_string());
        for entry in self.windows.values() {
            push_len(&mut buf, &entry.owner.canonical_label());
            push_len(&mut buf, &entry.window.canonical());
        }
        buf
    }

    fn maintenance_bounds_in(
        &self,
        from: Timestamp,
        until: Timestamp,
    ) -> impl Iterator<Item = Timestamp> {
        self.windows
            .values()
            .filter_map(|entry| match &entry.window.shape {
                WindowShape::Maintenance(ranges) => Some(ranges),
                WindowShape::Weekly(_) => None,
            })
            .flatten()
            .flat_map(|range| [range.from, range.to])
            .filter(move |bound| *bound > from && *bound <= until)
    }
}

/// Validates per-layer, per-window, and total schedule window counts against `contracts/limits.toml`.
pub(crate) fn validate_bundle_schedule_windows(
    bundle_id: &str,
    layers: &[PolicyLayerSpec],
) -> Result<(), PolicyError> {
    let packs = &cached_limits()?.packs;
    let mut total_windows: usize = 0;
    for layer in layers {
        if layer.schedule_windows.len() > packs.schedule_windows_per_layer_max {
            return Err(PolicyError::ValidationFailed {
                rule_id: bundle_id.to_owned(),
                detail: format!(
                    "layer `{}` defines {} schedule windows, exceeding limit {}",
                    layer_kind_label(layer.layer),
                    layer.schedule_windows.len(),
                    packs.schedule_windows_per_layer_max
                ),
            });
        }
        total_windows = total_windows.saturating_add(layer.schedule_windows.len());
        for window in &layer.schedule_windows {
            if window.range_count() > packs.schedule_ranges_per_window_max {
                return Err(PolicyError::ValidationFailed {
                    rule_id: window.name.clone(),
                    detail: format!(
                        "schedule window defines {} ranges, exceeding limit {}",
                        window.range_count(),
                        packs.schedule_ranges_per_window_max
                    ),
                });
            }
        }
    }
    if total_windows > packs.schedule_windows_per_bundle_max {
        return Err(PolicyError::ValidationFailed {
            rule_id: bundle_id.to_owned(),
            detail: format!(
                "bundle defines {total_windows} schedule windows, exceeding limit {}",
                packs.schedule_windows_per_bundle_max
            ),
        });
    }
    Ok(())
}

/// The catalogue shipped in `packs/lists/schedule-windows.yaml`, used when no layer overrides it.
pub fn default_schedule_window_catalog() -> Result<&'static ScheduleWindowCatalog, PolicyError> {
    static CACHE: OnceLock<Result<ScheduleWindowCatalog, PolicyError>> = OnceLock::new();
    CACHE
        .get_or_init(|| ScheduleWindowCatalog::from_yaml(EMBEDDED_SCHEDULE_WINDOWS_YAML))
        .as_ref()
        .map_err(Clone::clone)
}

/// Layers add windows to the shipped baseline. Only the organisation layer may replace a shipped
/// baseline window (preserving its kind), no layer may redefine a window owned by any layer, and
/// only provider and organisation layers may define maintenance windows.
pub(crate) fn merge_layer_windows(
    baseline: &ScheduleWindowCatalog,
    layers: &[PolicyLayerSpec],
) -> Result<ScheduleWindowCatalog, PolicyError> {
    let packs = &cached_limits()?.packs;
    let mut owned: BTreeMap<String, OwnedScheduleWindow> = baseline
        .windows
        .iter()
        .map(|(name, entry)| {
            (
                name.clone(),
                OwnedScheduleWindow {
                    owner: WindowOwner::ShippedBaseline,
                    window: entry.window.clone(),
                },
            )
        })
        .collect();
    let mut ordered: Vec<&PolicyLayerSpec> = layers.iter().collect();
    ordered.sort_by_key(|spec| spec.layer);
    for spec in ordered {
        let layer = layer_kind_label(spec.layer);
        for window in &spec.schedule_windows {
            if window.is_maintenance() && spec.layer > LayerKind::Org {
                return Err(PolicyError::LayerViolation {
                    layer: layer.into(),
                    rule_id: window.name.clone(),
                    detail: "only provider and organisation layers may define maintenance windows"
                        .into(),
                });
            }
            if let Some(existing) = owned.get(&window.name) {
                if existing.owner != WindowOwner::ShippedBaseline || spec.layer != LayerKind::Org {
                    return Err(PolicyError::LayerViolation {
                        layer: layer.into(),
                        rule_id: window.name.clone(),
                        detail: "schedule window is already defined by an earlier layer".into(),
                    });
                }
                if existing.window.is_maintenance() != window.is_maintenance() {
                    return Err(PolicyError::LayerViolation {
                        layer: layer.into(),
                        rule_id: window.name.clone(),
                        detail: "cannot change the kind of a shipped schedule window".into(),
                    });
                }
            }
            owned.insert(
                window.name.clone(),
                OwnedScheduleWindow {
                    owner: WindowOwner::Layer(spec.layer),
                    window: window.clone(),
                },
            );
        }
    }
    if owned.len() > packs.schedule_windows_per_bundle_max {
        return Err(PolicyError::ValidationFailed {
            rule_id: "schedule-windows".into(),
            detail: format!(
                "merged schedule catalog has {} windows, exceeding limit {}",
                owned.len(),
                packs.schedule_windows_per_bundle_max
            ),
        });
    }
    Ok(ScheduleWindowCatalog { windows: owned })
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
