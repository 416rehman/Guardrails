// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Counter, gauge and histogram families over label values declared before the first
//! observation, so a label can only ever hold a value this process chose, never request text.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const MICROS_PER_SECOND: u64 = 1_000_000;

/// One label of a family and every value it may take.
#[derive(Debug, Clone)]
pub(crate) struct Dimension {
    pub(crate) label: &'static str,
    pub(crate) values: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Counter,
    Gauge,
    Histogram,
}

/// What a family reports at one instant, independent of the format it is rendered in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FamilySnapshot {
    pub(crate) name: &'static str,
    pub(crate) help: &'static str,
    pub(crate) kind: Kind,
    pub(crate) points: Vec<Point>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Point {
    pub(crate) labels: Vec<(&'static str, String)>,
    pub(crate) value: PointValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PointValue {
    Scalar(u64),
    Histogram(HistogramPoint),
}

/// Bucket counts are per bucket, not cumulative; the last bucket holds everything above the
/// largest bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HistogramPoint {
    pub(crate) bounds_ms: Vec<u64>,
    pub(crate) buckets: Vec<u64>,
    pub(crate) count: u64,
    pub(crate) sum_micros: u64,
}

struct Meta {
    name: &'static str,
    help: &'static str,
}

/// The cells of a family: one per combination of its dimensions' values.
struct Grid {
    dims: Vec<Dimension>,
}

pub(crate) struct CounterFamily {
    meta: Meta,
    grid: Grid,
    cells: Vec<AtomicU64>,
}

/// A value that is set, not summed; timestamps and 0 or 1 states.
pub(crate) struct GaugeFamily {
    meta: Meta,
    grid: Grid,
    cells: Vec<AtomicU64>,
}

pub(crate) struct HistogramFamily {
    meta: Meta,
    grid: Grid,
    bounds_ms: Vec<u64>,
    cells: Vec<HistogramCell>,
}

struct HistogramCell {
    buckets: Vec<AtomicU64>,
    count: AtomicU64,
    sum_micros: AtomicU64,
}

impl Grid {
    fn new(dims: Vec<Dimension>) -> Self {
        Self { dims }
    }

    fn cell_count(&self) -> usize {
        self.dims
            .iter()
            .fold(1_usize, |n, dim| n.saturating_mul(dim.values.len()))
    }

    /// The cell for one value index per dimension; `None` when an index is out of range.
    fn offset(&self, at: &[usize]) -> Option<usize> {
        if at.len() != self.dims.len() {
            return None;
        }
        self.dims
            .iter()
            .zip(at)
            .try_fold(0_usize, |offset, (dim, &index)| {
                if index >= dim.values.len() {
                    return None;
                }
                offset.checked_mul(dim.values.len())?.checked_add(index)
            })
    }

    fn labels(&self, offset: usize) -> Vec<(&'static str, String)> {
        let mut rest = offset;
        let mut labels: Vec<(&'static str, String)> = Vec::with_capacity(self.dims.len());
        for dim in self.dims.iter().rev() {
            let width = dim.values.len().max(1);
            let index = rest.checked_rem(width).unwrap_or(0);
            rest = rest.checked_div(width).unwrap_or(0);
            let value = dim.values.get(index).cloned().unwrap_or_default();
            labels.push((dim.label, value));
        }
        labels.reverse();
        labels
    }
}

fn zeroed(count: usize) -> Vec<AtomicU64> {
    (0..count).map(|_| AtomicU64::new(0)).collect()
}

impl CounterFamily {
    pub(crate) fn new(name: &'static str, help: &'static str, dims: Vec<Dimension>) -> Self {
        let grid = Grid::new(dims);
        let cells = zeroed(grid.cell_count());
        Self {
            meta: Meta { name, help },
            grid,
            cells,
        }
    }

    pub(crate) fn inc(&self, at: &[usize]) {
        self.add(at, 1);
    }

    pub(crate) fn add(&self, at: &[usize], amount: u64) {
        if let Some(cell) = self.grid.offset(at).and_then(|i| self.cells.get(i)) {
            cell.fetch_add(amount, Ordering::Relaxed);
        }
    }

    #[cfg(test)]
    pub(crate) fn get(&self, at: &[usize]) -> Option<u64> {
        let offset = self.grid.offset(at)?;
        self.cells
            .get(offset)
            .map(|cell| cell.load(Ordering::Relaxed))
    }

    pub(crate) fn snapshot(&self) -> FamilySnapshot {
        scalar_snapshot(&self.meta, Kind::Counter, &self.grid, &self.cells)
    }
}

impl GaugeFamily {
    pub(crate) fn new(name: &'static str, help: &'static str, dims: Vec<Dimension>) -> Self {
        let grid = Grid::new(dims);
        let cells = zeroed(grid.cell_count());
        Self {
            meta: Meta { name, help },
            grid,
            cells,
        }
    }

    pub(crate) fn set(&self, at: &[usize], value: u64) {
        if let Some(cell) = self.grid.offset(at).and_then(|i| self.cells.get(i)) {
            cell.store(value, Ordering::Relaxed);
        }
    }

    #[cfg(test)]
    pub(crate) fn get(&self, at: &[usize]) -> Option<u64> {
        let offset = self.grid.offset(at)?;
        self.cells
            .get(offset)
            .map(|cell| cell.load(Ordering::Relaxed))
    }

    pub(crate) fn snapshot(&self) -> FamilySnapshot {
        scalar_snapshot(&self.meta, Kind::Gauge, &self.grid, &self.cells)
    }
}

fn scalar_snapshot(meta: &Meta, kind: Kind, grid: &Grid, cells: &[AtomicU64]) -> FamilySnapshot {
    let points = cells
        .iter()
        .enumerate()
        .map(|(offset, cell)| Point {
            labels: grid.labels(offset),
            value: PointValue::Scalar(cell.load(Ordering::Relaxed)),
        })
        .collect();
    FamilySnapshot {
        name: meta.name,
        help: meta.help,
        kind,
        points,
    }
}

impl HistogramFamily {
    pub(crate) fn new(
        name: &'static str,
        help: &'static str,
        dims: Vec<Dimension>,
        bounds_ms: Vec<u64>,
    ) -> Self {
        let grid = Grid::new(dims);
        let width = bounds_ms.len().saturating_add(1);
        let cells = (0..grid.cell_count())
            .map(|_| HistogramCell {
                buckets: zeroed(width),
                count: AtomicU64::new(0),
                sum_micros: AtomicU64::new(0),
            })
            .collect();
        Self {
            meta: Meta { name, help },
            grid,
            bounds_ms,
            cells,
        }
    }

    pub(crate) fn observe(&self, at: &[usize], elapsed: Duration) {
        let Some(cell) = self.grid.offset(at).and_then(|i| self.cells.get(i)) else {
            return;
        };
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        let millis = micros.div_ceil(1_000);
        let bucket = self
            .bounds_ms
            .iter()
            .position(|bound| millis <= *bound)
            .unwrap_or(self.bounds_ms.len());
        if let Some(slot) = cell.buckets.get(bucket) {
            slot.fetch_add(1, Ordering::Relaxed);
        }
        cell.count.fetch_add(1, Ordering::Relaxed);
        cell.sum_micros.fetch_add(micros, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> FamilySnapshot {
        let points = self
            .cells
            .iter()
            .enumerate()
            .map(|(offset, cell)| Point {
                labels: self.grid.labels(offset),
                value: PointValue::Histogram(HistogramPoint {
                    bounds_ms: self.bounds_ms.clone(),
                    buckets: cell
                        .buckets
                        .iter()
                        .map(|slot| slot.load(Ordering::Relaxed))
                        .collect(),
                    count: cell.count.load(Ordering::Relaxed),
                    sum_micros: cell.sum_micros.load(Ordering::Relaxed),
                }),
            })
            .collect();
        FamilySnapshot {
            name: self.meta.name,
            help: self.meta.help,
            kind: Kind::Histogram,
            points,
        }
    }
}

/// Seconds as a decimal with no trailing zeros, from whole milliseconds.
pub(crate) fn seconds_text(millis: u64) -> String {
    micros_text(millis.saturating_mul(1_000))
}

/// Seconds as a decimal with no trailing zeros, from whole microseconds.
pub(crate) fn micros_text(micros: u64) -> String {
    let whole = micros.checked_div(MICROS_PER_SECOND).unwrap_or(0);
    let fraction = micros.checked_rem(MICROS_PER_SECOND).unwrap_or(0);
    if fraction == 0 {
        return whole.to_string();
    }
    let digits = format!("{fraction:06}");
    format!("{whole}.{}", digits.trim_end_matches('0'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn two_by_two() -> Vec<Dimension> {
        vec![
            Dimension {
                label: "plane",
                values: vec!["console".into(), "operator".into()],
            },
            Dimension {
                label: "outcome",
                values: vec!["ok".into(), "error".into()],
            },
        ]
    }

    fn scalar(snapshot: &FamilySnapshot, plane: &str, outcome: &str) -> Option<u64> {
        snapshot
            .points
            .iter()
            .find(|p| p.labels == [("plane", plane.to_owned()), ("outcome", outcome.to_owned())])
            .and_then(|p| match p.value {
                PointValue::Scalar(v) => Some(v),
                PointValue::Histogram(_) => None,
            })
    }

    #[test]
    fn a_counter_has_a_series_for_every_label_combination_from_the_start() {
        let family = CounterFamily::new("grdr_test_total", "Test.", two_by_two());
        let snapshot = family.snapshot();
        assert_eq!(snapshot.points.len(), 4);
        assert_eq!(scalar(&snapshot, "operator", "error"), Some(0));
    }

    #[test]
    fn counting_lands_on_the_addressed_series_only() {
        let family = CounterFamily::new("grdr_test_total", "Test.", two_by_two());
        family.inc(&[1, 0]);
        family.add(&[1, 0], 2);
        let snapshot = family.snapshot();
        assert_eq!(scalar(&snapshot, "operator", "ok"), Some(3));
        assert_eq!(scalar(&snapshot, "console", "ok"), Some(0));
    }

    #[test]
    fn a_value_outside_the_declared_labels_is_dropped_not_added() {
        let family = CounterFamily::new("grdr_test_total", "Test.", two_by_two());
        family.inc(&[2, 0]);
        family.inc(&[0]);
        let total: u64 = family
            .snapshot()
            .points
            .iter()
            .filter_map(|p| match p.value {
                PointValue::Scalar(v) => Some(v),
                PointValue::Histogram(_) => None,
            })
            .sum();
        assert_eq!(total, 0);
    }

    #[test]
    fn a_gauge_keeps_the_last_value_set() {
        let family = GaugeFamily::new("grdr_test_up", "Test.", two_by_two());
        family.set(&[0, 1], 7);
        family.set(&[0, 1], 3);
        assert_eq!(family.get(&[0, 1]), Some(3));
        assert_eq!(family.get(&[5, 1]), None);
    }

    #[test]
    fn a_histogram_files_each_observation_under_the_first_bound_that_holds_it() {
        let family =
            HistogramFamily::new("grdr_test_seconds", "Test.", Vec::new(), vec![5, 10, 20]);
        family.observe(&[], Duration::from_millis(4));
        family.observe(&[], Duration::from_millis(10));
        family.observe(&[], Duration::from_millis(11));
        family.observe(&[], Duration::from_secs(5));
        let snapshot = family.snapshot();
        let Some(Point {
            value: PointValue::Histogram(point),
            ..
        }) = snapshot.points.first()
        else {
            panic!("one histogram point");
        };
        assert_eq!(point.buckets, [1, 1, 1, 1]);
        assert_eq!(point.count, 4);
        assert_eq!(point.sum_micros, 4_000 + 10_000 + 11_000 + 5_000_000);
    }

    #[test]
    fn seconds_print_without_trailing_zeros() {
        assert_eq!(seconds_text(5), "0.005");
        assert_eq!(seconds_text(1_000), "1");
        assert_eq!(seconds_text(10_240), "10.24");
        assert_eq!(micros_text(1_500_000), "1.5");
    }
}
