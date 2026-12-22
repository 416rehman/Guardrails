// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{
    CODE_LAKE_INVALID_QUERY, HuntTable, LakePredicate, LakeQueryIr, LakeTimeWindow, RetentionClass,
    parse_hunt_sql,
};

use crate::lake_columns::{
    COL_CATEGORY, COL_DEVICE_ID, COL_EPOCH, COL_EVENT_ID, COL_LANE, COL_MONOTONIC_NS,
    COL_OBSERVED_TIME_MS, COL_RETENTION_CLASS, COL_ROOT_SESSION_ID, COL_SEQ, COL_SESSION_ID,
    LakeColumns, PromotedType,
};
use crate::query_shape::{
    AggregateItem, ColumnNeeds, ContentMode, FilterTerm, NeededColumn, ObservableMatch, PlanSpec,
    QueryShape, RowOrder,
};
use crate::segment_bounds::SegmentBounds;
use crate::segment_read::RowGroupCondition;

/// How many rows a query returns when it names no limit, and the most it may ask for.
#[derive(Debug, Clone, Copy)]
struct RowCaps {
    default_rows: usize,
    max_rows: usize,
}

impl RowCaps {
    fn rows(self, limit: usize) -> usize {
        self.of(limit, self.default_rows)
    }

    fn of(self, limit: usize, default_rows: usize) -> usize {
        if limit == 0 {
            default_rows
        } else {
            limit.min(self.max_rows)
        }
    }
}

impl QueryShape {
    pub(crate) fn for_query(
        query: &LakeQueryIr,
        bounds: &SegmentBounds,
    ) -> Result<Self, CodedError> {
        let caps = RowCaps {
            default_rows: bounds.query_default_rows(),
            max_rows: bounds.query_max_rows(),
        };
        if let Some(window) = query.time_window() {
            window.validate()?;
        }
        match query {
            LakeQueryIr::Timeline {
                root_session_id,
                time_window,
                include_content,
                limit,
            } => timeline(
                root_session_id,
                *time_window,
                *include_content,
                caps.rows(*limit),
            ),
            LakeQueryIr::Scan {
                retention_class,
                category,
                time_window,
                predicates,
                projection,
                include_content,
                limit,
            } => scan(
                ScanSpec {
                    class: Some(*retention_class),
                    category: category.as_deref(),
                    window: *time_window,
                    predicates,
                    projection,
                },
                *include_content,
                caps.rows(*limit),
            ),
            LakeQueryIr::Aggregate {
                retention_class,
                time_window,
                group_by,
                aggregations,
                predicates,
            } => aggregate(
                *retention_class,
                *time_window,
                group_by,
                aggregations,
                predicates,
                bounds.query_max_group_by_keys(),
            ),
            LakeQueryIr::Lookup {
                observable_type,
                value,
                limit,
            } => lookup(observable_type.as_deref(), value, caps.rows(*limit)),
            LakeQueryIr::Hunt {
                sql_select,
                time_window,
                include_content,
                limit,
            } => hunt(sql_select, *time_window, *include_content, *limit, caps),
            LakeQueryIr::Export {
                retention_class,
                cursor,
                include_content,
                limit,
            } => export(
                *retention_class,
                cursor.as_deref(),
                *include_content,
                caps.rows(*limit),
                caps.max_rows,
            ),
        }
    }
}

struct ScanSpec<'a> {
    class: Option<RetentionClass>,
    category: Option<&'a str>,
    window: Option<LakeTimeWindow>,
    predicates: &'a [LakePredicate],
    projection: &'a [String],
}

fn timeline(
    root_session_id: &str,
    window: Option<LakeTimeWindow>,
    include_content: bool,
    limit: usize,
) -> Result<QueryShape, CodedError> {
    let mut shape = rows_shape(include_content, &[])?;
    shape.session = Some(root_session_id.to_string());
    shape.window = window;
    shape.filters.push(FilterTerm::TextEquals {
        column: COL_ROOT_SESSION_ID.into(),
        value: root_session_id.to_string(),
    });
    shape.conditions.push(RowGroupCondition::TextEquals {
        column: COL_ROOT_SESSION_ID.into(),
        value: root_session_id.to_string(),
    });
    add_window(&mut shape, window);
    for column in [COL_EPOCH, COL_MONOTONIC_NS] {
        shape.needs.require(NeededColumn::Plain(column.into()));
    }
    shape.plan = PlanSpec::Rows {
        order: RowOrder::Timeline,
        skip: 0,
        fetch: limit,
        projection: Vec::new(),
    };
    Ok(shape)
}

fn scan(spec: ScanSpec<'_>, include_content: bool, cap: usize) -> Result<QueryShape, CodedError> {
    let mut shape = rows_shape(include_content, spec.projection)?;
    shape.class = spec.class;
    shape.window = spec.window;
    if let Some(class) = spec.class {
        shape.filters.push(FilterTerm::Class(class));
    }
    if let Some(category) = spec.category {
        shape
            .filters
            .push(FilterTerm::CategoryIgnoreCase(category.to_string()));
    }
    add_predicates(&mut shape, spec.predicates)?;
    add_window(&mut shape, spec.window);
    shape.plan = PlanSpec::Rows {
        order: RowOrder::Arrival,
        skip: 0,
        fetch: cap,
        projection: spec.projection.to_vec(),
    };
    Ok(shape)
}

fn aggregate(
    class: RetentionClass,
    window: Option<LakeTimeWindow>,
    group_by: &[String],
    aggregations: &[grdr_ports::LakeAggSpec],
    predicates: &[LakePredicate],
    max_group_by_keys: usize,
) -> Result<QueryShape, CodedError> {
    if group_by.len() > max_group_by_keys {
        return Err(CodedError::new(
            CODE_LAKE_INVALID_QUERY,
            format!(
                "Aggregate query groups by {} keys, exceeding limit of {max_group_by_keys}.",
                group_by.len()
            ),
            "Reduce the number of group_by keys.",
        ));
    }
    let mut shape = empty_shape(ContentMode::Absent);
    shape.class = Some(class);
    shape.window = window;
    shape.filters.push(FilterTerm::Class(class));
    shape
        .needs
        .require(NeededColumn::Plain(COL_RETENTION_CLASS.into()));
    add_predicates(&mut shape, predicates)?;
    add_window(&mut shape, window);
    let mut keys = Vec::with_capacity(group_by.len());
    for name in group_by {
        let column = NeededColumn::for_field(name)?;
        shape.needs.require(column.clone());
        keys.push((name.clone(), column));
    }
    let mut items = Vec::with_capacity(aggregations.len());
    for agg in aggregations {
        let column = agg
            .field
            .as_deref()
            .map(NeededColumn::for_field)
            .transpose()?;
        if let Some(column) = &column {
            shape.needs.require(column.clone());
        }
        items.push(AggregateItem {
            alias: agg.alias.clone(),
            op: agg.op,
            column,
        });
    }
    shape.plan = PlanSpec::Aggregate {
        group_by: keys,
        items,
    };
    Ok(shape)
}

fn lookup(
    observable_type: Option<&str>,
    value: &str,
    limit: usize,
) -> Result<QueryShape, CodedError> {
    let mut shape = rows_shape(false, &[])?;
    shape.needs.require(NeededColumn::Observables);
    shape.observable = Some(ObservableMatch {
        observable_type: observable_type.map(str::to_string),
        value: value.to_string(),
    });
    shape.plan = PlanSpec::Rows {
        order: RowOrder::Arrival,
        skip: 0,
        fetch: limit,
        projection: Vec::new(),
    };
    Ok(shape)
}

fn hunt(
    sql_select: &str,
    window: Option<LakeTimeWindow>,
    include_content: bool,
    limit: usize,
    caps: RowCaps,
) -> Result<QueryShape, CodedError> {
    let parsed = parse_hunt_sql(sql_select, include_content)?;
    let requested = caps.rows(limit);
    let cap = parsed.sql_limit.map_or(requested, |sql_limit| {
        if sql_limit == 0 {
            requested
        } else {
            requested.min(sql_limit)
        }
    });
    let class = match parsed.table {
        HuntTable::Decision => Some(RetentionClass::Decision),
        HuntTable::Activity => Some(RetentionClass::Activity),
        HuntTable::Content => Some(RetentionClass::Content),
        HuntTable::Events => None,
    };
    let predicates: Vec<LakePredicate> = parsed
        .predicates
        .iter()
        .map(|(field, value)| LakePredicate {
            field: field.clone(),
            equals: Some(value.clone()),
            contains: None,
        })
        .collect();
    scan(
        ScanSpec {
            class,
            category: None,
            window,
            predicates: &predicates,
            projection: &parsed.projection,
        },
        include_content,
        cap,
    )
}

fn export(
    class: Option<RetentionClass>,
    cursor: Option<&str>,
    include_content: bool,
    limit: usize,
    max_skip: usize,
) -> Result<QueryShape, CodedError> {
    let start = match cursor {
        Some(raw) => raw.trim().parse::<usize>().map_err(|_| {
            CodedError::new(
                CODE_LAKE_INVALID_QUERY,
                format!("Invalid export cursor `{raw}`."),
                "Supply a valid numeric export cursor from the previous page.",
            )
        })?,
        None => 0,
    };
    if start > max_skip {
        return Err(CodedError::new(
            CODE_LAKE_INVALID_QUERY,
            format!("Export cursor `{start}` exceeds maximum offset {max_skip}."),
            "Narrow the query with a time window or use cursor-based scan_export_range.",
        ));
    }
    let mut shape = rows_shape(include_content, &[])?;
    shape.class = class;
    if let Some(class) = class {
        shape.filters.push(FilterTerm::Class(class));
    }
    shape.plan = PlanSpec::Rows {
        order: RowOrder::Export,
        skip: start,
        fetch: limit.saturating_add(1),
        projection: Vec::new(),
    };
    for column in [COL_OBSERVED_TIME_MS, COL_EPOCH] {
        shape.needs.require(NeededColumn::Plain(column.into()));
    }
    Ok(shape)
}

fn empty_shape(content: ContentMode) -> QueryShape {
    let mut needs = ColumnNeeds::default();
    needs.require(NeededColumn::Organisation);
    QueryShape {
        class: None,
        window: None,
        session: None,
        observable: None,
        content,
        filters: Vec::new(),
        conditions: Vec::new(),
        needs,
        plan: PlanSpec::Rows {
            order: RowOrder::Arrival,
            skip: 0,
            fetch: 0,
            projection: Vec::new(),
        },
    }
}

/// The columns every row answer carries, plus whatever `projection` and content add.
fn rows_shape(include_content: bool, projection: &[String]) -> Result<QueryShape, CodedError> {
    let content = if include_content {
        ContentMode::Deferred
    } else {
        ContentMode::Absent
    };
    let mut shape = empty_shape(content);
    for column in [
        COL_EVENT_ID,
        COL_DEVICE_ID,
        COL_CATEGORY,
        COL_SESSION_ID,
        COL_ROOT_SESSION_ID,
        COL_LANE,
        COL_SEQ,
        COL_RETENTION_CLASS,
        COL_OBSERVED_TIME_MS,
    ] {
        shape.needs.require(NeededColumn::Plain(column.into()));
    }
    if projection.is_empty() {
        shape.needs.require(NeededColumn::FieldsMap);
        for promoted in LakeColumns::get()?.promoted() {
            shape
                .needs
                .require(NeededColumn::Plain(promoted.name.clone()));
        }
    }
    for name in projection {
        match NeededColumn::for_field(name)? {
            NeededColumn::Residual(_) => shape.needs.require(NeededColumn::FieldsMap),
            NeededColumn::Content(_) => {}
            plain => shape.needs.require(plain),
        }
    }
    if include_content {
        shape.needs.require(NeededColumn::ContentMap);
    }
    Ok(shape)
}

fn add_predicates(shape: &mut QueryShape, predicates: &[LakePredicate]) -> Result<(), CodedError> {
    for predicate in predicates {
        let column = NeededColumn::for_field(&predicate.field)?;
        if matches!(column, NeededColumn::Content(_)) && shape.content != ContentMode::Absent {
            shape.content = ContentMode::Eager;
            shape.needs.require(NeededColumn::ContentShredded);
        }
        shape.needs.require(column.clone());
        let name = column.name();
        if predicate.equals.is_none() && predicate.contains.is_none() {
            shape.filters.push(FilterTerm::Present {
                column: name.clone(),
            });
        }
        if let Some(value) = &predicate.equals {
            shape.filters.push(FilterTerm::TextEquals {
                column: name.clone(),
                value: value.clone(),
            });
            push_condition(shape, &column, value)?;
        }
        if let Some(needle) = &predicate.contains {
            shape.filters.push(FilterTerm::TextContains {
                column: name,
                needle: needle.clone(),
            });
        }
    }
    Ok(())
}

/// A stored column compared for equality can rule out whole row groups.
fn push_condition(
    shape: &mut QueryShape,
    column: &NeededColumn,
    value: &str,
) -> Result<(), CodedError> {
    let NeededColumn::Plain(name) = column else {
        return Ok(());
    };
    let columns = LakeColumns::get()?;
    let condition = match columns.promoted_column(name).map(|promoted| promoted.kind) {
        Some(PromotedType::Unsigned) => match value.parse::<u64>() {
            Ok(number) => RowGroupCondition::UnsignedEquals {
                column: name.clone(),
                value: number,
            },
            Err(_) => return Ok(()),
        },
        Some(PromotedType::Text) => RowGroupCondition::TextEquals {
            column: name.clone(),
            value: value.to_string(),
        },
        None if !column.is_numeric()? => RowGroupCondition::TextEquals {
            column: name.clone(),
            value: value.to_string(),
        },
        None => return Ok(()),
    };
    shape.conditions.push(condition);
    Ok(())
}

fn add_window(shape: &mut QueryShape, window: Option<LakeTimeWindow>) {
    let Some(window) = window else {
        return;
    };
    shape
        .needs
        .require(NeededColumn::Plain(COL_OBSERVED_TIME_MS.into()));
    shape.filters.push(FilterTerm::Window(window));
    shape.conditions.push(RowGroupCondition::ObservedWithin {
        start_ms: window.start_ms,
        end_ms: window.end_ms,
    });
}
