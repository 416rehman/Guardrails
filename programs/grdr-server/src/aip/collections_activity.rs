// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::proto_conv::{assurance_to_proto, risk_tier_to_proto};
use grdr_model::{SessionSummary, UserProfile};
use grdr_proto::common::{ASSURANCE_LEVEL_VALUES, RISK_TIER_VALUES};

use super::filter::{FilterFieldSpec, FilterFieldType, FilterRecord, FilterValue};
use super::pagination::{KeysetItem, OrderSpec, SortKeyValue};

pub const SESSION_FILTERS: &[FilterFieldSpec] = &[
    FilterFieldSpec {
        name: "id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "device_id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "device_name",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "agent_name",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "user_id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "blocked_count",
        ty: FilterFieldType::U64,
    },
    FilterFieldSpec {
        name: "assurance_level",
        ty: FilterFieldType::Enum(&ASSURANCE_LEVEL_VALUES),
    },
    FilterFieldSpec {
        name: "started_at",
        ty: FilterFieldType::Timestamp,
    },
    FilterFieldSpec {
        name: "last_activity",
        ty: FilterFieldType::Timestamp,
    },
];

pub const SESSION_SORT: &[&str] = &[
    "id",
    "device_name",
    "agent_name",
    "turn_count",
    "started_at",
    "last_activity",
    "total_actions",
    "blocked_count",
    "step_up_count",
    "watch_hits",
    "assurance_level",
];

pub const SESSION_DEFAULT_ORDER: OrderSpec = OrderSpec {
    field: "last_activity",
    desc: true,
};

pub const USER_FILTERS: &[FilterFieldSpec] = &[
    FilterFieldSpec {
        name: "id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "display_name",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "email",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "department",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "idp_source",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "pseudonym_id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "risk_score",
        ty: FilterFieldType::U64,
    },
    FilterFieldSpec {
        name: "risk_tier",
        ty: FilterFieldType::Enum(&RISK_TIER_VALUES),
    },
    FilterFieldSpec {
        name: "last_active",
        ty: FilterFieldType::Timestamp,
    },
];

pub const USER_SORT: &[&str] = &[
    "id",
    "display_name",
    "artifact_count",
    "session_count",
    "blocked_count",
    "asked_count",
    "watch_count",
    "finding_count",
    "risk_score",
    "risk_tier",
    "last_active",
];

pub const USER_DEFAULT_ORDER: OrderSpec = OrderSpec {
    field: "risk_score",
    desc: true,
};

impl FilterRecord for SessionSummary {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        match field {
            "id" => Some(FilterValue::Text(self.id.clone())),
            "device_id" => Some(FilterValue::Text(self.device_id.clone())),
            "device_name" => Some(FilterValue::Text(self.device_name.clone())),
            "agent_name" => Some(FilterValue::Text(self.agent_name.clone())),
            "user_id" => self.user_id.clone().map(FilterValue::Text),
            "blocked_count" => Some(FilterValue::U64(self.blocked_count)),
            "assurance_level" => Some(FilterValue::Enum(
                assurance_to_proto(self.assurance_level).to_i32(),
            )),
            "started_at" => Some(FilterValue::Timestamp(self.started_at)),
            "last_activity" => Some(FilterValue::Timestamp(self.last_activity)),
            _ => None,
        }
    }
}

impl KeysetItem for SessionSummary {
    fn item_id(&self) -> &str {
        &self.id
    }

    fn sort_key(&self, field: &str) -> SortKeyValue {
        match field {
            "device_name" => SortKeyValue::Text(self.device_name.clone()),
            "agent_name" => SortKeyValue::Text(self.agent_name.clone()),
            "turn_count" => SortKeyValue::U64(u64::try_from(self.turn_count).unwrap_or(u64::MAX)),
            "started_at" => SortKeyValue::TimestampNanos(self.started_at.as_nanosecond()),
            "last_activity" => SortKeyValue::TimestampNanos(self.last_activity.as_nanosecond()),
            "total_actions" => SortKeyValue::U64(self.total_actions),
            "blocked_count" => SortKeyValue::U64(self.blocked_count),
            "step_up_count" => SortKeyValue::U64(self.step_up_count),
            "watch_hits" => SortKeyValue::U64(self.watch_hits),
            "assurance_level" => SortKeyValue::Text(
                ASSURANCE_LEVEL_VALUES
                    .to_wire_name(assurance_to_proto(self.assurance_level).to_i32())
                    .unwrap_or_default()
                    .to_owned(),
            ),
            _ => SortKeyValue::Text(self.id.clone()),
        }
    }
}

impl FilterRecord for UserProfile {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        match field {
            "id" => Some(FilterValue::Text(self.id.clone())),
            "display_name" => Some(FilterValue::Text(self.display_name.clone())),
            "email" => Some(FilterValue::Text(self.email.clone())),
            "department" => Some(FilterValue::Text(self.department.clone())),
            "idp_source" => Some(FilterValue::Text(self.idp_source.clone())),
            "pseudonym_id" => Some(FilterValue::Text(self.pseudonym_id.clone())),
            "risk_score" => Some(FilterValue::U64(u64::from(self.risk_score))),
            "risk_tier" => Some(FilterValue::Enum(
                risk_tier_to_proto(self.risk_tier).to_i32(),
            )),
            "last_active" => Some(FilterValue::Timestamp(self.last_active)),
            _ => None,
        }
    }
}

impl KeysetItem for UserProfile {
    fn item_id(&self) -> &str {
        &self.id
    }

    fn sort_key(&self, field: &str) -> SortKeyValue {
        match field {
            "display_name" => SortKeyValue::Text(self.display_name.clone()),
            "artifact_count" => {
                SortKeyValue::U64(u64::try_from(self.artifact_count).unwrap_or(u64::MAX))
            }
            "session_count" => {
                SortKeyValue::U64(u64::try_from(self.session_count).unwrap_or(u64::MAX))
            }
            "blocked_count" => {
                SortKeyValue::U64(u64::try_from(self.blocked_count).unwrap_or(u64::MAX))
            }
            "asked_count" => SortKeyValue::U64(u64::try_from(self.asked_count).unwrap_or(u64::MAX)),
            "watch_count" => SortKeyValue::U64(u64::try_from(self.watch_count).unwrap_or(u64::MAX)),
            "finding_count" => {
                SortKeyValue::U64(u64::try_from(self.finding_count).unwrap_or(u64::MAX))
            }
            "risk_score" => SortKeyValue::U64(u64::from(self.risk_score)),
            "risk_tier" => SortKeyValue::Text(
                RISK_TIER_VALUES
                    .to_wire_name(risk_tier_to_proto(self.risk_tier).to_i32())
                    .unwrap_or_default()
                    .to_owned(),
            ),
            "last_active" => SortKeyValue::TimestampNanos(self.last_active.as_nanosecond()),
            _ => SortKeyValue::Text(self.id.clone()),
        }
    }
}
