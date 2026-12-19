// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::proto_conv::{
    action_class_to_proto, approval_grade_to_proto, containment_action_to_proto,
    finding_class_to_proto, finding_lifecycle_to_proto, finding_severity_to_proto,
    kill_scope_to_proto,
};
use grdr_model::{
    ApprovalRequest, ApprovalState, AuditEntry, ContainmentRecord, ContainmentState, Finding,
    FindingSeverity, Incident,
};
use grdr_proto::common::{
    ACTION_CLASS_VALUES, APPROVAL_GRADE_VALUES, APPROVAL_STATUS_VALUES, ApprovalStatus,
    CONTAINMENT_ACTION_VALUES, CONTAINMENT_STATUS_VALUES, ContainmentStatus, FINDING_CLASS_VALUES,
    FINDING_LIFECYCLE_VALUES, FINDING_SEVERITY_VALUES, KILL_SCOPE_VALUES,
};

use super::filter::{FilterFieldSpec, FilterFieldType, FilterRecord, FilterValue};
use super::pagination::{KeysetItem, OrderSpec, SortKeyValue};

pub const APPROVAL_FILTERS: &[FilterFieldSpec] = &[
    FilterFieldSpec {
        name: "id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "session_id",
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
        name: "action_class",
        ty: FilterFieldType::Enum(&ACTION_CLASS_VALUES),
    },
    FilterFieldSpec {
        name: "rule_id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "required_grade",
        ty: FilterFieldType::Enum(&APPROVAL_GRADE_VALUES),
    },
    FilterFieldSpec {
        name: "status",
        ty: FilterFieldType::Enum(&APPROVAL_STATUS_VALUES),
    },
    FilterFieldSpec {
        name: "requested_at",
        ty: FilterFieldType::Timestamp,
    },
];
pub const APPROVAL_SORT: &[&str] = &["id", "requested_at", "status"];
pub const APPROVAL_DEFAULT_ORDER: OrderSpec = OrderSpec {
    field: "requested_at",
    desc: true,
};

pub const CONTAINMENT_FILTERS: &[FilterFieldSpec] = &[
    FilterFieldSpec {
        name: "id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "scope",
        ty: FilterFieldType::Enum(&KILL_SCOPE_VALUES),
    },
    FilterFieldSpec {
        name: "target_id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "action",
        ty: FilterFieldType::Enum(&CONTAINMENT_ACTION_VALUES),
    },
    FilterFieldSpec {
        name: "actor",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "status",
        ty: FilterFieldType::Enum(&CONTAINMENT_STATUS_VALUES),
    },
    FilterFieldSpec {
        name: "issued_at",
        ty: FilterFieldType::Timestamp,
    },
];
pub const CONTAINMENT_SORT: &[&str] = &["id", "issued_at"];
pub const CONTAINMENT_DEFAULT_ORDER: OrderSpec = OrderSpec {
    field: "issued_at",
    desc: true,
};

pub const FINDING_FILTERS: &[FilterFieldSpec] = &[
    FilterFieldSpec {
        name: "id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "session_id",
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
        name: "finding_class",
        ty: FilterFieldType::Enum(&FINDING_CLASS_VALUES),
    },
    FilterFieldSpec {
        name: "severity",
        ty: FilterFieldType::Enum(&FINDING_SEVERITY_VALUES),
    },
    FilterFieldSpec {
        name: "lifecycle",
        ty: FilterFieldType::Enum(&FINDING_LIFECYCLE_VALUES),
    },
    FilterFieldSpec {
        name: "rule_id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "detected_at",
        ty: FilterFieldType::Timestamp,
    },
];
pub const FINDING_SORT: &[&str] = &["id", "severity", "lifecycle", "detected_at"];
pub const FINDING_DEFAULT_ORDER: OrderSpec = OrderSpec {
    field: "detected_at",
    desc: true,
};

pub const INCIDENT_FILTERS: &[FilterFieldSpec] = &[
    FilterFieldSpec {
        name: "id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "session_id",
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
        name: "severity",
        ty: FilterFieldType::Enum(&FINDING_SEVERITY_VALUES),
    },
    FilterFieldSpec {
        name: "lifecycle",
        ty: FilterFieldType::Enum(&FINDING_LIFECYCLE_VALUES),
    },
    FilterFieldSpec {
        name: "first_seen",
        ty: FilterFieldType::Timestamp,
    },
    FilterFieldSpec {
        name: "last_seen",
        ty: FilterFieldType::Timestamp,
    },
];
pub const INCIDENT_SORT: &[&str] = &[
    "id",
    "severity",
    "lifecycle",
    "finding_count",
    "first_seen",
    "last_seen",
];
pub const INCIDENT_DEFAULT_ORDER: OrderSpec = OrderSpec {
    field: "last_seen",
    desc: true,
};

pub const AUDIT_FILTERS: &[FilterFieldSpec] = &[
    FilterFieldSpec {
        name: "id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "timestamp",
        ty: FilterFieldType::Timestamp,
    },
    FilterFieldSpec {
        name: "kind",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "actor",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "target",
        ty: FilterFieldType::Identifier,
    },
];
pub const AUDIT_SORT: &[&str] = &["id", "timestamp"];
pub const AUDIT_DEFAULT_ORDER: OrderSpec = OrderSpec {
    field: "timestamp",
    desc: true,
};

impl FilterRecord for ApprovalRequest {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        match field {
            "id" => Some(FilterValue::Text(self.id.clone())),
            "session_id" => Some(FilterValue::Text(self.session_id.clone())),
            "device_id" => Some(FilterValue::Text(self.device_id.clone())),
            "device_name" => Some(FilterValue::Text(self.device_name.clone())),
            "agent_name" => Some(FilterValue::Text(self.agent_name.clone())),
            "action_class" => Some(FilterValue::Enum(action_class_to_proto(self.action_class))),
            "rule_id" => Some(FilterValue::Text(self.rule_id.clone())),
            "required_grade" => Some(FilterValue::Enum(approval_grade_to_proto(
                self.required_grade,
            ))),
            "status" => Some(FilterValue::Enum(approval_status_num(&self.state))),
            "requested_at" => Some(FilterValue::Timestamp(self.requested_at)),
            _ => None,
        }
    }
}

impl KeysetItem for ApprovalRequest {
    fn item_id(&self) -> &str {
        &self.id
    }

    fn sort_key(&self, field: &str) -> SortKeyValue {
        match field {
            "requested_at" => SortKeyValue::TimestampNanos(self.requested_at.as_nanosecond()),
            "status" => SortKeyValue::Text(
                APPROVAL_STATUS_VALUES
                    .to_wire_name(approval_status_num(&self.state))
                    .unwrap_or_default()
                    .to_owned(),
            ),
            _ => SortKeyValue::Text(self.id.clone()),
        }
    }
}

impl FilterRecord for ContainmentRecord {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        match field {
            "id" => Some(FilterValue::Text(self.id.clone())),
            "scope" => Some(FilterValue::Enum(kill_scope_to_proto(self.scope))),
            "target_id" => Some(FilterValue::Text(self.target_id.clone())),
            "action" => Some(FilterValue::Enum(containment_action_to_proto(self.action))),
            "actor" => Some(FilterValue::Text(self.actor.clone())),
            "status" => Some(FilterValue::Enum(containment_status_num(&self.state))),
            "issued_at" => Some(FilterValue::Timestamp(self.issued_at)),
            _ => None,
        }
    }
}

impl KeysetItem for ContainmentRecord {
    fn item_id(&self) -> &str {
        &self.id
    }

    fn sort_key(&self, field: &str) -> SortKeyValue {
        match field {
            "issued_at" => SortKeyValue::TimestampNanos(self.issued_at.as_nanosecond()),
            _ => SortKeyValue::Text(self.id.clone()),
        }
    }
}

impl FilterRecord for Finding {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        match field {
            "id" => Some(FilterValue::Text(self.id.clone())),
            "session_id" => Some(FilterValue::Text(self.session_id.clone())),
            "device_id" => Some(FilterValue::Text(self.device_id.clone())),
            "device_name" => Some(FilterValue::Text(self.device_name.clone())),
            "agent_name" => Some(FilterValue::Text(self.agent_name.clone())),
            "finding_class" => Some(FilterValue::Enum(finding_class_to_proto(self.class))),
            "severity" => Some(FilterValue::Enum(finding_severity_to_proto(self.severity))),
            "lifecycle" => Some(FilterValue::Enum(finding_lifecycle_to_proto(
                self.lifecycle,
            ))),
            "rule_id" => self.rule_id.clone().map(FilterValue::Text),
            "detected_at" => Some(FilterValue::Timestamp(self.detected_at)),
            _ => None,
        }
    }
}

impl KeysetItem for Finding {
    fn item_id(&self) -> &str {
        &self.id
    }

    fn sort_key(&self, field: &str) -> SortKeyValue {
        match field {
            "severity" => SortKeyValue::U64(severity_rank(self.severity)),
            "lifecycle" => SortKeyValue::Text(
                FINDING_LIFECYCLE_VALUES
                    .to_wire_name(finding_lifecycle_to_proto(self.lifecycle))
                    .unwrap_or_default()
                    .to_owned(),
            ),
            "detected_at" => SortKeyValue::TimestampNanos(self.detected_at.as_nanosecond()),
            _ => SortKeyValue::Text(self.id.clone()),
        }
    }
}

impl FilterRecord for Incident {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        match field {
            "id" => Some(FilterValue::Text(self.id.clone())),
            "session_id" => Some(FilterValue::Text(self.session_id.clone())),
            "device_id" => Some(FilterValue::Text(self.device_id.clone())),
            "device_name" => Some(FilterValue::Text(self.device_name.clone())),
            "agent_name" => Some(FilterValue::Text(self.agent_name.clone())),
            "severity" => Some(FilterValue::Enum(finding_severity_to_proto(self.severity))),
            "lifecycle" => Some(FilterValue::Enum(finding_lifecycle_to_proto(
                self.lifecycle,
            ))),
            "first_seen" => Some(FilterValue::Timestamp(self.first_seen)),
            "last_seen" => Some(FilterValue::Timestamp(self.last_seen)),
            _ => None,
        }
    }
}

impl KeysetItem for Incident {
    fn item_id(&self) -> &str {
        &self.id
    }

    fn sort_key(&self, field: &str) -> SortKeyValue {
        match field {
            "severity" => SortKeyValue::U64(severity_rank(self.severity)),
            "lifecycle" => SortKeyValue::Text(
                FINDING_LIFECYCLE_VALUES
                    .to_wire_name(finding_lifecycle_to_proto(self.lifecycle))
                    .unwrap_or_default()
                    .to_owned(),
            ),
            "finding_count" => {
                SortKeyValue::U64(u64::try_from(self.finding_count).unwrap_or(u64::MAX))
            }
            "first_seen" => SortKeyValue::TimestampNanos(self.first_seen.as_nanosecond()),
            "last_seen" => SortKeyValue::TimestampNanos(self.last_seen.as_nanosecond()),
            _ => SortKeyValue::Text(self.id.clone()),
        }
    }
}

impl FilterRecord for AuditEntry {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        match field {
            "id" => Some(FilterValue::Text(self.id.clone())),
            "timestamp" => Some(FilterValue::Timestamp(self.timestamp)),
            "kind" => Some(FilterValue::Text(self.kind.clone())),
            "actor" => Some(FilterValue::Text(self.actor.clone())),
            "target" => Some(FilterValue::Identifier(self.target.clone())),
            _ => None,
        }
    }
}

impl KeysetItem for AuditEntry {
    fn item_id(&self) -> &str {
        &self.id
    }

    fn sort_key(&self, field: &str) -> SortKeyValue {
        match field {
            "timestamp" => SortKeyValue::TimestampNanos(self.timestamp.as_nanosecond()),
            _ => SortKeyValue::Text(self.id.clone()),
        }
    }
}

fn approval_status_num(state: &ApprovalState) -> i32 {
    match state {
        ApprovalState::Pending { .. } => ApprovalStatus::Pending as i32,
        ApprovalState::Approved { .. } => ApprovalStatus::Approved as i32,
        ApprovalState::Denied { .. } => ApprovalStatus::Denied as i32,
        ApprovalState::Expired { .. } => ApprovalStatus::Expired as i32,
    }
}

fn containment_status_num(state: &ContainmentState) -> i32 {
    match state {
        ContainmentState::Pending => ContainmentStatus::Pending as i32,
        ContainmentState::InForce { .. } => ContainmentStatus::InForce as i32,
        ContainmentState::Released { .. } => ContainmentStatus::Released as i32,
        ContainmentState::Expired { .. } => ContainmentStatus::Expired as i32,
    }
}

fn severity_rank(s: FindingSeverity) -> u64 {
    match s {
        FindingSeverity::Low => 1,
        FindingSeverity::Medium => 2,
        FindingSeverity::High => 3,
        FindingSeverity::Critical => 4,
    }
}
