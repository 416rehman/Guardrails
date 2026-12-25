// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::proto_conv::{
    artifact_kind_to_proto, artifact_scope_to_proto, assurance_to_proto, device_lifecycle_to_proto,
    device_to_proto, install_profile_to_proto,
};
use grdr_model::{ArtifactEntry, Device, DeviceLifecycle, DiscoveredAgent, McpServerEntry};
use grdr_proto::common::{
    ARTIFACT_KIND_VALUES, ARTIFACT_SCOPE_VALUES, ASSURANCE_LEVEL_VALUES, DEVICE_LIFECYCLE_VALUES,
    INSTALL_PROFILE_VALUES,
};

pub use super::collections_activity::{
    SESSION_DEFAULT_ORDER, SESSION_FILTERS, SESSION_SORT, USER_DEFAULT_ORDER, USER_FILTERS,
    USER_SORT,
};
use super::filter::{FilterFieldSpec, FilterFieldType, FilterRecord, FilterValue};
use super::pagination::{KeysetItem, OrderSpec, SortKeyValue};

/// One device as the console lists it, with where it stands.
#[derive(Clone)]
pub struct DeviceRow {
    pub device: Device,
    pub lifecycle: DeviceLifecycle,
}

impl DeviceRow {
    pub fn to_proto(&self) -> grdr_proto::common::Device {
        grdr_proto::common::Device {
            lifecycle: device_lifecycle_to_proto(self.lifecycle),
            ..device_to_proto(&self.device)
        }
    }
}

#[derive(Clone)]
pub struct AgentInventoryRow {
    pub composite_id: String,
    pub device_id: String,
    pub device_name: String,
    pub agent: DiscoveredAgent,
}

#[derive(Clone)]
pub struct McpInventoryRow {
    pub composite_id: String,
    pub device_id: String,
    pub device_name: String,
    pub server: McpServerEntry,
}

pub const DEVICE_FILTERS: &[FilterFieldSpec] = &[
    FilterFieldSpec {
        name: "id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "lifecycle",
        ty: FilterFieldType::Enum(&DEVICE_LIFECYCLE_VALUES),
    },
    FilterFieldSpec {
        name: "hostname",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "os",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "arch",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "install_profile",
        ty: FilterFieldType::Enum(&INSTALL_PROFILE_VALUES),
    },
    FilterFieldSpec {
        name: "daemon_version",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "online",
        ty: FilterFieldType::Bool,
    },
    FilterFieldSpec {
        name: "hook_effective",
        ty: FilterFieldType::Bool,
    },
    FilterFieldSpec {
        name: "user_id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "last_seen",
        ty: FilterFieldType::Timestamp,
    },
];
pub const DEVICE_SORT: &[&str] = &["id", "hostname", "os", "last_seen"];
pub const DEVICE_DEFAULT_ORDER: OrderSpec = OrderSpec {
    field: "last_seen",
    desc: true,
};

pub const AGENT_FILTERS: &[FilterFieldSpec] = &[
    FilterFieldSpec {
        name: "id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "name",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "kind",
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
        name: "hook_installed",
        ty: FilterFieldType::Bool,
    },
    FilterFieldSpec {
        name: "assurance_level",
        ty: FilterFieldType::Enum(&ASSURANCE_LEVEL_VALUES),
    },
    FilterFieldSpec {
        name: "detected_at",
        ty: FilterFieldType::Timestamp,
    },
];
pub const AGENT_SORT: &[&str] = &["id", "name", "mcp_count", "assurance_level", "detected_at"];
pub const AGENT_DEFAULT_ORDER: OrderSpec = OrderSpec {
    field: "name",
    desc: false,
};

pub const MCP_FILTERS: &[FilterFieldSpec] = &[
    FilterFieldSpec {
        name: "name",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "transport",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "source_agent",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "pinned",
        ty: FilterFieldType::Bool,
    },
    FilterFieldSpec {
        name: "device_id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "device_name",
        ty: FilterFieldType::Text,
    },
];
pub const MCP_SORT: &[&str] = &["name", "transport", "source_agent"];
pub const MCP_DEFAULT_ORDER: OrderSpec = OrderSpec {
    field: "name",
    desc: false,
};

pub const ARTIFACT_FILTERS: &[FilterFieldSpec] = &[
    FilterFieldSpec {
        name: "id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "name",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "kind",
        ty: FilterFieldType::Enum(&ARTIFACT_KIND_VALUES),
    },
    FilterFieldSpec {
        name: "scope",
        ty: FilterFieldType::Enum(&ARTIFACT_SCOPE_VALUES),
    },
    FilterFieldSpec {
        name: "source_agent",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "pinned",
        ty: FilterFieldType::Bool,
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
        name: "user_id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "parent_id",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "source_marketplace",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "enabled",
        ty: FilterFieldType::Bool,
    },
    FilterFieldSpec {
        name: "content_digest",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "usage_count",
        ty: FilterFieldType::U64,
    },
    FilterFieldSpec {
        name: "risk_signals",
        ty: FilterFieldType::TextSet,
    },
    FilterFieldSpec {
        name: "scan_incomplete",
        ty: FilterFieldType::Bool,
    },
    FilterFieldSpec {
        name: "detected_at",
        ty: FilterFieldType::Timestamp,
    },
];
pub const ARTIFACT_SORT: &[&str] = &["id", "name", "kind", "usage_count", "detected_at"];
pub const ARTIFACT_DEFAULT_ORDER: OrderSpec = OrderSpec {
    field: "detected_at",
    desc: true,
};

impl FilterRecord for DeviceRow {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        let device = &self.device;
        match field {
            "id" => Some(FilterValue::Text(device.id.clone())),
            "lifecycle" => Some(FilterValue::Enum(
                device_lifecycle_to_proto(self.lifecycle).to_i32(),
            )),
            "hostname" => Some(FilterValue::Text(device.hostname.clone())),
            "os" => Some(FilterValue::Text(device.os.clone())),
            "arch" => Some(FilterValue::Text(device.arch.clone())),
            "install_profile" => Some(FilterValue::Enum(install_profile_to_proto(
                device.install_profile,
            )
            .to_i32())),
            "daemon_version" => Some(FilterValue::Text(device.daemon_version.clone())),
            "online" => Some(FilterValue::Bool(device.online)),
            "hook_effective" => Some(FilterValue::Bool(device.hook_effective)),
            "user_id" => device.user_id.clone().map(FilterValue::Text),
            "last_seen" => Some(FilterValue::Timestamp(device.last_seen)),
            _ => None,
        }
    }
}

impl KeysetItem for DeviceRow {
    fn item_id(&self) -> &str {
        &self.device.id
    }

    fn sort_key(&self, field: &str) -> SortKeyValue {
        let device = &self.device;
        match field {
            "hostname" => SortKeyValue::Text(device.hostname.clone()),
            "os" => SortKeyValue::Text(device.os.clone()),
            "last_seen" => SortKeyValue::TimestampNanos(device.last_seen.as_nanosecond()),
            _ => SortKeyValue::Text(device.id.clone()),
        }
    }
}

impl FilterRecord for AgentInventoryRow {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        match field {
            "id" => Some(FilterValue::Text(self.agent.id.clone())),
            "name" => Some(FilterValue::Text(self.agent.name.clone())),
            "kind" => Some(FilterValue::Text(self.agent.kind.clone())),
            "device_id" => Some(FilterValue::Text(self.device_id.clone())),
            "device_name" => Some(FilterValue::Text(self.device_name.clone())),
            "hook_installed" => Some(FilterValue::Bool(self.agent.hook_installed)),
            "assurance_level" => Some(FilterValue::Enum(
                assurance_to_proto(self.agent.assurance_level).to_i32(),
            )),
            "detected_at" => Some(FilterValue::Timestamp(self.agent.detected_at)),
            _ => None,
        }
    }
}

impl KeysetItem for AgentInventoryRow {
    fn item_id(&self) -> &str {
        &self.composite_id
    }

    fn sort_key(&self, field: &str) -> SortKeyValue {
        match field {
            "name" => SortKeyValue::Text(self.agent.name.clone()),
            "mcp_count" => {
                SortKeyValue::U64(u64::try_from(self.agent.mcp_count).unwrap_or(u64::MAX))
            }
            "assurance_level" => SortKeyValue::Text(
                ASSURANCE_LEVEL_VALUES
                    .to_wire_name(assurance_to_proto(self.agent.assurance_level).to_i32())
                    .unwrap_or_default()
                    .to_owned(),
            ),
            "detected_at" => SortKeyValue::TimestampNanos(self.agent.detected_at.as_nanosecond()),
            _ => SortKeyValue::Text(self.composite_id.clone()),
        }
    }
}

impl FilterRecord for McpInventoryRow {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        match field {
            "name" => Some(FilterValue::Text(self.server.name.clone())),
            "transport" => Some(FilterValue::Text(self.server.transport.clone())),
            "source_agent" => Some(FilterValue::Text(self.server.source_agent.clone())),
            "pinned" => Some(FilterValue::Bool(self.server.pinned)),
            "device_id" => Some(FilterValue::Text(self.device_id.clone())),
            "device_name" => Some(FilterValue::Text(self.device_name.clone())),
            _ => None,
        }
    }
}

impl KeysetItem for McpInventoryRow {
    fn item_id(&self) -> &str {
        &self.composite_id
    }

    fn sort_key(&self, field: &str) -> SortKeyValue {
        match field {
            "transport" => SortKeyValue::Text(self.server.transport.clone()),
            "source_agent" => SortKeyValue::Text(self.server.source_agent.clone()),
            _ => SortKeyValue::Text(self.server.name.clone()),
        }
    }
}

impl FilterRecord for ArtifactEntry {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        match field {
            "id" => Some(FilterValue::Text(self.id.clone())),
            "name" => Some(FilterValue::Text(self.name.clone())),
            "kind" => Some(FilterValue::Enum(
                artifact_kind_to_proto(self.kind).to_i32(),
            )),
            "scope" => Some(FilterValue::Enum(
                artifact_scope_to_proto(self.scope).to_i32(),
            )),
            "source_agent" => Some(FilterValue::Text(self.source_agent.clone())),
            "pinned" => Some(FilterValue::Bool(self.pinned)),
            "device_id" => Some(FilterValue::Text(self.device_id.clone())),
            "device_name" => Some(FilterValue::Text(self.device_name.clone())),
            "user_id" => self.user_id.clone().map(FilterValue::Text),
            "parent_id" => self.parent_id.clone().map(FilterValue::Text),
            "source_marketplace" => self.source_marketplace.clone().map(FilterValue::Text),
            "enabled" => self.enabled.map(FilterValue::Bool),
            "content_digest" => Some(FilterValue::Text(self.content_digest.clone())),
            "usage_count" => Some(FilterValue::U64(u64::from(self.usage_count))),
            "risk_signals" => Some(FilterValue::TextSet(
                self.risk_signals
                    .iter()
                    .map(|signal| signal.rule_id.clone())
                    .collect(),
            )),
            "scan_incomplete" => Some(FilterValue::Bool(self.scan_incomplete)),
            "detected_at" => Some(FilterValue::Timestamp(self.detected_at)),
            _ => None,
        }
    }
}

impl KeysetItem for ArtifactEntry {
    fn item_id(&self) -> &str {
        &self.id
    }

    fn sort_key(&self, field: &str) -> SortKeyValue {
        match field {
            "name" => SortKeyValue::Text(self.name.clone()),
            "kind" => SortKeyValue::Text(
                ARTIFACT_KIND_VALUES
                    .to_wire_name(artifact_kind_to_proto(self.kind).to_i32())
                    .unwrap_or_default()
                    .to_owned(),
            ),
            "usage_count" => SortKeyValue::U64(u64::from(self.usage_count)),
            "detected_at" => SortKeyValue::TimestampNanos(self.detected_at.as_nanosecond()),
            _ => SortKeyValue::Text(self.id.clone()),
        }
    }
}
