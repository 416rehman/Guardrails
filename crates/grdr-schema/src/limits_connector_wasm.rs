// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const CONNECTOR_WASM_SECTION: &str = "server.connector_wasm";

macro_rules! connector_limits {
    ($($field:ident: $ty:ty => $read:ident),+ $(,)?) => {
        pub(crate) const CONNECTOR_WASM_KEYS: &[&str] = &[$(stringify!($field)),+];

        /// Per-connector Wasm resource and invocation budgets.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        pub struct WasmComponentLimits {
            $(pub $field: $ty,)+
        }

        impl WasmComponentLimits {
            /// An instance may use the shipped ceilings or narrow them.
            pub fn within(&self, ceiling: &Self) -> bool {
                $(self.$field > 0 && self.$field <= ceiling.$field)&&+
            }
        }

        pub(crate) fn parse(sections: &SectionMap<'_>) -> Result<WasmComponentLimits, LimitsError> {
            Ok(WasmComponentLimits {
                $($field: $read(sections, CONNECTOR_WASM_SECTION, stringify!($field))?,)+
            })
        }

        pub(crate) fn validate(limits: &WasmComponentLimits) -> Result<(), LimitsError> {
            $(if limits.$field == 0 {
                return Err(LimitsError::InvalidBound {
                    key: format!("{CONNECTOR_WASM_SECTION}.{}", stringify!($field)),
                    reason: "must be positive".to_owned(),
                });
            })+
            Ok(())
        }

    };
}

connector_limits! {
    max_memory_bytes: usize => req_usize,
    max_fuel: u64 => req_u64,
    max_wall_time_ms: u64 => req_u64,
    max_send_calls: u32 => req_u32,
    max_emitted_records: usize => req_usize,
    max_kv_bytes: usize => req_usize,
    max_component_bytes: usize => req_usize,
    max_payload_bytes: usize => req_usize,
    max_core_instances: usize => req_usize,
    max_table_elements: usize => req_usize,
    abort_threshold: u32 => req_u32,
}
