// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `ListOperatorAudit`: the operator plane's own audit ledger (`D-70`), verified before it is
//! served. A ledger that fails verification is reported as an error, never served as if sound.

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use jiff::Timestamp;

use grdr_proto::canonical::common_types::ProtoTimestamp;
use grdr_proto::canonical::operator::{
    ListOperatorAuditRequest, ListOperatorAuditResponse, OperatorAuditEntry,
};

use crate::aip::filter::{FilterFieldSpec, FilterFieldType, FilterRecord, FilterValue};
use crate::aip::pagination::{
    KeysetItem, OrderSpec, PageBounds, PageContext, SortKeyValue, paginate_keyset,
};
use crate::rpc::run_rpc_ctx;
use crate::store::{LiveAppState, OperatorAuditRecord};

const METHOD: &str = "/grdr.operator.v1alpha1.OperatorPlaneService/ListOperatorAudit";
const NEWEST_FIRST: OrderSpec = OrderSpec {
    field: "seq",
    desc: true,
};
const FILTERS: &[FilterFieldSpec] = &[
    FilterFieldSpec {
        name: "action",
        ty: FilterFieldType::Text,
    },
    FilterFieldSpec {
        name: "operator_id",
        ty: FilterFieldType::Text,
    },
];

impl FilterRecord for OperatorAuditRecord {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        match field {
            "action" => Some(FilterValue::Text(self.kind.clone())),
            "operator_id" => Some(FilterValue::Text(self.actor.clone())),
            "seq" => Some(FilterValue::U64(self.seq)),
            _ => None,
        }
    }
}

impl KeysetItem for OperatorAuditRecord {
    fn item_id(&self) -> &str {
        &self.id
    }

    fn sort_key(&self, _field: &str) -> SortKeyValue {
        SortKeyValue::U64(self.seq)
    }
}

fn entry_to_proto(record: &OperatorAuditRecord) -> OperatorAuditEntry {
    OperatorAuditEntry {
        entry_id: record.id.clone(),
        operator_id: record.actor.clone(),
        action: record.kind.clone(),
        target: record.target.clone(),
        chain_digest: record.chain_digest.clone(),
        recorded_at: Some(ProtoTimestamp {
            seconds: record.recorded_at.as_second(),
            nanos: record.recorded_at.subsec_nanosecond(),
        }),
    }
}

pub async fn list_operator_audit(
    State(live): State<LiveAppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        METHOD,
        live,
        request,
        |live, auth, req: ListOperatorAuditRequest| async move {
            let state = live.resolve().await?;
            let entries = state.operator_audit_entries()?;
            let newest_seq = entries.first().map_or(0, |e| e.seq);
            let ctx = PageContext {
                tenant: &auth.tenant_id,
                principal: &auth.principal_id,
                method: METHOD,
                page_size: req.page_size,
                page_bounds: PageBounds::from_limits(&state.limits.server.rest),
                page_token: &req.page_token,
                filter: "",
                filter_limits: &state.limits.filter,
                order_by: "",
                binding: "",
                hwm: newest_seq,
                now: Timestamp::now(),
            };
            let page = paginate_keyset(
                entries,
                &ctx,
                &state.page_key,
                FILTERS,
                &["seq"],
                NEWEST_FIRST,
            )?;
            Ok((
                ListOperatorAuditResponse {
                    entries: page.items.iter().map(entry_to_proto).collect(),
                    page_info: Some(page.page_info),
                },
                None,
            ))
        },
    )
    .await
}
