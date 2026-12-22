// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `ListOperatorAudit`: the operator plane's own audit ledger (`D-70`), verified before it is
//! served. A ledger that fails verification is reported as an error, never served as if sound.
//! A page reads only the entries around its cursor.

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use grdr_crypto::AeadKey;
use jiff::Timestamp;

use buffa_types::google::protobuf::Timestamp as ProtoTimestamp;
use grdr_proto::operator::{
    ListOperatorAuditRequest, ListOperatorAuditResponse, OperatorAuditEntry,
};

use crate::aip::filter::{FilterFieldSpec, FilterFieldType, FilterRecord, FilterValue};
use crate::aip::pagination::{
    CursorDir, KeysetItem, OrderSpec, PageBounds, PageContext, PaginationError, SortKeyValue,
    paginate_keyset, peek_cursor,
};
use crate::rpc::run_rpc_ctx;
use crate::store::{AppState, AuditHistory, OperatorAuditRecord};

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
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
}

pub async fn list_operator_audit(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        METHOD,
        state,
        request,
        |state, auth, req: ListOperatorAuditRequest| async move {
            let history = state.operator_audit_history().await?;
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
                hwm: history.first().map_or(0, |e| e.seq),
                now: Timestamp::now(),
            };
            let window = page_window(&history, &ctx, &state.page_key)?;
            let mut page = paginate_keyset(
                window,
                &ctx,
                &state.page_key,
                FILTERS,
                &["seq"],
                NEWEST_FIRST,
            )?;
            page.page_info.total_size_estimate = u64::try_from(history.len()).unwrap_or(u64::MAX);
            Ok((
                ListOperatorAuditResponse {
                    entries: page.items.iter().map(entry_to_proto).collect(),
                    page_info: Some(page.page_info).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

/// The entries one page can draw from: the page and one more on the side it moves towards, so
/// `paginate_keyset` still sees whether another page follows. The history is newest first with
/// no gaps in sequence numbers, so the cursor's position is found without a scan.
fn page_window(
    history: &AuditHistory,
    ctx: &PageContext<'_>,
    page_key: &AeadKey,
) -> Result<Vec<OperatorAuditRecord>, PaginationError> {
    let span = ctx.page_bounds.effective(ctx.page_size).saturating_add(1);
    let (start, end) = match peek_cursor(ctx, page_key, &["seq"], NEWEST_FIRST)? {
        None => (0, span),
        Some((CursorDir::Next, SortKeyValue::U64(seq))) => {
            let start = history.position_of(seq).saturating_add(1);
            (start, start.saturating_add(span))
        }
        Some((CursorDir::Prev, SortKeyValue::U64(seq))) => {
            let end = history.position_of(seq).min(history.len());
            (end.saturating_sub(span), end)
        }
        Some(_) => return Err(PaginationError::PageTokenInvalid),
    };
    Ok(history.slice(start, end.saturating_sub(start)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aip::pagination::PagedSlice;
    use crate::store::StorageBackend;

    fn page(
        state: &AppState,
        history: &AuditHistory,
        token: &str,
    ) -> PagedSlice<OperatorAuditRecord> {
        page_with_size(state, history, token, 5)
    }

    fn page_with_size(
        state: &AppState,
        history: &AuditHistory,
        token: &str,
        page_size: u32,
    ) -> PagedSlice<OperatorAuditRecord> {
        let ctx = PageContext {
            tenant: "operator-realm",
            principal: "op-admin",
            method: METHOD,
            page_size,
            page_bounds: PageBounds::from_limits(&state.limits.server.rest),
            page_token: token,
            filter: "",
            filter_limits: &state.limits.filter,
            order_by: "",
            binding: "",
            hwm: history.first().map_or(0, |e| e.seq),
            now: Timestamp::now(),
        };
        let window = page_window(history, &ctx, &state.page_key).unwrap();
        paginate_keyset(
            window,
            &ctx,
            &state.page_key,
            FILTERS,
            &["seq"],
            NEWEST_FIRST,
        )
        .unwrap()
    }

    fn seqs(page: &PagedSlice<OperatorAuditRecord>) -> Vec<u64> {
        page.items.iter().map(|e| e.seq).collect()
    }

    #[tokio::test]
    async fn pages_read_only_their_window_and_walk_the_history_both_ways() {
        let state = AppState::init(StorageBackend::Memory, false).unwrap();
        for i in 0..23 {
            state
                .record_operator_audit("op-admin", "operator.test", &format!("event {i}"), "t")
                .await
                .unwrap();
        }
        let history = state.operator_audit_history().await.unwrap();
        let all: Vec<u64> = history.iter().map(|e| e.seq).collect();

        let mut pages = vec![page(&state, &history, "")];
        while let Some(last) = pages.last()
            && !last.page_info.next_page_token.is_empty()
        {
            let token = last.page_info.next_page_token.clone();
            pages.push(page(&state, &history, &token));
        }
        let walked: Vec<u64> = pages.iter().flat_map(seqs).collect();
        assert_eq!(walked, all, "every entry once, newest first");
        assert!(pages.iter().all(|p| p.items.len() <= 5));

        let second = &pages[1];
        let back = page(&state, &history, &second.page_info.prev_page_token);
        assert_eq!(seqs(&back), seqs(pages.first().unwrap()));
        assert!(
            back.page_info.prev_page_token.is_empty(),
            "the first page has no previous"
        );
    }

    #[tokio::test]
    async fn paging_backward_across_pruned_anchor_keeps_newest_retained_entries() {
        let state = AppState::init(StorageBackend::Memory, false).unwrap();
        for i in 0..25 {
            state
                .record_operator_audit("op-admin", "operator.test", &format!("event {i}"), "t")
                .await
                .unwrap();
        }
        let full = state.operator_audit_history().await.unwrap();
        let all_records: Vec<OperatorAuditRecord> = full.iter().cloned().collect();
        let prefix_22 = AuditHistory::from_entries(
            all_records
                .iter()
                .filter(|r| r.seq <= 22)
                .cloned()
                .collect(),
        );
        let p1 = page_with_size(&state, &prefix_22, "", 7);
        assert_eq!(seqs(&p1), vec![22, 21, 20, 19, 18, 17, 16]);
        let p2 = page_with_size(&state, &prefix_22, &p1.page_info.next_page_token, 5);
        assert_eq!(seqs(&p2), vec![15, 14, 13, 12, 11]);

        let pruned_to_19 = AuditHistory::from_entries(
            all_records
                .iter()
                .filter(|r| (19..=22).contains(&r.seq))
                .cloned()
                .collect(),
        );
        let back = page_with_size(&state, &pruned_to_19, &p2.page_info.prev_page_token, 5);
        assert_eq!(seqs(&back), vec![22, 21, 20, 19]);
        assert!(back.page_info.prev_page_token.is_empty());
        assert!(back.page_info.has_more);

        let pruned_seven = AuditHistory::from_entries(
            all_records
                .iter()
                .filter(|r| (19..=25).contains(&r.seq))
                .cloned()
                .collect(),
        );
        let back1 = page_with_size(&state, &pruned_seven, &p2.page_info.prev_page_token, 5);
        assert_eq!(seqs(&back1), vec![23, 22, 21, 20, 19]);
        assert!(!back1.page_info.prev_page_token.is_empty());
        let back2 = page_with_size(&state, &pruned_seven, &back1.page_info.prev_page_token, 5);
        assert_eq!(seqs(&back2), vec![25, 24]);
        assert!(back2.page_info.prev_page_token.is_empty());
    }
}
