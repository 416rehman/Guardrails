// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The per-tenant change feed: an ordered, bounded log of what changed, read by cursor.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::connect_error::ApiError;
use crate::store::kv::Expect;

use super::webhooks::WebhookStore;

const NS_FEED: &str = "rest.change_feed";
const NS_FEED_SEQ: &str = "rest.change_feed_seq";
const FEED_KEY_WIDTH: usize = 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeFeedEntry {
    pub seq: u64,
    pub id: String,
    pub topic: String,
    pub tenant_id: String,
    pub timestamp: String,
    pub payload: Value,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ChangeFeedQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

impl WebhookStore {
    pub async fn append_change_event(
        &self,
        tenant_id: &str,
        topic: &str,
        payload: Value,
    ) -> Result<(), ApiError> {
        let _gate = self.kv.lock().await;
        let seq = self
            .kv
            .update::<u64, _>(NS_FEED_SEQ, tenant_id, |current| current.saturating_add(1))?;
        let entry = ChangeFeedEntry {
            seq,
            id: format!("chg_evt_{seq}"),
            topic: topic.to_owned(),
            tenant_id: tenant_id.to_owned(),
            timestamp: Timestamp::now().to_string(),
            payload,
        };
        self.kv
            .put(NS_FEED, &feed_key(tenant_id, seq), Expect::Absent, &entry)?;
        let cap = self.limits.server.rest.change_feed_entries;
        let retained = u64::try_from(cap).unwrap_or(u64::MAX);
        if seq > retained {
            self.kv
                .delete(NS_FEED, &feed_key(tenant_id, seq.saturating_sub(retained)))?;
        }
        Ok(())
    }

    pub async fn read_change_feed(
        &self,
        tenant_id: &str,
        after_seq: u64,
        limit: Option<usize>,
    ) -> Result<(Vec<ChangeFeedEntry>, String), ApiError> {
        let rest = &self.limits.server.rest;
        let cap = limit
            .unwrap_or(rest.change_feed_page_default)
            .clamp(1, rest.change_feed_page_max);
        let rows = self
            .kv
            .list::<ChangeFeedEntry>(NS_FEED, &format!("{tenant_id}/"))?;
        let mut entries: Vec<ChangeFeedEntry> = rows.into_iter().map(|(_, v)| v.value).collect();
        entries.sort_by_key(|e| e.seq);
        let items: Vec<ChangeFeedEntry> = entries
            .into_iter()
            .filter(|e| e.seq > after_seq)
            .take(cap)
            .collect();
        let next_cursor = items
            .last()
            .map_or_else(|| after_seq.to_string(), |e| e.seq.to_string());
        Ok((items, next_cursor))
    }
}

fn feed_key(tenant_id: &str, seq: u64) -> String {
    format!("{tenant_id}/{seq:0width$}", width = FEED_KEY_WIDTH)
}
