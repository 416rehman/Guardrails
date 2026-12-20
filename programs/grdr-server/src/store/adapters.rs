// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_bus_log::SqliteLogBus;
use grdr_bus_nats::NatsJetStreamBus;
use grdr_model::{CodedError, Device, Finding, PolicyPack, SessionSummary};
use grdr_ports::transport::BackendTransportPolicy;
use grdr_ports::{
    BusAppendMessage, BusLag, BusMessage, BusOffsetRange, BusPort, BusSubscription, DeviceRepo,
    FencingToken, FindingRepo, KvSnapshotRepo, OperatorKvRepo, PolicyRepo, RelationalStorePort,
    SchemaStatus, SessionSummaryRepo, SingleCtx, StoredPolicyPack, TenantCtx, TenantUserRecord,
    UserRepo,
};
use grdr_rel_postgres::{PostgresConfig, PostgresOperatorStore, PostgresRelationalStore};
use grdr_rel_sqlite::SqliteRelationalStore;

pub(crate) enum ServerRelational {
    Sqlite(std::sync::Arc<SqliteRelationalStore>),
    Postgres(std::sync::Arc<PostgresRelationalStore>),
}

/// The operator realm's records. A cluster reaches them through a connection of their own that
/// logs in as the operator database role, so the tenant pool never holds a grant on them.
pub(crate) enum ServerOperatorKv {
    Sqlite(std::sync::Arc<SqliteRelationalStore>),
    Postgres(std::sync::Arc<PostgresOperatorStore>),
}

pub(crate) enum ServerBus {
    Log(SqliteLogBus),
    Nats(NatsJetStreamBus),
}

impl ServerRelational {
    pub(crate) fn connect_postgres_store(
        dsn: &str,
        policy: BackendTransportPolicy,
        ca_pem: Option<&str>,
        token_use_timeout_ms: u32,
    ) -> Result<std::sync::Arc<PostgresRelationalStore>, CodedError> {
        let config = PostgresConfig::parse_dsn_for_policy(dsn, policy, ca_pem)?
            .with_token_use_statement_timeout_ms(token_use_timeout_ms);
        let store = PostgresRelationalStore::connect(config)?;
        store.check_runtime_schema()?;
        grdr_server_config::state_layout::refuse_unfinished_import(
            &store,
            jiff::Timestamp::now().as_millisecond(),
        )?;
        Ok(std::sync::Arc::new(store))
    }

    /// The installation's key-value rows, for records every replica reads.
    pub(crate) fn kv_repo(&self) -> &dyn KvSnapshotRepo {
        match self {
            Self::Sqlite(store) => store.as_ref(),
            Self::Postgres(store) => store.as_ref(),
        }
    }

    pub(crate) fn schema_status(&self) -> Result<SchemaStatus, CodedError> {
        match self {
            Self::Sqlite(store) => store.schema_status(),
            Self::Postgres(store) => store.schema_status(),
        }
    }

    pub(crate) fn delete_pack_if_unchanged(
        &self,
        ctx: &SingleCtx,
        stored: &StoredPolicyPack,
    ) -> Result<bool, CodedError> {
        match self {
            Self::Sqlite(store) => store.delete_pack_if_unchanged(ctx, stored),
            Self::Postgres(store) => store.delete_pack_if_unchanged(ctx, stored),
        }
    }

    pub(crate) fn list_pack_rows(
        &self,
        ctx: &TenantCtx,
    ) -> Result<Vec<StoredPolicyPack>, CodedError> {
        match self {
            Self::Sqlite(s) => s.list_pack_rows(ctx),
            Self::Postgres(p) => p.list_pack_rows(ctx),
        }
    }

    pub(crate) fn upsert_pack(&self, ctx: &SingleCtx, pack: &PolicyPack) -> Result<(), CodedError> {
        match self {
            Self::Sqlite(s) => s.upsert_pack(ctx, pack),
            Self::Postgres(p) => p.upsert_pack(ctx, pack),
        }
    }

    pub(crate) fn write_policy_audit(
        &self,
        ctx: &SingleCtx,
        packs: &[PolicyPack],
        removed_pack_ids: &[&str],
        kv_entries: &[(&str, &str, &str)],
        finding: Option<&Finding>,
    ) -> Result<(), CodedError> {
        match self {
            Self::Sqlite(store) => {
                store.write_policy_audit(ctx, packs, removed_pack_ids, kv_entries, finding)
            }
            Self::Postgres(store) => {
                store.write_policy_audit(ctx, packs, removed_pack_ids, kv_entries, finding)
            }
        }
    }

    pub(crate) fn get_device(
        &self,
        ctx: &TenantCtx,
        id: &str,
    ) -> Result<Option<Device>, CodedError> {
        match self {
            Self::Sqlite(s) => s.get_device(ctx, id),
            Self::Postgres(p) => p.get_device(ctx, id),
        }
    }

    pub(crate) fn list_devices(&self, ctx: &TenantCtx) -> Result<Vec<Device>, CodedError> {
        match self {
            Self::Sqlite(s) => s.list_devices(ctx),
            Self::Postgres(p) => p.list_devices(ctx),
        }
    }

    pub(crate) fn upsert_device(&self, ctx: &SingleCtx, dev: &Device) -> Result<(), CodedError> {
        match self {
            Self::Sqlite(s) => s.upsert_device(ctx, dev),
            Self::Postgres(p) => p.upsert_device(ctx, dev),
        }
    }

    pub(crate) fn delete_device(&self, ctx: &SingleCtx, id: &str) -> Result<(), CodedError> {
        match self {
            Self::Sqlite(s) => s.delete_device(ctx, id),
            Self::Postgres(p) => p.delete_device(ctx, id),
        }
    }

    pub(crate) fn list_findings(&self, ctx: &TenantCtx) -> Result<Vec<Finding>, CodedError> {
        match self {
            Self::Sqlite(s) => s.list_findings(ctx),
            Self::Postgres(p) => p.list_findings(ctx),
        }
    }

    pub(crate) fn upsert_finding(
        &self,
        ctx: &SingleCtx,
        finding: &Finding,
    ) -> Result<(), CodedError> {
        match self {
            Self::Sqlite(s) => s.upsert_finding(ctx, finding),
            Self::Postgres(p) => p.upsert_finding(ctx, finding),
        }
    }

    pub(crate) fn delete_finding(
        &self,
        ctx: &SingleCtx,
        finding_id: &str,
    ) -> Result<(), CodedError> {
        match self {
            Self::Sqlite(s) => s.delete_finding(ctx, finding_id),
            Self::Postgres(p) => p.delete_finding(ctx, finding_id),
        }
    }

    pub(crate) fn list_users(&self, ctx: &TenantCtx) -> Result<Vec<TenantUserRecord>, CodedError> {
        match self {
            Self::Sqlite(s) => s.list_users(ctx),
            Self::Postgres(p) => p.list_users(ctx),
        }
    }

    pub(crate) fn upsert_user(
        &self,
        ctx: &SingleCtx,
        user: &TenantUserRecord,
    ) -> Result<(), CodedError> {
        match self {
            Self::Sqlite(s) => s.upsert_user(ctx, user),
            Self::Postgres(p) => p.upsert_user(ctx, user),
        }
    }

    pub(crate) fn upsert_session_summary(
        &self,
        ctx: &SingleCtx,
        summary: &SessionSummary,
    ) -> Result<(), CodedError> {
        match self {
            Self::Sqlite(s) => s.upsert_session_summary(ctx, summary),
            Self::Postgres(p) => p.upsert_session_summary(ctx, summary),
        }
    }

    pub(crate) fn delete_session_summary(
        &self,
        ctx: &SingleCtx,
        session_id: &str,
    ) -> Result<(), CodedError> {
        match self {
            Self::Sqlite(s) => s.delete_session_summary(ctx, session_id),
            Self::Postgres(p) => p.delete_session_summary(ctx, session_id),
        }
    }

    pub(crate) fn get_kv(
        &self,
        ctx: &TenantCtx,
        namespace: &str,
        key: &str,
    ) -> Result<Option<String>, CodedError> {
        match self {
            Self::Sqlite(s) => s.get_kv(ctx, namespace, key),
            Self::Postgres(p) => p.get_kv(ctx, namespace, key),
        }
    }

    pub(crate) fn put_kv(
        &self,
        ctx: &SingleCtx,
        namespace: &str,
        key: &str,
        value_json: &str,
    ) -> Result<(), CodedError> {
        match self {
            Self::Sqlite(s) => s.put_kv(ctx, namespace, key, value_json),
            Self::Postgres(p) => p.put_kv(ctx, namespace, key, value_json),
        }
    }

    pub(crate) fn put_kv_if_unchanged(
        &self,
        ctx: &SingleCtx,
        namespace: &str,
        key: &str,
        expected: Option<&str>,
        value_json: &str,
    ) -> Result<bool, CodedError> {
        match self {
            Self::Sqlite(s) => s.put_kv_if_unchanged(ctx, namespace, key, expected, value_json),
            Self::Postgres(p) => p.put_kv_if_unchanged(ctx, namespace, key, expected, value_json),
        }
    }

    pub(crate) fn list_kv(
        &self,
        ctx: &TenantCtx,
        namespace: &str,
    ) -> Result<Vec<(String, String)>, CodedError> {
        match self {
            Self::Sqlite(s) => s.list_kv(ctx, namespace),
            Self::Postgres(p) => p.list_kv(ctx, namespace),
        }
    }

    pub(crate) fn delete_kv(
        &self,
        ctx: &SingleCtx,
        namespace: &str,
        key: &str,
    ) -> Result<(), CodedError> {
        match self {
            Self::Sqlite(s) => s.delete_kv(ctx, namespace, key),
            Self::Postgres(p) => p.delete_kv(ctx, namespace, key),
        }
    }

    pub(crate) fn trusted_clock_ms(&self) -> Result<Option<i64>, CodedError> {
        match self {
            Self::Sqlite(s) => s.trusted_clock_ms(),
            Self::Postgres(p) => p.trusted_clock_ms(),
        }
    }
}

impl ServerOperatorKv {
    pub(crate) fn connect_postgres(
        runtime: &PostgresRelationalStore,
        runtime_dsn: &str,
        operator_dsn: &str,
        policy: BackendTransportPolicy,
        ca_pem: Option<&str>,
    ) -> Result<Self, CodedError> {
        let config = PostgresOperatorStore::config_for(runtime_dsn, operator_dsn, policy, ca_pem)?;
        let operator = PostgresOperatorStore::connect(config)?;
        operator.verify_paired_with(runtime)?;
        Ok(Self::Postgres(std::sync::Arc::new(operator)))
    }

    pub(crate) fn get(&self, namespace: &str, key: &str) -> Result<Option<String>, CodedError> {
        match self {
            Self::Sqlite(s) => s.get_operator_kv(namespace, key),
            Self::Postgres(p) => p.get_operator_kv(namespace, key),
        }
    }

    pub(crate) fn put_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&str>,
        value_json: &str,
    ) -> Result<bool, CodedError> {
        match self {
            Self::Sqlite(s) => s.put_operator_kv_if_unchanged(namespace, key, expected, value_json),
            Self::Postgres(p) => {
                p.put_operator_kv_if_unchanged(namespace, key, expected, value_json)
            }
        }
    }

    pub(crate) fn list(&self, namespace: &str) -> Result<Vec<(String, String)>, CodedError> {
        match self {
            Self::Sqlite(s) => s.list_operator_kv(namespace),
            Self::Postgres(p) => p.list_operator_kv(namespace),
        }
    }

    pub(crate) fn delete(&self, namespace: &str, key: &str) -> Result<(), CodedError> {
        match self {
            Self::Sqlite(s) => s.delete_operator_kv(namespace, key),
            Self::Postgres(p) => p.delete_operator_kv(namespace, key),
        }
    }

    pub(crate) fn delete_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: &str,
    ) -> Result<bool, CodedError> {
        match self {
            Self::Sqlite(s) => s.delete_operator_kv_if_unchanged(namespace, key, expected),
            Self::Postgres(p) => p.delete_operator_kv_if_unchanged(namespace, key, expected),
        }
    }

    pub(crate) fn check_role(&self) -> Result<(), CodedError> {
        match self {
            Self::Sqlite(_) => Ok(()),
            Self::Postgres(p) => p.check_role(),
        }
    }
}

impl ServerBus {
    pub(crate) fn append(
        &self,
        ctx: &SingleCtx,
        stream: &str,
        partition: u32,
        messages: &[BusAppendMessage],
        now_ms: i64,
    ) -> Result<BusOffsetRange, CodedError> {
        match self {
            Self::Log(l) => l.append(ctx, stream, partition, messages, now_ms),
            Self::Nats(n) => n.append(ctx, stream, partition, messages, now_ms),
        }
    }

    pub(crate) fn subscribe(
        &self,
        consumer_group: &str,
        stream: &str,
        partition: u32,
        holder: &str,
        fence: FencingToken,
        expiry_ms: i64,
    ) -> Result<BusSubscription, CodedError> {
        match self {
            Self::Log(l) => {
                l.subscribe(consumer_group, stream, partition, holder, fence, expiry_ms)
            }
            Self::Nats(n) => {
                n.subscribe(consumer_group, stream, partition, holder, fence, expiry_ms)
            }
        }
    }

    pub(crate) fn fetch(
        &self,
        ctx: &TenantCtx,
        stream: &str,
        partition: u32,
        after_offset: Option<u64>,
        limit: usize,
    ) -> Result<Vec<BusMessage>, CodedError> {
        match self {
            Self::Log(l) => l.fetch(ctx, stream, partition, after_offset, limit),
            Self::Nats(n) => n.fetch(ctx, stream, partition, after_offset, limit),
        }
    }

    pub(crate) fn lag(
        &self,
        ctx: &TenantCtx,
        consumer_group: &str,
        stream: &str,
        partition: u32,
    ) -> Result<BusLag, CodedError> {
        match self {
            Self::Log(l) => l.lag(ctx, consumer_group, stream, partition),
            Self::Nats(n) => n.lag(ctx, consumer_group, stream, partition),
        }
    }

    pub(crate) fn commit(
        &self,
        consumer_group: &str,
        stream: &str,
        partition: u32,
        offset: u64,
        checkpoint: Option<&str>,
        fence: FencingToken,
    ) -> Result<(), CodedError> {
        match self {
            Self::Log(l) => l.commit(consumer_group, stream, partition, offset, checkpoint, fence),
            Self::Nats(n) => n.commit(consumer_group, stream, partition, offset, checkpoint, fence),
        }
    }
}
