// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_ports::{
    DEVICE_LAST_SEEN_INDEX_SQL, DialectMigration, SQLITE_CORE_TABLES_SQL,
    SQLITE_JUDGE_VERDICT_CACHE_SQL, SQLITE_NO_OP_SQL, SQLITE_OPERATOR_KV_SQL,
    SQLITE_TOKEN_USE_LEDGER_SQL, STEP_CORE_TABLES, STEP_DEVICE_LAST_SEEN_INDEX, STEP_ENTITY_SEARCH,
    STEP_JOBS_AND_OUTBOX, STEP_JUDGE_VERDICT_CACHE, STEP_OPERATOR_KV, STEP_OPERATOR_KV_REALM,
    STEP_OPERATOR_KV_ROLE, STEP_TOKEN_USE_LEDGER,
};

const CORE_TABLES_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS organisation (
    organisation_id TEXT PRIMARY KEY,
    initial INTEGER UNIQUE CHECK (initial = 1),
    created_by TEXT,
    request_id TEXT,
    record TEXT NOT NULL
);

ALTER TABLE organisation ADD COLUMN IF NOT EXISTS created_by TEXT;
ALTER TABLE organisation ADD COLUMN IF NOT EXISTS request_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_organisation_create_request
    ON organisation (created_by, request_id)
    WHERE request_id IS NOT NULL AND request_id <> '';

DO $org_acl$
DECLARE
    acl record;
    grantee_sql text;
BEGIN
    FOR acl IN
        SELECT DISTINCT grants.grantee, grants.privilege_type
        FROM pg_class AS tbl CROSS JOIN LATERAL aclexplode(tbl.relacl) AS grants
        WHERE tbl.relnamespace = to_regnamespace(current_schema())
          AND tbl.relname = 'organisation'
          AND tbl.relkind = 'r'
          AND grants.grantee <> tbl.relowner
    LOOP
        grantee_sql := CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
                            ELSE quote_ident(pg_get_userbyid(acl.grantee)) END;
        EXECUTE format('REVOKE %s ON TABLE organisation FROM %s', acl.privilege_type, grantee_sql);
    END LOOP;
END $org_acl$;

CREATE TABLE IF NOT EXISTS delegation_snapshot (
    organisation_id TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    PRIMARY KEY (organisation_id, snapshot_id)
);

ALTER TABLE delegation_snapshot ENABLE ROW LEVEL SECURITY;
ALTER TABLE delegation_snapshot FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS delegation_snapshot_read_scope ON delegation_snapshot;
CREATE POLICY delegation_snapshot_read_scope ON delegation_snapshot FOR SELECT USING (
    snapshot_id = NULLIF(current_setting('grdr.orgset', true), '')
    AND organisation_id = ANY(string_to_array(COALESCE(current_setting('grdr.orgs', true), ''), ','))
);
DROP POLICY IF EXISTS delegation_snapshot_delete_scope ON delegation_snapshot;
CREATE POLICY delegation_snapshot_delete_scope ON delegation_snapshot FOR DELETE USING (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
);

CREATE TABLE IF NOT EXISTS device (
    organisation_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    os TEXT NOT NULL,
    arch TEXT NOT NULL,
    online BOOLEAN NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    payload_json JSONB NOT NULL,
    PRIMARY KEY (organisation_id, device_id)
);

CREATE TABLE IF NOT EXISTS session_summary (
    organisation_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    user_id TEXT,
    started_at TIMESTAMPTZ NOT NULL,
    last_activity TIMESTAMPTZ NOT NULL,
    payload_json JSONB NOT NULL,
    PRIMARY KEY (organisation_id, session_id)
);

CREATE TABLE IF NOT EXISTS finding (
    organisation_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    lifecycle TEXT NOT NULL,
    detected_at TIMESTAMPTZ NOT NULL,
    payload_json JSONB NOT NULL,
    PRIMARY KEY (organisation_id, finding_id)
);

CREATE TABLE IF NOT EXISTS policy_pack (
    organisation_id TEXT NOT NULL,
    pack_id TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    channel TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    PRIMARY KEY (organisation_id, pack_id)
);

CREATE TABLE IF NOT EXISTS user_profile (
    organisation_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    email TEXT NOT NULL,
    department TEXT NOT NULL,
    pseudonym_id TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    PRIMARY KEY (organisation_id, user_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_user_profile_pseudonym
    ON user_profile (organisation_id, pseudonym_id);

CREATE TABLE IF NOT EXISTS tenant_kv (
    organisation_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    entry_key TEXT NOT NULL,
    value_json JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (organisation_id, namespace, entry_key)
);

ALTER TABLE device ENABLE ROW LEVEL SECURITY;
ALTER TABLE device FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS device_tenant_select_rls ON device;
CREATE POLICY device_tenant_select_rls ON device FOR SELECT USING (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
    OR (
        organisation_id = ANY(string_to_array(COALESCE(current_setting('grdr.orgs', true), ''), ','))
        AND organisation_id IN (
            SELECT organisation_id FROM delegation_snapshot
            WHERE snapshot_id = NULLIF(current_setting('grdr.orgset', true), '')
        )
    )
);
DROP POLICY IF EXISTS device_tenant_insert_rls ON device;
CREATE POLICY device_tenant_insert_rls ON device FOR INSERT WITH CHECK (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
);
DROP POLICY IF EXISTS device_tenant_update_rls ON device;
CREATE POLICY device_tenant_update_rls ON device FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('grdr.org', true), ''));
DROP POLICY IF EXISTS device_tenant_delete_rls ON device;
CREATE POLICY device_tenant_delete_rls ON device FOR DELETE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''));

ALTER TABLE session_summary ENABLE ROW LEVEL SECURITY;
ALTER TABLE session_summary FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS session_summary_tenant_select_rls ON session_summary;
CREATE POLICY session_summary_tenant_select_rls ON session_summary FOR SELECT USING (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
    OR (
        organisation_id = ANY(string_to_array(COALESCE(current_setting('grdr.orgs', true), ''), ','))
        AND organisation_id IN (
            SELECT organisation_id FROM delegation_snapshot
            WHERE snapshot_id = NULLIF(current_setting('grdr.orgset', true), '')
        )
    )
);
DROP POLICY IF EXISTS session_summary_tenant_insert_rls ON session_summary;
CREATE POLICY session_summary_tenant_insert_rls ON session_summary FOR INSERT WITH CHECK (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
);
DROP POLICY IF EXISTS session_summary_tenant_update_rls ON session_summary;
CREATE POLICY session_summary_tenant_update_rls ON session_summary FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('grdr.org', true), ''));
DROP POLICY IF EXISTS session_summary_tenant_delete_rls ON session_summary;
CREATE POLICY session_summary_tenant_delete_rls ON session_summary FOR DELETE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''));

ALTER TABLE finding ENABLE ROW LEVEL SECURITY;
ALTER TABLE finding FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS finding_tenant_select_rls ON finding;
CREATE POLICY finding_tenant_select_rls ON finding FOR SELECT USING (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
    OR (
        organisation_id = ANY(string_to_array(COALESCE(current_setting('grdr.orgs', true), ''), ','))
        AND organisation_id IN (
            SELECT organisation_id FROM delegation_snapshot
            WHERE snapshot_id = NULLIF(current_setting('grdr.orgset', true), '')
        )
    )
);
DROP POLICY IF EXISTS finding_tenant_insert_rls ON finding;
CREATE POLICY finding_tenant_insert_rls ON finding FOR INSERT WITH CHECK (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
);
DROP POLICY IF EXISTS finding_tenant_update_rls ON finding;
CREATE POLICY finding_tenant_update_rls ON finding FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('grdr.org', true), ''));
DROP POLICY IF EXISTS finding_tenant_delete_rls ON finding;
CREATE POLICY finding_tenant_delete_rls ON finding FOR DELETE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''));

ALTER TABLE policy_pack ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_pack FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS policy_pack_tenant_select_rls ON policy_pack;
CREATE POLICY policy_pack_tenant_select_rls ON policy_pack FOR SELECT USING (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
    OR (
        organisation_id = ANY(string_to_array(COALESCE(current_setting('grdr.orgs', true), ''), ','))
        AND organisation_id IN (
            SELECT organisation_id FROM delegation_snapshot
            WHERE snapshot_id = NULLIF(current_setting('grdr.orgset', true), '')
        )
    )
);
DROP POLICY IF EXISTS policy_pack_tenant_insert_rls ON policy_pack;
CREATE POLICY policy_pack_tenant_insert_rls ON policy_pack FOR INSERT WITH CHECK (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
);
DROP POLICY IF EXISTS policy_pack_tenant_update_rls ON policy_pack;
CREATE POLICY policy_pack_tenant_update_rls ON policy_pack FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('grdr.org', true), ''));
DROP POLICY IF EXISTS policy_pack_tenant_delete_rls ON policy_pack;
CREATE POLICY policy_pack_tenant_delete_rls ON policy_pack FOR DELETE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''));

ALTER TABLE user_profile ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_profile FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS user_profile_tenant_select_rls ON user_profile;
CREATE POLICY user_profile_tenant_select_rls ON user_profile FOR SELECT USING (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
    OR (
        organisation_id = ANY(string_to_array(COALESCE(current_setting('grdr.orgs', true), ''), ','))
        AND organisation_id IN (
            SELECT organisation_id FROM delegation_snapshot
            WHERE snapshot_id = NULLIF(current_setting('grdr.orgset', true), '')
        )
    )
);
DROP POLICY IF EXISTS user_profile_tenant_insert_rls ON user_profile;
CREATE POLICY user_profile_tenant_insert_rls ON user_profile FOR INSERT WITH CHECK (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
);
DROP POLICY IF EXISTS user_profile_tenant_update_rls ON user_profile;
CREATE POLICY user_profile_tenant_update_rls ON user_profile FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('grdr.org', true), ''));
DROP POLICY IF EXISTS user_profile_tenant_delete_rls ON user_profile;
CREATE POLICY user_profile_tenant_delete_rls ON user_profile FOR DELETE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''));

ALTER TABLE tenant_kv ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_kv FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_kv_tenant_select_rls ON tenant_kv;
CREATE POLICY tenant_kv_tenant_select_rls ON tenant_kv FOR SELECT USING (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
    OR (
        organisation_id = ANY(string_to_array(COALESCE(current_setting('grdr.orgs', true), ''), ','))
        AND organisation_id IN (
            SELECT organisation_id FROM delegation_snapshot
            WHERE snapshot_id = NULLIF(current_setting('grdr.orgset', true), '')
        )
    )
);
DROP POLICY IF EXISTS tenant_kv_tenant_insert_rls ON tenant_kv;
CREATE POLICY tenant_kv_tenant_insert_rls ON tenant_kv FOR INSERT WITH CHECK (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
);
DROP POLICY IF EXISTS tenant_kv_tenant_update_rls ON tenant_kv;
CREATE POLICY tenant_kv_tenant_update_rls ON tenant_kv FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('grdr.org', true), ''));
DROP POLICY IF EXISTS tenant_kv_tenant_delete_rls ON tenant_kv;
CREATE POLICY tenant_kv_tenant_delete_rls ON tenant_kv FOR DELETE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''));
"#;

const ENTITY_SEARCH_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS entity_search_index (
    organisation_id TEXT NOT NULL,
    entity_kind TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    parent_key TEXT NOT NULL,
    title TEXT NOT NULL,
    subtitle TEXT NOT NULL,
    PRIMARY KEY (organisation_id, entity_kind, entity_id)
);

CREATE INDEX IF NOT EXISTS idx_entity_search_title
    ON entity_search_index (organisation_id, title);

ALTER TABLE entity_search_index ENABLE ROW LEVEL SECURITY;
ALTER TABLE entity_search_index FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS entity_search_tenant_select_rls ON entity_search_index;
CREATE POLICY entity_search_tenant_select_rls ON entity_search_index FOR SELECT USING (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
    OR (
        organisation_id = ANY(string_to_array(COALESCE(current_setting('grdr.orgs', true), ''), ','))
        AND organisation_id IN (
            SELECT organisation_id FROM delegation_snapshot
            WHERE snapshot_id = NULLIF(current_setting('grdr.orgset', true), '')
        )
    )
);
DROP POLICY IF EXISTS entity_search_tenant_insert_rls ON entity_search_index;
CREATE POLICY entity_search_tenant_insert_rls ON entity_search_index FOR INSERT WITH CHECK (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
);
DROP POLICY IF EXISTS entity_search_tenant_update_rls ON entity_search_index;
CREATE POLICY entity_search_tenant_update_rls ON entity_search_index FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('grdr.org', true), ''));
DROP POLICY IF EXISTS entity_search_tenant_delete_rls ON entity_search_index;
CREATE POLICY entity_search_tenant_delete_rls ON entity_search_index FOR DELETE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''));
"#;

const OFFLINE_JOBS_AND_OUTBOX_SQL: &str =
    "SELECT 1; -- Jobs and outbox live in outbox-jobs.sqlite3 for embedded installs";

const TOKEN_USE_LEDGER_PG_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS token_use_ledger (
    organisation_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_at_secs BIGINT NOT NULL,
    PRIMARY KEY (organisation_id, kind, jti)
);

CREATE INDEX IF NOT EXISTS idx_token_use_ledger_expiry
    ON token_use_ledger (expires_at_secs);

CREATE TABLE IF NOT EXISTS token_use_schedule (
    organisation_id TEXT PRIMARY KEY
);

ALTER TABLE token_use_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE token_use_ledger FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS token_use_ledger_tenant_select_rls ON token_use_ledger;
CREATE POLICY token_use_ledger_tenant_select_rls ON token_use_ledger FOR SELECT USING (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
);
DROP POLICY IF EXISTS token_use_ledger_tenant_insert_rls ON token_use_ledger;
CREATE POLICY token_use_ledger_tenant_insert_rls ON token_use_ledger FOR INSERT WITH CHECK (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
);
DROP POLICY IF EXISTS token_use_ledger_tenant_update_rls ON token_use_ledger;
CREATE POLICY token_use_ledger_tenant_update_rls ON token_use_ledger FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('grdr.org', true), ''));
DROP POLICY IF EXISTS token_use_ledger_tenant_delete_rls ON token_use_ledger;
CREATE POLICY token_use_ledger_tenant_delete_rls ON token_use_ledger FOR DELETE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''));
"#;

const OFFLINE_ENTITY_SEARCH_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS entity_search_index (
    organisation_id TEXT NOT NULL,
    entity_kind TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    parent_key TEXT NOT NULL,
    title TEXT NOT NULL,
    subtitle TEXT NOT NULL,
    PRIMARY KEY (organisation_id, entity_kind, entity_id)
);
"#;

const OPERATOR_KV_POSTGRES_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS operator_kv (
    namespace TEXT NOT NULL,
    entry_key TEXT NOT NULL,
    value_json JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (namespace, entry_key)
);

DO $operator_kv_acl$
DECLARE
    acl record;
    grantee_sql text;
BEGIN
    FOR acl IN
        SELECT DISTINCT grants.grantee, grants.privilege_type
        FROM pg_class AS tbl CROSS JOIN LATERAL aclexplode(tbl.relacl) AS grants
        WHERE tbl.relnamespace = to_regnamespace(current_schema())
          AND tbl.relname = 'operator_kv'
          AND tbl.relkind = 'r'
          AND grants.grantee <> tbl.relowner
    LOOP
        grantee_sql := CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
                            ELSE quote_ident(pg_get_userbyid(acl.grantee)) END;
        EXECUTE format('REVOKE %s ON TABLE operator_kv FROM %s', acl.privilege_type, grantee_sql);
    END LOOP;
END $operator_kv_acl$;
"#;

/// Only a transaction that declared the operator realm (`SET LOCAL grdr.realm = 'operator'`)
/// sees or changes a row, so a tenant query, which sets only its organisation, reads nothing.
/// Defence in depth: the boundary is the `grdr_operator` role, the only one granted
/// `operator_kv` (`OPERATOR_KV_ROLE_POSTGRES_SQL`).
const OPERATOR_KV_REALM_POSTGRES_SQL: &str = r#"
ALTER TABLE operator_kv ENABLE ROW LEVEL SECURITY;
ALTER TABLE operator_kv FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS operator_kv_realm_rls ON operator_kv;
CREATE POLICY operator_kv_realm_rls ON operator_kv FOR ALL
    USING (current_setting('grdr.realm', true) = 'operator')
    WITH CHECK (current_setting('grdr.realm', true) = 'operator');
"#;

/// Only `grdr_operator` keeps access to `operator_kv` and `organisation`, so a tenant statement,
/// even one that declares the realm, fails with `permission denied`. The role is created without a
/// login when it does not exist; the deployment gives it a credential. Every other grant, table or
/// column, including ones `ALTER DEFAULT PRIVILEGES` added at creation, is revoked.
const OPERATOR_KV_ROLE_POSTGRES_SQL: &str = r#"
DO $role$
DECLARE
    schema_name text := current_schema();
    target_name text;
    target_sql text;
    target regclass;
    grantee_oid oid;
    grantee_sql text;
BEGIN
    IF schema_name IS NULL THEN
        RAISE EXCEPTION 'no current schema selected when granting operator tables to grdr_operator';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'grdr_operator') THEN
        CREATE ROLE grdr_operator NOLOGIN;
    END IF;
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO grdr_operator', schema_name);
    FOREACH target_name IN ARRAY ARRAY['operator_kv', 'organisation']
    LOOP
        target_sql := format('%I.%I', schema_name, target_name);
        target := to_regclass(target_sql);
        IF target IS NULL THEN
            RAISE EXCEPTION '% not found in current schema %', target_name, schema_name;
        END IF;
        FOR grantee_oid IN
            SELECT grants.grantee
            FROM pg_class AS tbl CROSS JOIN LATERAL aclexplode(tbl.relacl) AS grants
            WHERE tbl.oid = target AND grants.grantee <> tbl.relowner
            UNION
            SELECT grants.grantee
            FROM pg_attribute AS col CROSS JOIN LATERAL aclexplode(col.attacl) AS grants
            WHERE col.attrelid = target
        LOOP
            grantee_sql := CASE WHEN grantee_oid = 0 THEN 'PUBLIC'
                                ELSE quote_ident(pg_get_userbyid(grantee_oid)) END;
            EXECUTE format('REVOKE ALL ON TABLE %s FROM %s', target_sql, grantee_sql);
        END LOOP;
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE %s TO grdr_operator', target_sql);
    END LOOP;
END
$role$;
"#;

const JUDGE_VERDICT_CACHE_PG_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS judge_verdict_cache (
    organisation_id TEXT NOT NULL,
    purpose TEXT NOT NULL,
    content_digest TEXT NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    prompt_pack_version TEXT NOT NULL,
    model_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'resolved')),
    verdict TEXT CHECK (verdict IS NULL OR verdict IN ('benign', 'suspicious', 'malicious')),
    could_not_look_cause TEXT CHECK (could_not_look_cause IS NULL),
    reason_code TEXT NOT NULL,
    started_at_ms BIGINT NOT NULL,
    recorded_at_ms BIGINT,
    last_used_at_ms BIGINT NOT NULL,
    CHECK (
        (status = 'pending' AND verdict IS NULL AND recorded_at_ms IS NULL)
        OR (status = 'resolved' AND verdict IS NOT NULL AND recorded_at_ms IS NOT NULL)
    ),
    PRIMARY KEY (organisation_id, purpose, content_digest, prompt_pack_version, model_id)
);

CREATE INDEX IF NOT EXISTS idx_judge_verdict_cache_lru
    ON judge_verdict_cache (organisation_id, status, last_used_at_ms DESC);

ALTER TABLE judge_verdict_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE judge_verdict_cache FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS judge_verdict_cache_select_rls ON judge_verdict_cache;
CREATE POLICY judge_verdict_cache_select_rls ON judge_verdict_cache FOR SELECT USING (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
);
DROP POLICY IF EXISTS judge_verdict_cache_insert_rls ON judge_verdict_cache;
CREATE POLICY judge_verdict_cache_insert_rls ON judge_verdict_cache FOR INSERT WITH CHECK (
    organisation_id = NULLIF(current_setting('grdr.org', true), '')
);
DROP POLICY IF EXISTS judge_verdict_cache_update_rls ON judge_verdict_cache;
CREATE POLICY judge_verdict_cache_update_rls ON judge_verdict_cache FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('grdr.org', true), ''));
DROP POLICY IF EXISTS judge_verdict_cache_delete_rls ON judge_verdict_cache;
CREATE POLICY judge_verdict_cache_delete_rls ON judge_verdict_cache FOR DELETE
    USING (organisation_id = NULLIF(current_setting('grdr.org', true), ''));
"#;

pub const POSTGRES_MIGRATIONS: &[DialectMigration] = &[
    DialectMigration {
        step: &STEP_CORE_TABLES,
        sql: CORE_TABLES_SQL,
    },
    DialectMigration {
        step: &STEP_ENTITY_SEARCH,
        sql: ENTITY_SEARCH_SQL,
    },
    DialectMigration {
        step: &STEP_DEVICE_LAST_SEEN_INDEX,
        sql: DEVICE_LAST_SEEN_INDEX_SQL,
    },
    DialectMigration {
        step: &STEP_JOBS_AND_OUTBOX,
        sql: include_str!("outbox.sql"),
    },
    DialectMigration {
        step: &STEP_OPERATOR_KV,
        sql: OPERATOR_KV_POSTGRES_SQL,
    },
    DialectMigration {
        step: &STEP_TOKEN_USE_LEDGER,
        sql: TOKEN_USE_LEDGER_PG_SQL,
    },
    DialectMigration {
        step: &STEP_OPERATOR_KV_REALM,
        sql: OPERATOR_KV_REALM_POSTGRES_SQL,
    },
    DialectMigration {
        step: &STEP_OPERATOR_KV_ROLE,
        sql: OPERATOR_KV_ROLE_POSTGRES_SQL,
    },
    DialectMigration {
        step: &STEP_JUDGE_VERDICT_CACHE,
        sql: JUDGE_VERDICT_CACHE_PG_SQL,
    },
];

pub(crate) const OFFLINE_MIGRATIONS: &[DialectMigration] = &[
    DialectMigration {
        step: &STEP_CORE_TABLES,
        sql: SQLITE_CORE_TABLES_SQL,
    },
    DialectMigration {
        step: &STEP_ENTITY_SEARCH,
        sql: OFFLINE_ENTITY_SEARCH_SQL,
    },
    DialectMigration {
        step: &STEP_DEVICE_LAST_SEEN_INDEX,
        sql: DEVICE_LAST_SEEN_INDEX_SQL,
    },
    DialectMigration {
        step: &STEP_JOBS_AND_OUTBOX,
        sql: OFFLINE_JOBS_AND_OUTBOX_SQL,
    },
    DialectMigration {
        step: &STEP_OPERATOR_KV,
        sql: SQLITE_OPERATOR_KV_SQL,
    },
    DialectMigration {
        step: &STEP_TOKEN_USE_LEDGER,
        sql: SQLITE_TOKEN_USE_LEDGER_SQL,
    },
    DialectMigration {
        step: &STEP_OPERATOR_KV_REALM,
        sql: SQLITE_NO_OP_SQL,
    },
    DialectMigration {
        step: &STEP_OPERATOR_KV_ROLE,
        sql: SQLITE_NO_OP_SQL,
    },
    DialectMigration {
        step: &STEP_JUDGE_VERDICT_CACHE,
        sql: SQLITE_JUDGE_VERDICT_CACHE_SQL,
    },
];
