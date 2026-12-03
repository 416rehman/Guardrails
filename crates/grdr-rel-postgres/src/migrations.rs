// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationPhase {
    Expand,
    Backfill,
    Contract,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresMigration {
    pub version: u32,
    pub name: &'static str,
    pub phase: MigrationPhase,
    pub sql: &'static str,
}

pub const POSTGRES_MIGRATIONS: &[PostgresMigration] = &[
    PostgresMigration {
        version: 1,
        name: "0001_expand_core_tables_and_rls",
        phase: MigrationPhase::Expand,
        sql: r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    phase TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS delegation_snapshot (
    snapshot_id TEXT NOT NULL,
    organisation_id TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, organisation_id)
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
    organisation_id = NULLIF(current_setting('app.org_id', true), '')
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
    organisation_id = NULLIF(current_setting('app.org_id', true), '')
);
DROP POLICY IF EXISTS device_tenant_update_rls ON device;
CREATE POLICY device_tenant_update_rls ON device FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('app.org_id', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('app.org_id', true), ''));
DROP POLICY IF EXISTS device_tenant_delete_rls ON device;
CREATE POLICY device_tenant_delete_rls ON device FOR DELETE
    USING (organisation_id = NULLIF(current_setting('app.org_id', true), ''));

ALTER TABLE session_summary ENABLE ROW LEVEL SECURITY;
ALTER TABLE session_summary FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS session_summary_tenant_select_rls ON session_summary;
CREATE POLICY session_summary_tenant_select_rls ON session_summary FOR SELECT USING (
    organisation_id = NULLIF(current_setting('app.org_id', true), '')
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
    organisation_id = NULLIF(current_setting('app.org_id', true), '')
);
DROP POLICY IF EXISTS session_summary_tenant_update_rls ON session_summary;
CREATE POLICY session_summary_tenant_update_rls ON session_summary FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('app.org_id', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('app.org_id', true), ''));
DROP POLICY IF EXISTS session_summary_tenant_delete_rls ON session_summary;
CREATE POLICY session_summary_tenant_delete_rls ON session_summary FOR DELETE
    USING (organisation_id = NULLIF(current_setting('app.org_id', true), ''));

ALTER TABLE finding ENABLE ROW LEVEL SECURITY;
ALTER TABLE finding FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS finding_tenant_select_rls ON finding;
CREATE POLICY finding_tenant_select_rls ON finding FOR SELECT USING (
    organisation_id = NULLIF(current_setting('app.org_id', true), '')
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
    organisation_id = NULLIF(current_setting('app.org_id', true), '')
);
DROP POLICY IF EXISTS finding_tenant_update_rls ON finding;
CREATE POLICY finding_tenant_update_rls ON finding FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('app.org_id', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('app.org_id', true), ''));
DROP POLICY IF EXISTS finding_tenant_delete_rls ON finding;
CREATE POLICY finding_tenant_delete_rls ON finding FOR DELETE
    USING (organisation_id = NULLIF(current_setting('app.org_id', true), ''));

ALTER TABLE policy_pack ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_pack FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS policy_pack_tenant_select_rls ON policy_pack;
CREATE POLICY policy_pack_tenant_select_rls ON policy_pack FOR SELECT USING (
    organisation_id = NULLIF(current_setting('app.org_id', true), '')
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
    organisation_id = NULLIF(current_setting('app.org_id', true), '')
);
DROP POLICY IF EXISTS policy_pack_tenant_update_rls ON policy_pack;
CREATE POLICY policy_pack_tenant_update_rls ON policy_pack FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('app.org_id', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('app.org_id', true), ''));
DROP POLICY IF EXISTS policy_pack_tenant_delete_rls ON policy_pack;
CREATE POLICY policy_pack_tenant_delete_rls ON policy_pack FOR DELETE
    USING (organisation_id = NULLIF(current_setting('app.org_id', true), ''));

ALTER TABLE user_profile ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_profile FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS user_profile_tenant_select_rls ON user_profile;
CREATE POLICY user_profile_tenant_select_rls ON user_profile FOR SELECT USING (
    organisation_id = NULLIF(current_setting('app.org_id', true), '')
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
    organisation_id = NULLIF(current_setting('app.org_id', true), '')
);
DROP POLICY IF EXISTS user_profile_tenant_update_rls ON user_profile;
CREATE POLICY user_profile_tenant_update_rls ON user_profile FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('app.org_id', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('app.org_id', true), ''));
DROP POLICY IF EXISTS user_profile_tenant_delete_rls ON user_profile;
CREATE POLICY user_profile_tenant_delete_rls ON user_profile FOR DELETE
    USING (organisation_id = NULLIF(current_setting('app.org_id', true), ''));

ALTER TABLE tenant_kv ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_kv FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_kv_tenant_select_rls ON tenant_kv;
CREATE POLICY tenant_kv_tenant_select_rls ON tenant_kv FOR SELECT USING (
    organisation_id = NULLIF(current_setting('app.org_id', true), '')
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
    organisation_id = NULLIF(current_setting('app.org_id', true), '')
);
DROP POLICY IF EXISTS tenant_kv_tenant_update_rls ON tenant_kv;
CREATE POLICY tenant_kv_tenant_update_rls ON tenant_kv FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('app.org_id', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('app.org_id', true), ''));
DROP POLICY IF EXISTS tenant_kv_tenant_delete_rls ON tenant_kv;
CREATE POLICY tenant_kv_tenant_delete_rls ON tenant_kv FOR DELETE
    USING (organisation_id = NULLIF(current_setting('app.org_id', true), ''));
"#,
    },
    PostgresMigration {
        version: 2,
        name: "0002_expand_entity_search_index",
        phase: MigrationPhase::Expand,
        sql: r#"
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
    organisation_id = NULLIF(current_setting('app.org_id', true), '')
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
    organisation_id = NULLIF(current_setting('app.org_id', true), '')
);
DROP POLICY IF EXISTS entity_search_tenant_update_rls ON entity_search_index;
CREATE POLICY entity_search_tenant_update_rls ON entity_search_index FOR UPDATE
    USING (organisation_id = NULLIF(current_setting('app.org_id', true), ''))
    WITH CHECK (organisation_id = NULLIF(current_setting('app.org_id', true), ''));
DROP POLICY IF EXISTS entity_search_tenant_delete_rls ON entity_search_index;
CREATE POLICY entity_search_tenant_delete_rls ON entity_search_index FOR DELETE
    USING (organisation_id = NULLIF(current_setting('app.org_id', true), ''));
"#,
    },
    PostgresMigration {
        version: 3,
        name: "0003_contract_active_device_index",
        phase: MigrationPhase::Contract,
        sql: r#"
CREATE INDEX IF NOT EXISTS idx_device_last_seen
    ON device (organisation_id, last_seen DESC, device_id ASC);
"#,
    },
    PostgresMigration {
        version: 4,
        name: "0004_bind_single_organisation_and_add_directory",
        phase: MigrationPhase::Expand,
        sql: r#"
CREATE TABLE organisation (
    organisation_id TEXT PRIMARY KEY,
    initial INTEGER UNIQUE CHECK (initial = 1),
    record TEXT NOT NULL
);

ALTER TABLE delegation_snapshot ENABLE ROW LEVEL SECURITY;
ALTER TABLE delegation_snapshot FORCE ROW LEVEL SECURITY;
ALTER TABLE delegation_snapshot DROP CONSTRAINT delegation_snapshot_pkey;
ALTER TABLE delegation_snapshot ADD PRIMARY KEY (organisation_id, snapshot_id);
CREATE POLICY delegation_snapshot_read_scope ON delegation_snapshot FOR SELECT USING (
    snapshot_id = NULLIF(current_setting('grdr.orgset', true), '')
    AND organisation_id = ANY(string_to_array(COALESCE(current_setting('grdr.orgs', true), ''), ','))
);

DO $policies$
DECLARE
    relation TEXT;
    prefix TEXT;
    single_org CONSTANT TEXT := 'organisation_id = NULLIF(current_setting(''grdr.org'', true), '''')';
    set_member CONSTANT TEXT := 'organisation_id = ANY(string_to_array(COALESCE(current_setting(''grdr.orgs'', true), ''''), '',''))
        AND organisation_id IN (SELECT organisation_id FROM delegation_snapshot
            WHERE snapshot_id = NULLIF(current_setting(''grdr.orgset'', true), ''''))';
BEGIN
    FOREACH relation IN ARRAY ARRAY['device', 'session_summary', 'finding', 'policy_pack',
        'user_profile', 'tenant_kv', 'entity_search_index'] LOOP
        prefix := CASE WHEN relation = 'entity_search_index' THEN 'entity_search' ELSE relation END;
        EXECUTE format('ALTER POLICY %I ON %I USING (%s OR (%s))',
            prefix || '_tenant_select_rls', relation, single_org, set_member);
        EXECUTE format('ALTER POLICY %I ON %I WITH CHECK (%s)',
            prefix || '_tenant_insert_rls', relation, single_org);
        EXECUTE format('ALTER POLICY %I ON %I USING (%s) WITH CHECK (%s)',
            prefix || '_tenant_update_rls', relation, single_org, single_org);
        EXECUTE format('ALTER POLICY %I ON %I USING (%s)',
            prefix || '_tenant_delete_rls', relation, single_org);
    END LOOP;
END;
$policies$;
"#,
    },
];

pub(crate) const OFFLINE_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    phase TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS device (
    organisation_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    os TEXT NOT NULL,
    arch TEXT NOT NULL,
    online INTEGER NOT NULL,
    last_seen TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (organisation_id, device_id)
);

CREATE TABLE IF NOT EXISTS session_summary (
    organisation_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    user_id TEXT,
    started_at TEXT NOT NULL,
    last_activity TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (organisation_id, session_id)
);

CREATE TABLE IF NOT EXISTS finding (
    organisation_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    lifecycle TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (organisation_id, finding_id)
);

CREATE TABLE IF NOT EXISTS policy_pack (
    organisation_id TEXT NOT NULL,
    pack_id TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    channel TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (organisation_id, pack_id)
);

CREATE TABLE IF NOT EXISTS user_profile (
    organisation_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    email TEXT NOT NULL,
    department TEXT NOT NULL,
    pseudonym_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (organisation_id, user_id)
);

CREATE TABLE IF NOT EXISTS tenant_kv (
    organisation_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    entry_key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (organisation_id, namespace, entry_key)
);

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
