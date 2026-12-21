// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::schema_migration::{MigrationPhase, MigrationStep};

pub const SQLITE_CORE_TABLES_SQL: &str = r#"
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

CREATE UNIQUE INDEX IF NOT EXISTS idx_user_profile_pseudonym
    ON user_profile (organisation_id, pseudonym_id);

CREATE TABLE IF NOT EXISTS tenant_kv (
    organisation_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    entry_key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (organisation_id, namespace, entry_key)
);

CREATE TABLE IF NOT EXISTS embedded_organisation (
    slot INTEGER PRIMARY KEY CHECK (slot = 1),
    organisation_id TEXT NOT NULL
);
"#;

pub const SQLITE_OPERATOR_KV_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS operator_kv (
    namespace TEXT NOT NULL,
    entry_key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (namespace, entry_key)
);
"#;

pub const DEVICE_LAST_SEEN_INDEX_SQL: &str = r#"
CREATE INDEX IF NOT EXISTS idx_device_last_seen
    ON device (organisation_id, last_seen DESC, device_id ASC);
"#;

pub const SQLITE_TOKEN_USE_LEDGER_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS token_use_ledger (
    organisation_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_at_secs INTEGER NOT NULL,
    PRIMARY KEY (organisation_id, kind, jti)
);

CREATE INDEX IF NOT EXISTS idx_token_use_ledger_expiry
    ON token_use_ledger (expires_at_secs);
"#;

pub const STEP_CORE_TABLES: MigrationStep = MigrationStep {
    version: 1,
    name: "0001_expand_organisation_scoped_tables",
    phase: MigrationPhase::Expand,
    release: "0.1.0",
    requires: 0,
};

pub const STEP_ENTITY_SEARCH: MigrationStep = MigrationStep {
    version: 2,
    name: "0002_expand_entity_search",
    phase: MigrationPhase::Expand,
    release: "0.1.0",
    requires: 0,
};

pub const STEP_DEVICE_LAST_SEEN_INDEX: MigrationStep = MigrationStep {
    version: 3,
    name: "0003_expand_device_last_seen_index",
    phase: MigrationPhase::Expand,
    release: "0.1.0",
    requires: 0,
};

pub const STEP_JOBS_AND_OUTBOX: MigrationStep = MigrationStep {
    version: 4,
    name: "0004_expand_organisation_scoped_jobs_and_outbox",
    phase: MigrationPhase::Expand,
    release: "0.1.0",
    requires: 0,
};

pub const STEP_OPERATOR_KV: MigrationStep = MigrationStep {
    version: 5,
    name: "0005_expand_operator_kv",
    phase: MigrationPhase::Expand,
    release: "0.1.0",
    requires: 0,
};

pub const STEP_TOKEN_USE_LEDGER: MigrationStep = MigrationStep {
    version: 6,
    name: "0006_expand_token_use_ledger",
    phase: MigrationPhase::Expand,
    release: "0.1.0",
    requires: 0,
};

/// Seals `operator_kv` behind the operator realm (`D-70`). Row-level security is a PostgreSQL
/// feature; embedded SQLite records the step without a statement.
///
/// Not N-compatible: a binary built before this step does not declare the realm, so once it is
/// applied such a replica can no longer read or write `operator_kv`. Upgrade every replica before
/// or with it; a mixed rolling update (`D-58`) across this step is unsupported.
pub const STEP_OPERATOR_KV_REALM: MigrationStep = MigrationStep {
    version: 7,
    name: "0007_expand_operator_kv_realm",
    phase: MigrationPhase::Expand,
    release: "0.1.0",
    requires: 0,
};

/// Gives `operator_kv` to its own database role (`D-70`): only `grdr_operator` keeps access, and
/// every other role loses its grants. Roles are a PostgreSQL feature; embedded SQLite records the
/// step without a statement.
///
/// Not N-compatible: a binary built before this step reaches `operator_kv` with the runtime role,
/// which this step stops, so upgrade every replica before or with it.
pub const STEP_OPERATOR_KV_ROLE: MigrationStep = MigrationStep {
    version: 8,
    name: "0008_expand_operator_kv_role",
    phase: MigrationPhase::Expand,
    release: "0.1.0",
    requires: 0,
};

/// The SQLite form of steps that only change PostgreSQL.
pub const SQLITE_NO_OP_SQL: &str = "SELECT 1; -- PostgreSQL-only step";

pub const SQLITE_JUDGE_VERDICT_CACHE_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS judge_verdict_cache (
    organisation_id TEXT NOT NULL,
    purpose TEXT NOT NULL,
    content_digest TEXT NOT NULL CHECK (length(content_digest) = 64),
    prompt_pack_version TEXT NOT NULL,
    model_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'resolved')),
    verdict TEXT CHECK (verdict IS NULL OR verdict IN ('benign', 'suspicious', 'malicious')),
    could_not_look_cause TEXT CHECK (could_not_look_cause IS NULL),
    reason_code TEXT NOT NULL,
    started_at_ms INTEGER NOT NULL,
    recorded_at_ms INTEGER,
    last_used_at_ms INTEGER NOT NULL,
    CHECK (
        (status = 'pending' AND verdict IS NULL AND recorded_at_ms IS NULL)
        OR (status = 'resolved' AND verdict IS NOT NULL AND recorded_at_ms IS NOT NULL)
    ),
    PRIMARY KEY (organisation_id, purpose, content_digest, prompt_pack_version, model_id)
);

CREATE INDEX IF NOT EXISTS idx_judge_verdict_cache_lru
    ON judge_verdict_cache (organisation_id, status, last_used_at_ms DESC);
"#;

/// Adds the tenant-scoped digest-keyed judge verdict cache (`docs/design/19`, `#958`).
pub const STEP_JUDGE_VERDICT_CACHE: MigrationStep = MigrationStep {
    version: 9,
    name: "0009_expand_judge_verdict_cache",
    phase: MigrationPhase::Expand,
    release: "0.1.0",
    requires: 0,
};

pub const RELATIONAL_SCHEMA_STEPS: &[MigrationStep] = &[
    STEP_CORE_TABLES,
    STEP_ENTITY_SEARCH,
    STEP_DEVICE_LAST_SEEN_INDEX,
    STEP_JOBS_AND_OUTBOX,
    STEP_OPERATOR_KV,
    STEP_TOKEN_USE_LEDGER,
    STEP_OPERATOR_KV_REALM,
    STEP_OPERATOR_KV_ROLE,
    STEP_JUDGE_VERDICT_CACHE,
];
