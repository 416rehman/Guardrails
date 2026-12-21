-- SPDX-License-Identifier: Apache-2.0
-- SPDX-FileCopyrightText: The Guardrails ADR Authors

CREATE SEQUENCE IF NOT EXISTS grdr_job_fence;
CREATE TABLE IF NOT EXISTS grdr_job (
    organisation_id TEXT NOT NULL,
    id TEXT NOT NULL,
    kind TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    delegation_id TEXT,
    delegation_epoch BIGINT,
    state JSONB NOT NULL,
    payload_json TEXT NOT NULL,
    not_before_ms BIGINT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0,
    lease_expires_at_ms BIGINT,
    fence BIGINT,
    sequence BIGINT GENERATED ALWAYS AS IDENTITY,
    PRIMARY KEY (organisation_id, id),
    UNIQUE (organisation_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS grdr_job_claim ON grdr_job (organisation_id, kind, not_before_ms, sequence)
    WHERE state->>'state' IN ('queued', 'running');

CREATE TABLE IF NOT EXISTS grdr_job_step (
    organisation_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    step_index BIGINT NOT NULL,
    record JSONB NOT NULL,
    PRIMARY KEY (organisation_id, job_id, step_index),
    FOREIGN KEY (organisation_id, job_id) REFERENCES grdr_job (organisation_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS grdr_job_lease (
    name TEXT PRIMARY KEY,
    holder TEXT,
    fence BIGINT NOT NULL,
    expiry BIGINT NOT NULL
);

-- The scheduler enumerates organisation IDs before opening tenant-scoped transactions.
CREATE TABLE IF NOT EXISTS outbox_schedule (
    organisation_id TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS grdr_delivery_key (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    sealed_seed TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS outbox_destination (
    organisation_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    PRIMARY KEY (organisation_id, destination_id)
);
CREATE TABLE IF NOT EXISTS outbox_org_egress (
    organisation_id TEXT PRIMARY KEY,
    settings_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox_dlq (
    organisation_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    entry_json TEXT NOT NULL,
    dead_lettered_at_secs BIGINT NOT NULL,
    PRIMARY KEY (organisation_id, item_id)
);
CREATE INDEX IF NOT EXISTS outbox_dlq_expiry ON outbox_dlq (dead_lettered_at_secs);

CREATE TABLE IF NOT EXISTS outbox_delivery_stats (
    organisation_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    delivered_count BIGINT NOT NULL DEFAULT 0,
    last_delivery_at_ms BIGINT,
    last_error TEXT,
    PRIMARY KEY (organisation_id, destination_id)
);
CREATE TABLE IF NOT EXISTS outbox_suppressed_address (
    organisation_id TEXT NOT NULL,
    address TEXT NOT NULL,
    reason TEXT NOT NULL,
    suppressed_at_ms BIGINT NOT NULL,
    PRIMARY KEY (organisation_id, address)
);
CREATE TABLE IF NOT EXISTS outbox_circuit (
    organisation_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    version BIGINT NOT NULL,
    circuit JSONB NOT NULL,
    PRIMARY KEY (organisation_id, destination_id)
);
CREATE TABLE IF NOT EXISTS outbox_dedup (
    organisation_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    item_id TEXT NOT NULL,
    expires_at_ms BIGINT NOT NULL,
    PRIMARY KEY (organisation_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS outbox_dedup_expiry ON outbox_dedup (expires_at_ms);

CREATE TABLE IF NOT EXISTS outbox_stream_cursor (
    organisation_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    stream TEXT NOT NULL,
    sequence BIGINT NOT NULL,
    PRIMARY KEY (organisation_id, destination_id, stream)
);
CREATE TABLE IF NOT EXISTS outbox_record_revision (
    organisation_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    route_fingerprint TEXT NOT NULL,
    stream TEXT NOT NULL,
    record_id TEXT NOT NULL,
    revision NUMERIC NOT NULL,
    PRIMARY KEY (organisation_id, destination_id, route_fingerprint, stream, record_id)
);
CREATE TABLE IF NOT EXISTS outbox_stream_ack (
    organisation_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    stream TEXT NOT NULL,
    sequence BIGINT NOT NULL,
    PRIMARY KEY (organisation_id, destination_id, stream, sequence)
);

CREATE TABLE IF NOT EXISTS outbox_job_record (
    organisation_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    stream TEXT NOT NULL,
    record_id TEXT NOT NULL,
    revision NUMERIC NOT NULL,
    PRIMARY KEY (organisation_id, job_id, stream, record_id),
    FOREIGN KEY (organisation_id, job_id) REFERENCES grdr_job (organisation_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS outbox_record_order ON outbox_job_record
    (organisation_id, destination_id, stream, record_id, revision);
CREATE TABLE IF NOT EXISTS outbox_job_stream (
    organisation_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    stream TEXT NOT NULL,
    sequence BIGINT NOT NULL,
    PRIMARY KEY (organisation_id, job_id, stream)
);
CREATE INDEX IF NOT EXISTS outbox_stream_pending ON outbox_job_stream
    (organisation_id, destination_id, stream, sequence);

DO $rls$
DECLARE relation_name text;
BEGIN
    FOREACH relation_name IN ARRAY ARRAY[
        'grdr_job', 'grdr_job_step', 'outbox_destination', 'outbox_org_egress', 'outbox_dlq',
        'outbox_delivery_stats', 'outbox_suppressed_address', 'outbox_circuit', 'outbox_dedup', 'outbox_stream_cursor', 'outbox_record_revision',
        'outbox_stream_ack', 'outbox_job_record', 'outbox_job_stream'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', relation_name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', relation_name);
        EXECUTE format('DROP POLICY IF EXISTS tenant_write ON %I', relation_name);
        EXECUTE format($policy$
            CREATE POLICY tenant_write ON %I
            USING (organisation_id = NULLIF(current_setting('app.org_id', true), ''))
            WITH CHECK (organisation_id = NULLIF(current_setting('app.org_id', true), ''))
        $policy$, relation_name);
    END LOOP;
END $rls$;

-- Default privileges granted for runtime tables must never permit key or fence tampering.
DO $outbox_acl$
DECLARE
    acl record;
    grantee_sql text;
BEGIN
    FOR acl IN
        SELECT DISTINCT grants.grantee, grants.privilege_type
        FROM pg_class AS tbl CROSS JOIN LATERAL aclexplode(tbl.relacl) AS grants
        WHERE tbl.relnamespace = to_regnamespace(current_schema())
          AND tbl.relname = 'grdr_delivery_key'
          AND tbl.relkind = 'r'
          AND grants.grantee <> tbl.relowner
          AND grants.privilege_type NOT IN ('SELECT', 'INSERT')
    LOOP
        grantee_sql := CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
                            ELSE quote_ident(pg_get_userbyid(acl.grantee)) END;
        EXECUTE format('REVOKE %s ON TABLE grdr_delivery_key FROM %s', acl.privilege_type, grantee_sql);
    END LOOP;
    FOR acl IN
        SELECT DISTINCT grants.grantee, grants.privilege_type
        FROM pg_class AS seq CROSS JOIN LATERAL aclexplode(seq.relacl) AS grants
        WHERE seq.relnamespace = to_regnamespace(current_schema())
          AND seq.relname = 'grdr_job_fence'
          AND seq.relkind = 'S'
          AND grants.grantee <> seq.relowner
          AND grants.privilege_type NOT IN ('USAGE', 'SELECT')
    LOOP
        grantee_sql := CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
                            ELSE quote_ident(pg_get_userbyid(acl.grantee)) END;
        EXECUTE format('REVOKE %s ON SEQUENCE grdr_job_fence FROM %s', acl.privilege_type, grantee_sql);
    END LOOP;
END $outbox_acl$;
