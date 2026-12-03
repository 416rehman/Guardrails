-- SPDX-License-Identifier: Apache-2.0
-- SPDX-FileCopyrightText: The Guardrails ADR Authors

WITH archive AS (
    SELECT item_id FROM outbox_dlq WHERE organisation_id = $1 AND item_id = $12::text
      AND entry_json::jsonb->>'destination_id' = $9 FOR UPDATE
), existing AS (
    SELECT id FROM grdr_job WHERE organisation_id = $1 AND idempotency_key = $4
    UNION ALL
    SELECT item_id FROM outbox_dedup WHERE organisation_id = $1 AND idempotency_key = $4
      AND expires_at_ms > floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint
), input_records AS (
    SELECT stream, record_id, min(revision) AS revision FROM
        jsonb_to_recordset($11::jsonb) AS r(stream text, record_id text, revision numeric)
    GROUP BY stream, record_id
), inserted AS (
    INSERT INTO grdr_job (organisation_id, id, kind, idempotency_key, delegation_id,
        delegation_epoch, payload_json, not_before_ms, state)
    SELECT $1, $2, $3, $4, $5, $6::bigint, $7,
        COALESCE(NULLIF($8::bigint, 0), floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint),
        '{"state":"queued"}'
    WHERE NOT EXISTS (SELECT 1 FROM existing)
      AND ($12::text IS NULL OR EXISTS (SELECT 1 FROM archive))
      AND (SELECT count(*) FROM grdr_job WHERE organisation_id = $1 AND kind = $3 AND state->>'state' IN ('queued', 'running')) < $10::bigint
    RETURNING id, sequence
), scheduled AS (
    INSERT INTO outbox_schedule SELECT $1 FROM inserted
    ON CONFLICT (organisation_id) DO NOTHING
), indexed AS (
    INSERT INTO outbox_job_record (organisation_id, job_id, destination_id, stream, record_id, revision)
    SELECT $1, i.id, $9, r.stream, r.record_id, r.revision FROM inserted i CROSS JOIN input_records r
), streams AS (
    INSERT INTO outbox_job_stream (organisation_id, job_id, destination_id, stream, sequence)
    SELECT DISTINCT $1, i.id, $9, r.stream, COALESCE(old.sequence, i.sequence)
    FROM inserted i CROSS JOIN input_records r
    LEFT JOIN outbox_job_stream old ON old.organisation_id = $1 AND old.job_id = $12 AND old.stream = r.stream
), retired AS (
    DELETE FROM outbox_dlq WHERE organisation_id = $1 AND item_id = $12 AND EXISTS (SELECT 1 FROM inserted)
    RETURNING item_id
), removed_streams AS (
    DELETE FROM outbox_job_stream WHERE organisation_id = $1 AND job_id IN (SELECT item_id FROM retired)
)
SELECT id, 'new' FROM inserted
UNION ALL SELECT id, 'known' FROM existing
UNION ALL SELECT NULL, 'missing' WHERE $12::text IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM archive) AND NOT EXISTS (SELECT 1 FROM existing)
LIMIT 1
