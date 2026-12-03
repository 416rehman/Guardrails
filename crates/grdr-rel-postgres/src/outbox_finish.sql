-- SPDX-License-Identifier: Apache-2.0
-- SPDX-FileCopyrightText: The Guardrails ADR Authors

WITH finished AS (
    DELETE FROM grdr_job
    WHERE organisation_id = $1 AND id = $2 AND fence = $3::bigint
      AND kind = $10
      AND lease_expires_at_ms > floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint
    RETURNING organisation_id, id, idempotency_key,
        floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS settled_at_ms
), receipt AS (
    INSERT INTO outbox_dedup (organisation_id, idempotency_key, item_id, expires_at_ms)
    SELECT organisation_id, idempotency_key, id, settled_at_ms + $5::bigint FROM finished
    ON CONFLICT (organisation_id, idempotency_key) DO UPDATE
        SET expires_at_ms = EXCLUDED.expires_at_ms, item_id = EXCLUDED.item_id
), archived AS (
    INSERT INTO outbox_dlq (organisation_id, item_id, entry_json, dead_lettered_at_secs)
    SELECT organisation_id, id, $6, settled_at_ms / 1000 FROM finished WHERE $6::text IS NOT NULL
    ON CONFLICT (organisation_id, item_id) DO UPDATE SET entry_json = EXCLUDED.entry_json,
        dead_lettered_at_secs = EXCLUDED.dead_lettered_at_secs
), revised AS (
    INSERT INTO outbox_record_revision (organisation_id, destination_id, route_fingerprint, stream, record_id, revision)
    SELECT $1, $4, $9, r.stream, r.record_id, r.revision FROM finished
        CROSS JOIN jsonb_to_recordset($7::jsonb) AS r(stream text, record_id text, revision numeric)
    WHERE $11::text = 'delivered'
    ON CONFLICT (organisation_id, destination_id, route_fingerprint, stream, record_id) DO UPDATE
        SET revision = GREATEST(outbox_record_revision.revision, EXCLUDED.revision)
), removed_streams AS (
    DELETE FROM outbox_job_stream s USING finished f
    WHERE s.organisation_id = f.organisation_id AND s.job_id = f.id AND $6::text IS NULL
    RETURNING s.stream, s.sequence
), acked AS (
    INSERT INTO outbox_stream_ack (organisation_id, destination_id, stream, sequence)
    SELECT $1, $4, stream, sequence FROM removed_streams WHERE $11::text IN ('delivered', 'superseded')
    ON CONFLICT DO NOTHING
), stats AS (
    INSERT INTO outbox_delivery_stats (organisation_id, destination_id, delivered_count, last_delivery_at_ms, last_error)
    SELECT organisation_id, $4, CASE WHEN $11::text = 'delivered' THEN 1 ELSE 0 END,
        CASE WHEN $11::text = 'delivered' THEN settled_at_ms END, $8 FROM finished
    WHERE $11::text <> 'superseded'
    ON CONFLICT (organisation_id, destination_id) DO UPDATE SET
        delivered_count = outbox_delivery_stats.delivered_count + EXCLUDED.delivered_count,
        last_delivery_at_ms = GREATEST(outbox_delivery_stats.last_delivery_at_ms, EXCLUDED.last_delivery_at_ms),
        last_error = EXCLUDED.last_error
)
SELECT id FROM finished
