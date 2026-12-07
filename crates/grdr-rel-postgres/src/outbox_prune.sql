-- SPDX-License-Identifier: Apache-2.0
-- SPDX-FileCopyrightText: The Guardrails ADR Authors

WITH expired AS (
    DELETE FROM outbox_dlq WHERE organisation_id = $1
      AND dead_lettered_at_secs <= floor(extract(epoch FROM clock_timestamp()))::bigint - $2::bigint
    RETURNING organisation_id, item_id
), removed_streams AS (
    DELETE FROM outbox_job_stream s USING expired e
    WHERE s.organisation_id = e.organisation_id AND s.job_id = e.item_id
)
DELETE FROM outbox_dedup WHERE organisation_id = $1
  AND expires_at_ms <= floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint
