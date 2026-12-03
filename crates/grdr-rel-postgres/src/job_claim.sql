-- SPDX-License-Identifier: Apache-2.0
-- SPDX-FileCopyrightText: The Guardrails ADR Authors

WITH current_time_ms AS (
    SELECT COALESCE($4::bigint, floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint) AS tick
), candidate AS (
    SELECT j.organisation_id, j.id, tick
    FROM grdr_job j CROSS JOIN current_time_ms
    WHERE j.organisation_id = $1
      AND (cardinality($2::text[]) = 0 OR j.kind = ANY($2::text[]))
      AND starts_with(j.kind, $6::text) = $7::boolean
      AND j.not_before_ms <= tick
      AND (j.state->>'state' = 'queued' OR j.lease_expires_at_ms <= tick)
      AND NOT EXISTS (
          SELECT 1 FROM outbox_job_record mine
          JOIN outbox_job_record other USING (organisation_id, destination_id, stream, record_id)
          JOIN grdr_job prior ON prior.organisation_id = other.organisation_id AND prior.id = other.job_id
          WHERE mine.organisation_id = j.organisation_id AND mine.job_id = j.id AND other.job_id <> j.id
            AND prior.sequence < j.sequence
            AND prior.state->>'state' IN ('queued', 'running')
      )
    ORDER BY j.not_before_ms, j.sequence
    LIMIT 1 FOR UPDATE OF j SKIP LOCKED
), leased AS (
    SELECT *, nextval('grdr_job_fence') AS next_fence, tick + $5::bigint AS expiry
    FROM candidate
)
UPDATE grdr_job j
SET state = jsonb_build_object('state', 'running', 'holder', $3::text,
    'fence', l.next_fence, 'lease_expires_at_ms', l.expiry),
    fence = l.next_fence, lease_expires_at_ms = l.expiry, attempts = LEAST(j.attempts + 1, 4294967295)
FROM leased l WHERE j.organisation_id = l.organisation_id AND j.id = l.id
RETURNING to_jsonb(j)::text
