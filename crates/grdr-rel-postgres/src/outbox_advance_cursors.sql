-- SPDX-License-Identifier: Apache-2.0
-- SPDX-FileCopyrightText: The Guardrails ADR Authors

WITH ready AS (
    SELECT a.organisation_id, a.destination_id, a.stream, max(a.sequence) AS sequence
    FROM outbox_stream_ack a
    WHERE a.organisation_id = $1 AND ($2::text IS NULL OR a.destination_id = $2)
      AND NOT EXISTS (
          SELECT 1 FROM outbox_job_stream pending
          WHERE pending.organisation_id = a.organisation_id
            AND pending.destination_id = a.destination_id AND pending.stream = a.stream
            AND pending.sequence <= a.sequence
      )
    GROUP BY a.organisation_id, a.destination_id, a.stream
), advanced AS (
    INSERT INTO outbox_stream_cursor (organisation_id, destination_id, stream, sequence)
    SELECT organisation_id, destination_id, stream, sequence FROM ready
    ON CONFLICT (organisation_id, destination_id, stream) DO UPDATE
        SET sequence = GREATEST(outbox_stream_cursor.sequence, EXCLUDED.sequence)
    RETURNING organisation_id, destination_id, stream, sequence
)
DELETE FROM outbox_stream_ack a USING advanced c
WHERE a.organisation_id = c.organisation_id AND a.destination_id = c.destination_id
  AND a.stream = c.stream AND a.sequence <= c.sequence
