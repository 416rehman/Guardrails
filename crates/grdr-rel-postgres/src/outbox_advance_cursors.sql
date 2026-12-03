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
), neighbours AS (
    SELECT organisation_id, destination_id, stream, sequence, lead(sequence) OVER (
        PARTITION BY organisation_id, destination_id, stream ORDER BY sequence
    ) AS next_sequence
    FROM outbox_stream_ack WHERE organisation_id = $1 AND ($2::text IS NULL OR destination_id = $2)
), obsolete AS (
    SELECT n.organisation_id, n.destination_id, n.stream, n.sequence FROM neighbours n
    WHERE n.next_sequence IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM outbox_job_stream pending
        WHERE pending.organisation_id = n.organisation_id
          AND pending.destination_id = n.destination_id AND pending.stream = n.stream
          AND pending.sequence > n.sequence AND pending.sequence <= n.next_sequence
    )
    UNION ALL
    SELECT a.organisation_id, a.destination_id, a.stream, a.sequence FROM outbox_stream_ack a
    JOIN advanced c USING (organisation_id, destination_id, stream)
    WHERE a.sequence <= c.sequence
)
DELETE FROM outbox_stream_ack a USING obsolete o
WHERE a.organisation_id = o.organisation_id AND a.destination_id = o.destination_id
  AND a.stream = o.stream AND a.sequence = o.sequence
