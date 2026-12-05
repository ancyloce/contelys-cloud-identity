-- name: ReadState :one
-- What Identity's signals report of the database (design section 12): the sessions that have not
-- ended, and the age in seconds of the oldest operation in progress, or 0 without one. Both reads use
-- the partial indexes on the sessions that have not ended and on operations in progress.
SELECT
    (SELECT count(*) FROM session WHERE ended_at IS NULL) AS sessions,
    COALESCE((SELECT EXTRACT(EPOCH FROM now() - min(started_at)) FROM operation WHERE state = @in_progress::text), 0)::float8 AS oldest_operation_seconds;

-- name: CountMissingAcknowledgements :many
-- The steps of operations in progress that still wait for the acknowledgement of a registered domain
-- service, counted for each service by its slug (design section 12).
SELECT s.target, count(*) AS missing
FROM operation_step s
JOIN operation o ON o.id = s.operation_id
WHERE o.state = @in_progress AND s.state = @pending AND s.kind = @minimum
GROUP BY s.target;
