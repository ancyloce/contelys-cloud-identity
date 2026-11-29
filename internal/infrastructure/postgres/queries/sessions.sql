-- name: InsertSession :exec
INSERT INTO session (digest, id, principal_id, login_session, signed_in_at, last_seen_at)
VALUES (@digest, @id, @principal_id, @login_session, @signed_in_at, @signed_in_at);

-- name: FindSession :one
-- The session of a cookie's digest that has not ended, with what admission needs of its principal:
-- one read by the primary key on every request (Identity ADR 0004).
SELECT s.id, s.principal_id, s.login_session, s.signed_in_at, s.last_seen_at,
       p.state, p.authority_version, p.limit_key
FROM session s
JOIN principal p ON p.id = s.principal_id
WHERE s.digest = @digest AND s.ended_at IS NULL;

-- name: RecordSeen :exec
-- Records the time a session was last seen. A session is due a new record when its last one is at or
-- before due, five minutes before now, so admission writes at most once in five minutes, also when
-- requests arrive together.
UPDATE session SET last_seen_at = @now
WHERE digest = @digest AND ended_at IS NULL AND last_seen_at <= @due;

-- name: EndSession :many
-- Ends the session that id names, unless it has ended already.
UPDATE session SET ended_at = @now, end_cause = @cause
WHERE id = @id AND ended_at IS NULL
RETURNING id, principal_id, login_session, signed_in_at, last_seen_at;

-- name: EndLoginSession :many
-- Ends every session with one of Keycloak's login-session identifiers that has not ended already.
UPDATE session SET ended_at = @now, end_cause = @cause
WHERE login_session = @login_session AND ended_at IS NULL
RETURNING id, principal_id, login_session, signed_in_at, last_seen_at;

-- name: EndOverdueSessions :many
-- Ends up to row_limit sessions whose last request is at or before last_seen_cutoff, or whose sign-in
-- is at or before signed_in_cutoff: those past their idle limit or their absolute limit. A session
-- that another transaction is ending is skipped, and ends there.
UPDATE session SET ended_at = @now, end_cause = @cause
WHERE digest IN (
    SELECT o.digest FROM session o
    WHERE o.ended_at IS NULL AND (o.last_seen_at <= @last_seen_cutoff OR o.signed_in_at <= @signed_in_cutoff)
    LIMIT @row_limit
    FOR UPDATE SKIP LOCKED
)
RETURNING id, principal_id, login_session, signed_in_at, last_seen_at;
