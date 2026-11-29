-- The indexes by which sessions end (design section 04): a back-channel logout finds the sessions of
-- one of Keycloak's login sessions, and the periodic job finds the sessions past their limits. Each
-- covers only the sessions that have not ended. The periodic removal of expired sign-in attempts
-- finds them by their expiry (design section 08).

-- +goose Up
CREATE INDEX session_login_session ON session (login_session) WHERE ended_at IS NULL;
CREATE INDEX session_last_seen ON session (last_seen_at) WHERE ended_at IS NULL;
CREATE INDEX session_signed_in ON session (signed_in_at) WHERE ended_at IS NULL;
CREATE INDEX sign_in_attempt_expiry ON sign_in_attempt (expires_at);

-- +goose Down
DROP INDEX sign_in_attempt_expiry;
DROP INDEX session_signed_in;
DROP INDEX session_last_seen;
DROP INDEX session_login_session;
