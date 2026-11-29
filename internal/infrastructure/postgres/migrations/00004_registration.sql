-- The registration requests (design section 08): the digest of each request's address and its time,
-- kept for one hour, for the limit of design section 03 alone. The table holds no address; the job
-- that creates the account holds it in River's tables.

-- +goose Up
CREATE TABLE registration_request (
    digest      bytea       NOT NULL,
    recorded_at timestamptz NOT NULL
);

CREATE INDEX registration_request_digest ON registration_request (digest, recorded_at);
CREATE INDEX registration_request_recorded ON registration_request (recorded_at);

-- +goose Down
DROP TABLE registration_request;
