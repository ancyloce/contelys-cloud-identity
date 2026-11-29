-- The operations on a whole principal, their steps and the audit records (design sections 07 and 08):
-- a disable, an enable or an erasure that an operator command records (Identity ADR 0007), with one
-- step for the principal's account at Keycloak and one for each registered domain service that must
-- acknowledge the principal's minimum authority version (ADR 0050). An operation is in progress or
-- succeeded, and a step is pending or done. The audit record is written in the transaction of the
-- decision. A revocation ends every session of its principal, which the last index finds.

-- +goose Up
CREATE TABLE operation (
    id           text        PRIMARY KEY,
    kind         text        NOT NULL CHECK (kind IN ('disable', 'enable', 'erase')),
    principal_id text        NOT NULL REFERENCES principal (id),
    operator     text        NOT NULL,
    reason       text        NOT NULL,
    state        text        NOT NULL CHECK (state IN ('in_progress', 'succeeded')),
    started_at   timestamptz NOT NULL,
    succeeded_at timestamptz
);

CREATE INDEX operation_principal ON operation (principal_id);
CREATE INDEX operation_in_progress ON operation (started_at) WHERE state = 'in_progress';

CREATE TABLE operation_step (
    operation_id text        NOT NULL REFERENCES operation (id),
    -- keycloak, with account as its target, or minimum, with the registered domain service's slug.
    kind         text        NOT NULL CHECK (kind IN ('keycloak', 'minimum')),
    target       text        NOT NULL,
    state        text        NOT NULL CHECK (state IN ('pending', 'done')),
    done_at      timestamptz,
    -- The minimum authority version that a registered domain service acknowledged.
    acknowledged bigint,
    PRIMARY KEY (operation_id, kind, target)
);

CREATE TABLE audit (
    id           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recorded_at  timestamptz NOT NULL,
    actor        text        NOT NULL,
    action       text        NOT NULL,
    principal_id text        NOT NULL REFERENCES principal (id),
    reason       text        NOT NULL,
    operation_id text        REFERENCES operation (id)
);

CREATE INDEX session_principal ON session (principal_id) WHERE ended_at IS NULL;

-- +goose Down
DROP INDEX session_principal;
DROP TABLE audit;
DROP TABLE operation_step;
DROP TABLE operation;
