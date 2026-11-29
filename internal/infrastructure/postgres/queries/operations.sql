-- name: LockPrincipal :one
-- The principal of an operation, locked until the transaction ends, so that its changes of state and
-- its events follow one another.
SELECT sqlc.embed(p)
FROM principal p
WHERE p.id = @id
FOR UPDATE OF p;

-- name: ErasureRecorded :one
-- Whether an erasure of the principal is recorded, which refuses an enable and a second erasure
-- (design section 07). The principal's lock keeps another operation from being recorded meanwhile.
SELECT EXISTS (SELECT 1 FROM operation WHERE principal_id = @principal_id AND kind = 'erase');

-- name: SavePrincipal :exec
-- The authority version only rises (design section 08).
UPDATE principal
SET state = @state, authority_version = GREATEST(authority_version, @authority_version), name = @name, address = @address
WHERE id = @id;

-- name: EndPrincipalSessions :many
-- Ends every session of a principal that has not ended, as a revocation does (design section 07).
UPDATE session SET ended_at = @now, end_cause = @cause
WHERE principal_id = @principal_id AND ended_at IS NULL
RETURNING id, principal_id, login_session, signed_in_at, last_seen_at;

-- name: InsertOperation :exec
INSERT INTO operation (id, kind, principal_id, operator, reason, state, started_at)
VALUES (@id, @kind, @principal_id, @operator, @reason, 'in_progress', @started_at);

-- name: InsertOperationStep :exec
INSERT INTO operation_step (operation_id, kind, target, state)
VALUES (@operation_id, @kind, @target, 'pending');

-- name: InsertAudit :exec
INSERT INTO audit (recorded_at, actor, action, principal_id, reason, operation_id)
VALUES (@recorded_at, @actor, @action, @principal_id, @reason, @operation_id);

-- name: FindOperation :one
SELECT id, kind, principal_id, operator, reason, state, started_at
FROM operation
WHERE id = @id;

-- name: LockOperation :one
-- The operation whose step finishes, locked until the transaction ends, so that the steps that finish
-- together complete it once.
SELECT id, kind, principal_id, operator, reason, state, started_at
FROM operation
WHERE id = @id
FOR UPDATE;

-- name: FindPrincipalAccount :one
-- A principal and the subject of its link from the issuer, which is its account at Keycloak, or ''
-- when its link is lost.
SELECT sqlc.embed(p),
       COALESCE((SELECT l.subject FROM subject_link l WHERE l.principal_id = p.id AND l.issuer = @issuer), '')::text AS account
FROM principal p
WHERE p.id = @id;

-- name: MarkStepDone :exec
UPDATE operation_step
SET state = 'done', done_at = @now, acknowledged = sqlc.narg('acknowledged')
WHERE operation_id = @operation_id AND kind = @kind AND target = @target AND state = 'pending';

-- name: PendingStepsOf :many
-- The pending steps of one operation, its Keycloak step first.
SELECT kind, target FROM operation_step
WHERE operation_id = @operation_id AND state = 'pending'
ORDER BY kind, target;

-- name: SucceedOperation :exec
UPDATE operation SET state = 'succeeded', succeeded_at = @now
WHERE id = @id AND state = 'in_progress';

-- name: PendingSteps :many
-- The pending steps of the operations in progress, the oldest operation first.
SELECT o.id, o.kind, o.principal_id, o.started_at, s.kind AS step_kind, s.target
FROM operation o
JOIN operation_step s ON s.operation_id = o.id
WHERE o.state = 'in_progress' AND s.state = 'pending'
ORDER BY o.started_at, o.id, s.kind, s.target;

-- name: LinkedPrincipals :many
-- The principals linked to accounts at Keycloak, the subjects of the issuer.
SELECT l.subject, sqlc.embed(p)
FROM subject_link l
JOIN principal p ON p.id = l.principal_id
WHERE l.issuer = @issuer AND l.subject = ANY(@subjects::text[]);

-- name: SetRevision :exec
-- The revision of an event that the reading of Identity's own topic applies; it never falls.
UPDATE principal SET revision = GREATEST(revision, @revision) WHERE id = @id;
