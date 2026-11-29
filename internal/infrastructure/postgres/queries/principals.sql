-- name: FindPrincipalBySubject :one
SELECT p.id, p.state, p.authority_version, p.revision, p.name, p.address, p.limit_key
FROM subject_link l
JOIN principal p ON p.id = l.principal_id
WHERE l.issuer = @issuer AND l.subject = @subject;

-- name: InsertPrincipal :exec
INSERT INTO principal (id, state, authority_version, revision, name, address, limit_key)
VALUES (@id, @state, @authority_version, @revision, @name, @address, @limit_key);

-- name: InsertSubjectLink :execrows
-- A link that exists already is left alone, so that the second of two sign-ins of one subject finds
-- the first one's principal.
INSERT INTO subject_link (issuer, subject, principal_id)
VALUES (@issuer, @subject, @principal_id)
ON CONFLICT (issuer, subject) DO NOTHING;

-- name: RefreshPrincipal :one
-- The name and the address are copies of Keycloak's, refreshed at each sign-in (design section 08).
UPDATE principal SET name = @name, address = @address
WHERE id = @id
RETURNING id, state, authority_version, revision, name, address, limit_key;

-- name: DeletePrincipal :exec
-- Removes a principal that its own transaction inserted, when another sign-in linked the subject first.
DELETE FROM principal WHERE id = @id;

-- name: RaiseRevision :one
-- Every event of the principal family raises its principal's revision (design section 08). The row's
-- lock orders the events of one principal as their transactions commit.
UPDATE principal SET revision = revision + 1
WHERE id = @id
RETURNING authority_version, revision;

-- name: FindPrincipal :one
SELECT id, state, authority_version, revision, name, address, limit_key
FROM principal
WHERE id = @id;

-- name: FindPrincipals :many
-- The principals of a lookup that exist, in no particular order (design section 08).
SELECT id, state, authority_version, revision, name, address, limit_key
FROM principal
WHERE id = ANY(@ids::text[]);
