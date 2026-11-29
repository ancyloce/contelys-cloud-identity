-- name: LockRegistrationRequests :exec
-- Takes the lock of one address's requests until the transaction ends, so that the requests for one
-- address are counted one at a time. Identity's advisory locks of two keys name their kind with the
-- first: 1 is a registration's address. Locks of one key, which goose and the shared service library
-- take, never meet them.
SELECT pg_advisory_xact_lock(1, hashtext(encode(@digest::bytea, 'hex')));

-- name: CountRegistrationRequests :one
SELECT count(*) FROM registration_request
WHERE digest = @digest AND recorded_at >= @since;

-- name: RecordRegistrationRequest :exec
INSERT INTO registration_request (digest, recorded_at) VALUES (@digest, @recorded_at);

-- name: DeleteRegistrationRequestsBefore :exec
-- Removes the requests that the limit no longer counts (design section 08).
DELETE FROM registration_request WHERE recorded_at < @cutoff;
