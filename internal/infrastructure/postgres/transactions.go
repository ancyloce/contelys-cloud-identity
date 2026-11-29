package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/riverqueue/river"

	"github.com/ancyloce/contelys-cloud-libs-service/outbox"

	"github.com/ancyloce/contelys-cloud-identity/internal/application/registration"
	"github.com/ancyloce/contelys-cloud-identity/internal/application/signin"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/principals"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/sessions"
	"github.com/ancyloce/contelys-cloud-identity/internal/infrastructure/events"
	"github.com/ancyloce/contelys-cloud-identity/internal/infrastructure/postgres/gen"
)

// Jobs inserts Identity's jobs into River's tables, in the caller's transaction.
type Jobs = *river.Client[pgx.Tx]

// deadlockDetected is PostgreSQL's code of a transaction that it aborted to break a deadlock, and
// deadlockAttempts how often such a transaction runs at most.
const (
	deadlockDetected = "40P01"
	deadlockAttempts = 3
)

// atomically runs work in one transaction of the database, and commits it when work returns nil. A
// transaction that PostgreSQL aborts to break a deadlock has changed nothing, and the transaction that
// it waited for has gone on, so work runs again in a new transaction, at most deadlockAttempts times.
// Two of Identity's transactions can wait for each other: the ending of a session locks the session
// and then its principal, and an operation on a principal locks the principal and then its sessions
// (design section 07).
func (d *Database) atomically(ctx context.Context, work func(pgx.Tx, *gen.Queries) error) error {
	for attempt := 1; ; attempt++ {
		err := d.once(ctx, work)
		var failure *pgconn.PgError
		if attempt == deadlockAttempts || !errors.As(err, &failure) || failure.Code != deadlockDetected {
			return err
		}
	}
}

// once runs work in one transaction of the database, and commits it when work returns nil.
func (d *Database) once(ctx context.Context, work func(pgx.Tx, *gen.Queries) error) error {
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if err := work(tx, d.queries.WithTx(tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// transaction is what every use case's transaction can do: write events to the outbox and insert
// jobs, both in the transaction, so that they take effect only if it commits.
type transaction struct {
	tx      pgx.Tx
	queries *gen.Queries
	jobs    Jobs
}

// Raise raises the revision of principal for one event of the principal family.
func (t transaction) Raise(ctx context.Context, principal string) (int64, int64, error) {
	row, err := t.queries.RaiseRevision(ctx, principal)
	return row.AuthorityVersion, row.Revision, err
}

// Publish writes events to the outbox, which the relay publishes once the transaction commits.
func (t transaction) Publish(ctx context.Context, published ...principals.Event) error {
	messages := make([]outbox.Event, 0, len(published))
	for _, event := range published {
		message, err := events.Outbox(event)
		if err != nil {
			return err
		}
		messages = append(messages, message)
	}
	return outbox.Write(ctx, t.tx, messages...)
}

// schedule inserts job into River's tables, so that a job of Identity carries it out once the
// transaction commits.
func (t transaction) schedule(ctx context.Context, job river.JobArgs) error {
	_, err := t.jobs.InsertTx(ctx, t.tx, job, nil)
	return err
}

// SignIn is the store of sign-in and of the endings of a session.
type SignIn struct {
	db   *Database
	jobs Jobs
}

var _ signin.Store = SignIn{}

// SignIn returns the store of sign-in, which inserts its jobs through jobs.
func (d *Database) SignIn(jobs Jobs) SignIn { return SignIn{db: d, jobs: jobs} }

// Atomically runs work in one transaction.
func (s SignIn) Atomically(ctx context.Context, work func(signin.Tx) error) error {
	return s.db.atomically(ctx, func(tx pgx.Tx, queries *gen.Queries) error {
		return work(signInTx{transaction{tx: tx, queries: queries, jobs: s.jobs}})
	})
}

// signInTx is the store of sign-in inside one transaction.
type signInTx struct{ transaction }

// Schedule records job for a job of Identity.
func (t signInTx) Schedule(ctx context.Context, job signin.Job) error { return t.schedule(ctx, job) }

// ForSubject returns the principal of subject with its name and address refreshed from first, or
// creates first with its link to subject at the subject's first sign-in. When two first sign-ins race,
// the link's uniqueness makes the second wait for the first: the first creates the principal, and the
// second removes the principal that it inserted and finds the first one's.
func (t signInTx) ForSubject(ctx context.Context, subject principals.Subject, first principals.Principal) (principals.Principal, bool, error) {
	id, err := t.linked(ctx, subject)
	if err != nil {
		return principals.Principal{}, false, err
	}
	if id == "" {
		if err := t.queries.InsertPrincipal(ctx, gen.InsertPrincipalParams{
			ID: first.ID, State: string(first.State), AuthorityVersion: first.AuthorityVersion, Revision: first.Revision,
			Name: text(first.Name), Address: text(first.Address), LimitKey: first.LimitKey,
		}); err != nil {
			return principals.Principal{}, false, err
		}
		linked, err := t.queries.InsertSubjectLink(ctx, gen.InsertSubjectLinkParams{Issuer: subject.Issuer, Subject: subject.Subject, PrincipalID: first.ID})
		if err != nil {
			return principals.Principal{}, false, err
		}
		if linked == 1 {
			return first, true, nil
		}
		// Another sign-in of the subject linked its principal first.
		if err := t.queries.DeletePrincipal(ctx, first.ID); err != nil {
			return principals.Principal{}, false, err
		}
		if id, err = t.linked(ctx, subject); err != nil {
			return principals.Principal{}, false, err
		}
		if id == "" {
			return principals.Principal{}, false, errors.New("the subject's link vanished during the sign-in")
		}
	}
	row, err := t.queries.RefreshPrincipal(ctx, gen.RefreshPrincipalParams{ID: id, Name: text(first.Name), Address: text(first.Address)})
	if err != nil {
		return principals.Principal{}, false, err
	}
	return principal(row), false, nil
}

// linked is the identifier of the principal that subject is linked to, or "" when it has none.
func (t signInTx) linked(ctx context.Context, subject principals.Subject) (string, error) {
	row, err := t.queries.FindPrincipalBySubject(ctx, gen.FindPrincipalBySubjectParams{Issuer: subject.Issuer, Subject: subject.Subject})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return row.ID, err
}

// CreateSession records a new session under the digest of its cookie's value, which is never stored.
func (t signInTx) CreateSession(ctx context.Context, session sessions.Session, cookie string) error {
	return t.queries.InsertSession(ctx, gen.InsertSessionParams{
		Digest:       sessions.Digest(cookie),
		ID:           session.ID,
		PrincipalID:  session.Principal,
		LoginSession: session.LoginSession,
		SignedInAt:   timestamp(session.SignedInAt),
	})
}

// EndSession ends the session that id names, unless it has ended already.
func (t signInTx) EndSession(ctx context.Context, id string, now time.Time, cause sessions.EndCause) ([]sessions.Session, error) {
	rows, err := t.queries.EndSession(ctx, gen.EndSessionParams{ID: id, Now: timestamp(now), Cause: text(string(cause))})
	return ended(rows, err, func(r gen.EndSessionRow) gen.EndOverdueSessionsRow { return gen.EndOverdueSessionsRow(r) })
}

// EndLoginSession ends every session with Keycloak's login-session identifier that has not ended.
func (t signInTx) EndLoginSession(ctx context.Context, loginSession string, now time.Time, cause sessions.EndCause) ([]sessions.Session, error) {
	rows, err := t.queries.EndLoginSession(ctx, gen.EndLoginSessionParams{LoginSession: loginSession, Now: timestamp(now), Cause: text(string(cause))})
	return ended(rows, err, func(r gen.EndLoginSessionRow) gen.EndOverdueSessionsRow { return gen.EndOverdueSessionsRow(r) })
}

// EndOverdue ends up to limit sessions that have passed their idle limit or their absolute limit at
// now.
func (t signInTx) EndOverdue(ctx context.Context, now time.Time, limit int) ([]sessions.Session, error) {
	lastSeen, signedIn := sessions.OverdueCutoffs(now)
	rows, err := t.queries.EndOverdueSessions(ctx, gen.EndOverdueSessionsParams{
		Now: timestamp(now), Cause: text(string(sessions.PastItsLimit)),
		LastSeenCutoff: timestamp(lastSeen), SignedInCutoff: timestamp(signedIn), RowLimit: int32(limit),
	})
	return ended(rows, err, func(r gen.EndOverdueSessionsRow) gen.EndOverdueSessionsRow { return r })
}

// ended maps the rows of the sessions that a query ended.
func ended[R any](rows []R, err error, as func(R) gen.EndOverdueSessionsRow) ([]sessions.Session, error) {
	if err != nil {
		return nil, fmt.Errorf("end sessions: %w", err)
	}
	result := make([]sessions.Session, 0, len(rows))
	for _, r := range rows {
		row := as(r)
		result = append(result, sessions.Session{
			ID: row.ID, Principal: row.PrincipalID, LoginSession: row.LoginSession,
			SignedInAt: row.SignedInAt.Time, LastSeenAt: row.LastSeenAt.Time,
		})
	}
	return result, nil
}

// Registration is the store of registration.
type Registration struct {
	db   *Database
	jobs Jobs
}

var _ registration.Store = Registration{}

// Registration returns the store of registration, which inserts its jobs through jobs.
func (d *Database) Registration(jobs Jobs) Registration { return Registration{db: d, jobs: jobs} }

// Atomically runs work in one transaction.
func (r Registration) Atomically(ctx context.Context, work func(registration.Tx) error) error {
	return r.db.atomically(ctx, func(tx pgx.Tx, queries *gen.Queries) error {
		return work(registrationTx{transaction{tx: tx, queries: queries, jobs: r.jobs}})
	})
}

// DeleteRequestsBefore removes the registration requests recorded before cutoff.
func (r Registration) DeleteRequestsBefore(ctx context.Context, cutoff time.Time) error {
	return r.db.queries.DeleteRegistrationRequestsBefore(ctx, timestamp(cutoff))
}

// registrationTx is the store of registration inside one transaction.
type registrationTx struct{ transaction }

// CountRequests takes the lock of digest's requests and counts those recorded at or after since.
func (t registrationTx) CountRequests(ctx context.Context, digest []byte, since time.Time) (int, error) {
	if err := t.queries.LockRegistrationRequests(ctx, digest); err != nil {
		return 0, err
	}
	count, err := t.queries.CountRegistrationRequests(ctx, gen.CountRegistrationRequestsParams{Digest: digest, Since: timestamp(since)})
	return int(count), err
}

// RecordRequest records a request for digest at now.
func (t registrationTx) RecordRequest(ctx context.Context, digest []byte, now time.Time) error {
	return t.queries.RecordRegistrationRequest(ctx, gen.RecordRegistrationRequestParams{Digest: digest, RecordedAt: timestamp(now)})
}

// Schedule records job for a job of Identity.
func (t registrationTx) Schedule(ctx context.Context, job registration.Job) error {
	return t.schedule(ctx, job)
}
