package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ancyloce/contelys-cloud-identity/internal/application/admission"
	"github.com/ancyloce/contelys-cloud-identity/internal/application/signin"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/principals"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/sessions"
	"github.com/ancyloce/contelys-cloud-identity/internal/infrastructure/postgres/gen"
)

// Sessions is the store of sessions.
type Sessions struct{ db *Database }

// Sessions returns the store of sessions.
func (d *Database) Sessions() Sessions { return Sessions{db: d} }

// Find returns the session of a cookie's value that has not ended, with its principal, or
// admission.ErrNoSession.
func (s Sessions) Find(ctx context.Context, cookie string) (admission.Found, error) {
	row, err := s.db.queries.FindSession(ctx, sessions.Digest(cookie))
	if errors.Is(err, pgx.ErrNoRows) {
		return admission.Found{}, admission.ErrNoSession
	}
	if err != nil {
		return admission.Found{}, err
	}
	return admission.Found{
		Session: sessions.Session{
			ID: row.ID, Principal: row.PrincipalID, LoginSession: row.LoginSession,
			SignedInAt: row.SignedInAt.Time, LastSeenAt: row.LastSeenAt.Time,
		},
		Principal: principals.Principal{
			ID: row.PrincipalID, State: principals.State(row.State), AuthorityVersion: row.AuthorityVersion, LimitKey: row.LimitKey,
		},
	}, nil
}

// Seen records that the session of a cookie's value was seen at now, unless a request recorded it
// within sessions.SeenInterval before now.
func (s Sessions) Seen(ctx context.Context, cookie string, now time.Time) error {
	return s.db.queries.RecordSeen(ctx, gen.RecordSeenParams{
		Digest: sessions.Digest(cookie), Now: timestamp(now), Due: timestamp(now.Add(-sessions.SeenInterval)),
	})
}

// Create records a new session under the digest of its cookie's value, which is never stored.
func (s Sessions) Create(ctx context.Context, session sessions.Session, cookie string) error {
	return s.db.queries.InsertSession(ctx, gen.InsertSessionParams{
		Digest:       sessions.Digest(cookie),
		ID:           session.ID,
		PrincipalID:  session.Principal,
		LoginSession: session.LoginSession,
		SignedInAt:   timestamp(session.SignedInAt),
	})
}

// Attempts is the store of sign-in attempts.
type Attempts struct{ db *Database }

// Attempts returns the store of sign-in attempts.
func (d *Database) Attempts() Attempts { return Attempts{db: d} }

// Save records an attempt under the digests of its state and of the browser's cookie.
func (a Attempts) Save(ctx context.Context, attempt sessions.Attempt, cookie string) error {
	return a.db.queries.InsertSignInAttempt(ctx, gen.InsertSignInAttemptParams{
		StateDigest:  sessions.Digest(attempt.State),
		CookieDigest: sessions.Digest(cookie),
		Verifier:     attempt.Verifier,
		Nonce:        attempt.Nonce,
		ReturnPath:   attempt.ReturnPath,
		ExpiresAt:    timestamp(attempt.ExpiresAt),
	})
}

// DeleteExpired removes the attempts that can no longer be completed at now.
func (a Attempts) DeleteExpired(ctx context.Context, now time.Time) error {
	_, err := a.db.queries.DeleteExpiredAttempts(ctx, timestamp(now))
	return err
}

// Take removes and returns the attempt of the state and the browser's cookie, or signin.ErrFailed.
func (a Attempts) Take(ctx context.Context, state, cookie string) (sessions.Attempt, error) {
	row, err := a.db.queries.TakeSignInAttempt(ctx, gen.TakeSignInAttemptParams{
		StateDigest: sessions.Digest(state), CookieDigest: sessions.Digest(cookie),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return sessions.Attempt{}, signin.ErrFailed
	}
	if err != nil {
		return sessions.Attempt{}, err
	}
	return sessions.Attempt{State: state, Verifier: row.Verifier, Nonce: row.Nonce, ReturnPath: row.ReturnPath, ExpiresAt: row.ExpiresAt.Time}, nil
}

// Principals is the store of principals.
type Principals struct{ db *Database }

// Principals returns the store of principals.
func (d *Database) Principals() Principals { return Principals{db: d} }

// Find returns the principal that id names, and false when there is none.
func (p Principals) Find(ctx context.Context, id string) (principals.Principal, bool, error) {
	row, err := p.db.queries.FindPrincipal(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return principals.Principal{}, false, nil
	}
	if err != nil {
		return principals.Principal{}, false, err
	}
	return principal(row), true, nil
}

// FindAll returns the principals that ids name and that exist, in no particular order.
func (p Principals) FindAll(ctx context.Context, ids []string) ([]principals.Principal, error) {
	rows, err := p.db.queries.FindPrincipals(ctx, ids)
	if err != nil {
		return nil, err
	}
	found := make([]principals.Principal, 0, len(rows))
	for _, row := range rows {
		found = append(found, principal(row))
	}
	return found, nil
}

func principal(row gen.Principal) principals.Principal {
	return principals.Principal{
		ID: row.ID, State: principals.State(row.State), AuthorityVersion: row.AuthorityVersion, Revision: row.Revision,
		Name: row.Name.String, Address: row.Address.String, LimitKey: row.LimitKey,
	}
}

func text(s string) pgtype.Text { return pgtype.Text{String: s, Valid: true} }

func timestamp(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }
