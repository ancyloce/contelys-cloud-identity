// Package signin signs a browser in, as Keycloak's confidential client with PKCE (design section 04,
// ADR 0051): it starts an attempt that it binds to the browser, and completes it from Keycloak's code
// with a principal and a session. Identity keeps none of Keycloak's tokens (Identity ADR 0005). It
// also ends sessions, at a sign-out, at Keycloak's back-channel logout and past their limits, and
// publishes each ending.
package signin

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ancyloce/contelys-cloud-identity/internal/domain/principals"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/sessions"
)

// The ways a sign-in fails. Any other error means that Keycloak or the database cannot be reached.
var (
	// ErrFailed is a callback whose attempt, Keycloak's answer or ID token does not hold.
	ErrFailed = errors.New("the sign-in failed")
	// ErrNotActive is a principal that is disabled or erased.
	ErrNotActive = errors.New("the principal is not active")
	// ErrInvalidLogoutToken is a logout token that does not verify against the realm's keys.
	ErrInvalidLogoutToken = errors.New("the logout token is not valid")
)

// Attempts keeps the sign-in attempts, bound to the value of the browser's cookie. Take returns the
// attempt of the state and the cookie and removes it, so that it is used once; without one it returns
// ErrFailed. DeleteExpired removes the attempts that can no longer be completed at now.
type Attempts interface {
	Save(ctx context.Context, attempt sessions.Attempt, cookie string) error
	Take(ctx context.Context, state, cookie string) (sessions.Attempt, error)
	DeleteExpired(ctx context.Context, now time.Time) error
}

// Assertion is what a verified ID token asserts about the person who signed in.
type Assertion struct {
	Subject principals.Subject
	// Address is verified, and Name is the person's name.
	Address, Name string
	// LoginSession is Keycloak's login-session identifier.
	LoginSession string
}

// Keycloak is the realm's authorization server. Exchange returns ErrFailed when Keycloak refuses the
// code or the ID token does not verify against the attempt's nonce. VerifyLogout returns the
// login-session identifier that a back-channel logout token names, ErrInvalidLogoutToken when the
// token does not verify, and any other error when the realm's keys cannot be had.
type Keycloak interface {
	AuthorizationURL(attempt sessions.Attempt) string
	Exchange(ctx context.Context, code string, attempt sessions.Attempt) (Assertion, error)
	VerifyLogout(ctx context.Context, token string) (loginSession string, err error)
}

// Admin is Keycloak's Admin API, as sign-out needs it. DeleteLoginSession deletes one of Keycloak's
// login sessions, and succeeds when it is gone already, so that a job can repeat it (Identity ADR
// 0003).
type Admin interface {
	DeleteLoginSession(ctx context.Context, loginSession string) error
}

// Store is Identity's database. Atomically runs work in one transaction, which commits when work
// returns nil and is rolled back otherwise. It runs work again when the database aborted the
// transaction to break a deadlock, so work sets what it reports anew on each run.
type Store interface {
	Atomically(ctx context.Context, work func(Tx) error) error
}

// Job is work that a job of Identity carries out after the transaction that records it commits. Its
// Kind names it among Identity's jobs.
type Job interface {
	Kind() string
}

// Tx is Identity's database inside one transaction.
type Tx interface {
	// ForSubject returns the principal of subject with its name and address refreshed from first,
	// or creates first and its link to subject at the subject's first sign-in and reports that it
	// did. Two first sign-ins of one subject give one principal.
	ForSubject(ctx context.Context, subject principals.Subject, first principals.Principal) (principals.Principal, bool, error)
	// CreateSession records a new session under the value of its cookie.
	CreateSession(ctx context.Context, session sessions.Session, cookie string) error
	// EndSession ends the session that id names, and EndLoginSession every session with Keycloak's
	// login-session identifier, at now for cause. EndOverdue ends up to limit sessions that have
	// passed a limit at now. Each returns the sessions that it ended, and none that had ended before.
	EndSession(ctx context.Context, id string, now time.Time, cause sessions.EndCause) ([]sessions.Session, error)
	EndLoginSession(ctx context.Context, loginSession string, now time.Time, cause sessions.EndCause) ([]sessions.Session, error)
	EndOverdue(ctx context.Context, now time.Time, limit int) ([]sessions.Session, error)
	Publisher
	// Schedule records job, which a job of Identity carries out once the transaction commits.
	Schedule(ctx context.Context, job Job) error
}

// Publisher writes the events of the principal family in a transaction.
type Publisher interface {
	// Raise raises the revision of principal for one event, and returns its authority version and
	// its new revision.
	Raise(ctx context.Context, principal string) (authorityVersion, revision int64, err error)
	// Publish writes events to the outbox, which publishes them once the transaction commits.
	Publish(ctx context.Context, events ...principals.Event) error
}

// LoginSessionDeletion is the job that deletes Keycloak's login session after a sign-out.
type LoginSessionDeletion struct {
	LoginSession string `json:"login_session"`
}

// Kind names the job.
func (LoginSessionDeletion) Kind() string { return "delete_login_session" }

// SessionExpiry is the periodic job that ends the sessions past their limits and removes the sign-in
// attempts past their expiry.
type SessionExpiry struct{}

// Kind names the job.
func (SessionExpiry) Kind() string { return "session_expiry" }

// Service is the use case of sign-in and of the endings of a session.
type Service struct {
	Attempts Attempts
	Keycloak Keycloak
	Admin    Admin
	Store    Store
	Now      func() time.Time
}

// Started is a sign-in that a browser starts: where to send it, and the value of the cookie that binds
// the attempt to it.
type Started struct {
	Location, Cookie string
}

// Start records an attempt that returns to returnPath and binds it to the browser. It returns
// sessions.ErrInvalidReturnPath for a path that is not of the application origin.
func (s Service) Start(ctx context.Context, returnPath string) (Started, error) {
	attempt, err := sessions.NewAttempt(returnPath, s.Now())
	if err != nil {
		return Started{}, err
	}
	cookie := sessions.NewSecret()
	if err := s.Attempts.Save(ctx, attempt, cookie); err != nil {
		return Started{}, err
	}
	return Started{Location: s.Keycloak.AuthorizationURL(attempt), Cookie: cookie}, nil
}

// Callback is what a browser brings back from Keycloak: the value of its attempt's cookie, and the
// state, the code and the error that Keycloak put into the callback's query.
type Callback struct {
	Cookie, State, Code, Error string
}

// Completed is a finished sign-in: the value of the session cookie, and the path to return to.
type Completed struct {
	Cookie, ReturnPath string
}

// Complete finishes the attempt that the callback names, with Keycloak's code, or fails with ErrFailed
// when Keycloak reported an error or anything does not hold, and with ErrNotActive for a principal that
// may not sign in. A failed sign-in creates no session. One transaction finds or creates the principal,
// writes PrincipalRegistered when it creates it, and records the session (design section 04).
func (s Service) Complete(ctx context.Context, callback Callback) (Completed, error) {
	if callback.Cookie == "" || callback.State == "" {
		return Completed{}, ErrFailed
	}
	attempt, err := s.Attempts.Take(ctx, callback.State, callback.Cookie)
	if err != nil {
		return Completed{}, err
	}
	now := s.Now()
	if callback.Error != "" || callback.Code == "" || attempt.Expired(now) {
		return Completed{}, ErrFailed
	}
	assertion, err := s.Keycloak.Exchange(ctx, callback.Code, attempt)
	if err != nil {
		return Completed{}, err
	}
	cookie := sessions.NewSecret()
	err = s.Store.Atomically(ctx, func(tx Tx) error {
		principal, created, err := tx.ForSubject(ctx, assertion.Subject, principals.New(assertion.Name, assertion.Address))
		if err != nil {
			return err
		}
		if created {
			if err := tx.Publish(ctx, principals.Event{
				Kind: principals.PrincipalRegistered, Principal: principal.ID,
				AuthorityVersion: principal.AuthorityVersion, Revision: principal.Revision,
			}); err != nil {
				return err
			}
		}
		if principal.State != principals.Active {
			return ErrNotActive
		}
		return tx.CreateSession(ctx, sessions.New(principal.ID, assertion.LoginSession, now), cookie)
	})
	if err != nil {
		return Completed{}, err
	}
	return Completed{Cookie: cookie, ReturnPath: attempt.ReturnPath}, nil
}

// SignOut ends the session that the internal token's sid names, writes its SessionEnded in the same
// transaction, and has a job delete Keycloak's login session (design section 04). A session that has
// ended already changes nothing.
func (s Service) SignOut(ctx context.Context, session string) error {
	now := s.Now()
	return s.Store.Atomically(ctx, func(tx Tx) error {
		ended, err := tx.EndSession(ctx, session, now, sessions.SignedOut)
		if err != nil {
			return err
		}
		if err := PublishEndings(ctx, tx, ended); err != nil {
			return err
		}
		for _, e := range ended {
			if err := tx.Schedule(ctx, LoginSessionDeletion{LoginSession: e.LoginSession}); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteLoginSession deletes Keycloak's login session of a sign-out, the work of LoginSessionDeletion.
func (s Service) DeleteLoginSession(ctx context.Context, job LoginSessionDeletion) error {
	return s.Admin.DeleteLoginSession(ctx, job.LoginSession)
}

// BackChannelLogout verifies Keycloak's logout token and ends every session with the login session
// that it names, each with its SessionEnded, and returns how many it ended. A logout token for
// sessions that have ended already, such as the one that follows Identity's own sign-out, ends none
// and changes nothing.
func (s Service) BackChannelLogout(ctx context.Context, token string) (int, error) {
	loginSession, err := s.Keycloak.VerifyLogout(ctx, token)
	if err != nil {
		return 0, err
	}
	now := s.Now()
	count := 0
	err = s.Store.Atomically(ctx, func(tx Tx) error {
		ended, err := tx.EndLoginSession(ctx, loginSession, now, sessions.LoggedOutAtKeycloak)
		if err != nil {
			return err
		}
		count = len(ended)
		return PublishEndings(ctx, tx, ended)
	})
	return count, err
}

// overdueBatch is how many overdue sessions one transaction ends.
const overdueBatch = 100

// Expire ends the sessions that have passed their idle limit or their absolute limit, each with its
// SessionEnded, and removes the sign-in attempts that can no longer be completed, the work of
// SessionExpiry (design section 08). Admission refuses those sessions already; ending them tells the
// rest of the platform.
func (s Service) Expire(ctx context.Context) error {
	now := s.Now()
	if err := s.Attempts.DeleteExpired(ctx, now); err != nil {
		return err
	}
	for {
		count := 0
		err := s.Store.Atomically(ctx, func(tx Tx) error {
			ended, err := tx.EndOverdue(ctx, now, overdueBatch)
			if err != nil {
				return err
			}
			count = len(ended)
			return PublishEndings(ctx, tx, ended)
		})
		if err != nil || count < overdueBatch {
			return err
		}
	}
}

// PublishEndings writes a SessionEnded for each session that ended, each of which raises the revision
// of its principal (Q24 of the plan), whatever ended it. The principals are raised in the order of
// their identifiers, so that two transactions that end sessions of the same principals lock them in the
// same order.
func PublishEndings(ctx context.Context, tx Publisher, ended []sessions.Session) error {
	ended = slices.Clone(ended)
	slices.SortFunc(ended, func(a, b sessions.Session) int { return strings.Compare(a.Principal, b.Principal) })
	events := make([]principals.Event, 0, len(ended))
	for _, e := range ended {
		authorityVersion, revision, err := tx.Raise(ctx, e.Principal)
		if err != nil {
			return err
		}
		events = append(events, principals.Event{
			Kind: principals.SessionEnded, Principal: e.Principal,
			AuthorityVersion: authorityVersion, Revision: revision, Session: e.ID,
		})
	}
	if len(events) == 0 {
		return nil
	}
	return tx.Publish(ctx, events...)
}
