// Package revocation carries out the operations on a whole principal (design section 07, ADR 0050): a
// disable, an enable or an erasure, which an operator command records (Identity ADR 0007) and the jobs
// of the running instances carry out. A disable takes effect when its transaction commits, and an
// operation completes only when Keycloak's state matches Identity's and every registered domain service
// has acknowledged the principal's minimum authority version.
package revocation

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ancyloce/contelys-cloud-identity/internal/application/signin"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/operations"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/principals"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/sessions"
)

// ErrUnknown is an operation on a principal that does not exist.
var ErrUnknown = errors.New("no principal has that identifier")

// Store is Identity's database. Atomically runs work in one transaction, which commits when work
// returns nil and is rolled back otherwise. It runs work again when the database aborted the
// transaction to break a deadlock, so work sets what it reports anew on each run. The other methods
// read outside a transaction.
type Store interface {
	Atomically(ctx context.Context, work func(Tx) error) error
	// Operation returns the operation that id names with its pending steps, and false when no operation
	// in progress has that id.
	Operation(ctx context.Context, id string) (operation Progress, inProgress bool, err error)
	// Principal returns the principal that id names and the subject of its link from issuer, its
	// account at Keycloak, which is empty when it has none.
	Principal(ctx context.Context, id, issuer string) (principal principals.Principal, account string, err error)
	// InProgress returns the operations in progress, the oldest first, with their pending steps.
	InProgress(ctx context.Context) ([]Progress, error)
	// Linked returns the principals linked to the accounts, subjects of issuer, by account.
	Linked(ctx context.Context, issuer string, accounts []string) (map[string]principals.Principal, error)
}

// Tx is Identity's database inside one transaction.
type Tx interface {
	signin.Publisher
	// Lock locks the principal that id names until the transaction ends and returns it, and false when
	// there is none. Erasing reports whether an erasure of the principal is recorded.
	Lock(ctx context.Context, id string) (principal principals.Principal, found bool, err error)
	Erasing(ctx context.Context, principal string) (bool, error)
	// Save writes the principal's state, authority version, name and address. The authority version
	// never falls.
	Save(ctx context.Context, principal principals.Principal) error
	// EndSessions ends every session of principal that has not ended, at now for cause, and returns
	// them. EndSession ends the session that id names, unless it has ended.
	EndSessions(ctx context.Context, principal string, now time.Time, cause sessions.EndCause) ([]sessions.Session, error)
	EndSession(ctx context.Context, id string, now time.Time, cause sessions.EndCause) error
	// Insert writes a principal that the database does not know, and SetRevision raises a principal's
	// revision to revision, which never falls.
	Insert(ctx context.Context, principal principals.Principal) error
	SetRevision(ctx context.Context, id string, revision int64) error
	// Record writes the operation with its steps and the audit record of who started it and why.
	Record(ctx context.Context, operation operations.Operation) error
	// Schedule records job, which a job of Identity carries out once the transaction commits. A job
	// that is waiting or running already is not recorded twice.
	Schedule(ctx context.Context, job Job) error
	// LockOperation locks the operation that id names until the transaction ends and returns it, and
	// false when it is not in progress.
	LockOperation(ctx context.Context, id string) (operations.Operation, bool, error)
	// AccountDone marks the operation's Keycloak step done. Acknowledged marks done the minimum step of
	// deployable, a registered domain service, with the minimum that it acknowledged.
	AccountDone(ctx context.Context, operation string, now time.Time) error
	Acknowledged(ctx context.Context, operation, deployable string, minimum int64, now time.Time) error
	// Pending returns the operation's pending steps, its Keycloak step first.
	Pending(ctx context.Context, operation string) ([]operations.Step, error)
	// Succeed marks the operation succeeded.
	Succeed(ctx context.Context, operation string, now time.Time) error
}

// Job is work that a job of Identity carries out after the transaction that records it commits. Its
// Kind names it among Identity's jobs.
type Job interface {
	Kind() string
}

// KeycloakCommands is the job of an operation's Keycloak steps: it brings the account of the
// operation's principal to what Identity's state requires, and reads it back (Identity ADR 0003).
type KeycloakCommands struct {
	Operation string `json:"operation"`
}

// Kind names the job.
func (KeycloakCommands) Kind() string { return "keycloak_commands" }

// Installation is the job of one minimum step: it installs the minimum authority version of the
// operation's principal in the registered domain service whose slug is Deployable (ADR 0068).
type Installation struct {
	Operation  string `json:"operation"`
	Deployable string `json:"deployable"`
}

// Kind names the job.
func (Installation) Kind() string { return "install_minimum" }

// Request is what an operator gives an operator command.
type Request struct {
	Kind      operations.Kind
	Principal string
	// Reason is why, and Operator the operator's own name.
	Reason, Operator string
}

// Service is the use case that records the operations on a whole principal: the operation that an
// operator command asks for, and at start those of what the reading of Identity's own topic changed.
// Steps carries them out.
type Service struct {
	Store Store
	// Registered are the slugs of the registered domain services, those whose access files set
	// protected_writes, each of which must acknowledge every disable and erasure (ADR 0050).
	Registered []string
	Now        func() time.Time
}

// Start records the operation that r asks for in one transaction, and returns its identifier. A
// disable, and an erasure of an active principal, disable the principal and raise its authority
// version, end its sessions and write PrincipalDisabled and a SessionEnded for each, so that admission
// refuses the principal from the commit on. An enable makes the principal active again with the same
// authority version and writes PrincipalEnabled; the sessions that ended stay ended. The transaction
// also writes the audit record and the jobs that carry out the operation's steps. Start returns
// ErrUnknown for a principal that does not exist, and the domain's error for a change that its state
// does not allow.
func (s Service) Start(ctx context.Context, r Request) (string, error) {
	operation := operations.New(r.Kind, r.Principal, r.Operator, r.Reason, s.Registered, s.Now())
	err := s.Store.Atomically(ctx, func(tx Tx) error {
		principal, found, err := tx.Lock(ctx, r.Principal)
		if err != nil {
			return err
		}
		if !found {
			return ErrUnknown
		}
		erasing, err := tx.Erasing(ctx, principal.ID)
		if err != nil {
			return err
		}
		next, err := transition(r.Kind, principal, erasing)
		if err != nil {
			return err
		}
		if err := tx.Save(ctx, next); err != nil {
			return err
		}
		if err := announce(ctx, tx, principal, next, operation.StartedAt); err != nil {
			return err
		}
		if err := tx.Record(ctx, operation); err != nil {
			return err
		}
		return schedule(ctx, tx, operation.ID, operation.Steps)
	})
	if err != nil {
		return "", err
	}
	return operation.ID, nil
}

// transition is the principal after an operation of kind starts.
func transition(kind operations.Kind, principal principals.Principal, erasing bool) (principals.Principal, error) {
	switch kind {
	case operations.Disable:
		return principal.Disable()
	case operations.Enable:
		return principal.Enable(erasing)
	case operations.Erase:
		return principal.StartErasure(erasing)
	}
	return principal, fmt.Errorf("no operation of the kind %q", kind)
}

// announce ends the sessions of a principal that before and after show disabled, at now, and writes
// the events of that change: PrincipalDisabled and a SessionEnded for each session, or PrincipalEnabled
// for a principal enabled again. Each event raises the principal's revision.
func announce(ctx context.Context, tx Tx, before, after principals.Principal, now time.Time) error {
	switch {
	case before.State == principals.Active && after.State == principals.Disabled:
		ended, err := tx.EndSessions(ctx, after.ID, now, sessions.Revoked)
		if err != nil {
			return err
		}
		if err := publish(ctx, tx, principals.PrincipalDisabled, after.ID); err != nil {
			return err
		}
		return signin.PublishEndings(ctx, tx, ended)
	case before.State == principals.Disabled && after.State == principals.Active:
		return publish(ctx, tx, principals.PrincipalEnabled, after.ID)
	}
	return nil
}

// publish writes one event of kind about principal, which raises its revision.
func publish(ctx context.Context, tx signin.Publisher, kind principals.EventKind, principal string) error {
	authorityVersion, revision, err := tx.Raise(ctx, principal)
	if err != nil {
		return err
	}
	return tx.Publish(ctx, principals.Event{Kind: kind, Principal: principal, AuthorityVersion: authorityVersion, Revision: revision})
}

// schedule records the jobs of the steps of the operation that id names: one for its Keycloak steps,
// which are commands to one account, and one for each registered domain service that must
// acknowledge.
func schedule(ctx context.Context, tx Tx, id string, steps []operations.Step) error {
	keycloak := false
	for _, step := range steps {
		switch step.Kind {
		case operations.Keycloak:
			keycloak = true
		case operations.Minimum:
			if err := tx.Schedule(ctx, Installation{Operation: id, Deployable: step.Target}); err != nil {
				return err
			}
		}
	}
	if !keycloak {
		return nil
	}
	return tx.Schedule(ctx, KeycloakCommands{Operation: id})
}
