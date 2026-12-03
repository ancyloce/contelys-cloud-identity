package revocation

import (
	"context"
	"errors"
	"time"

	"github.com/ancyloce/contelys-cloud-identity/internal/domain/operations"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/principals"
)

// Account is an account at Keycloak, by its identifier, which is the subject of its principal's link.
type Account struct {
	ID      string
	Enabled bool
}

// Accounts is Keycloak's Admin API, as the operations need it. Every command can be repeated
// (Identity ADR 0003): a deletion of an account that is gone succeeds.
type Accounts interface {
	// Account returns the account that id names, and false when there is none.
	Account(ctx context.Context, id string) (Account, bool, error)
	SetEnabled(ctx context.Context, id string, enabled bool) error
	// SignOut signs every login session of the account out, and LoginSessions counts them.
	SignOut(ctx context.Context, id string) error
	LoginSessions(ctx context.Context, id string) (int, error)
	DeleteAccount(ctx context.Context, id string) error
	// Accounts calls each with the realm's accounts, page by page.
	Accounts(ctx context.Context, each func([]Account) error) error
}

// Minimums installs the minimum authority version of a principal in a registered domain service, by
// its slug, through the shared operation of ADR 0068. Install returns nil only for the
// acknowledgement, the answer 204, which means that the stored minimum is at least minimum.
type Minimums interface {
	Install(ctx context.Context, service, principal string, minimum int64) error
}

// Steps is the use case of the jobs that carry out the steps of the operations that Service records:
// the Keycloak steps, the minimums, the watch over the operations in progress and the comparison with
// Keycloak.
type Steps struct {
	Store Store
	// Accounts is Keycloak's Admin API, Minimums the registered domain services, and Issuer the
	// realm's issuer, whose subjects are the accounts of the principals' links.
	Accounts Accounts
	Minimums Minimums
	Issuer   string
	Now      func() time.Time
}

// Progress is an operation in progress with its pending steps.
type Progress struct {
	Operation operations.Operation
	Pending   []operations.Step
}

// Watch is the periodic job that repeats every pending step and signals the operations in progress
// beyond their threshold.
type Watch struct{}

// Kind names the job.
func (Watch) Kind() string { return "operation_watch" }

// Comparison is the periodic job that compares Keycloak's accounts with Identity's principals.
type Comparison struct{}

// Kind names the job.
func (Comparison) Kind() string { return "keycloak_comparison" }

// OverdueAfter is how long an operation may stay in progress before it is signalled, a provisional
// value (design section 07).
const OverdueAfter = 15 * time.Minute

// Overdue is an operation in progress beyond its threshold, with its pending steps.
type Overdue struct {
	Progress
	Age time.Duration
}

// errNotConfirmed is a command whose effect reading Keycloak's state back does not show yet, or a
// principal whose state changed while the job brought its account to the earlier one.
var errNotConfirmed = errors.New("Keycloak's state does not match Identity's yet")

// errNoAccount is an active principal whose account at Keycloak is gone, which Identity cannot create
// again.
var errNoAccount = errors.New("the account of an active principal is gone from Keycloak")

// Commands carries out the Keycloak step of the operation that job names: it brings the account of the
// operation's principal to the operation's target, which Identity's current state of the principal
// decides (operations.AccountTarget), and confirms it by reading Keycloak's state back (Identity ADR
// 0003). Identity's state leads, so a later operation on the principal decides what the account
// becomes, and the step is done only if the principal's state still requires the same account when it
// is recorded. An erasure first disables the account, as a disable does, and deletes it once every
// registered domain service has acknowledged; until then the step stays pending, and the
// acknowledgement that completes the minimums runs the job again. A principal whose link to a subject
// is lost has no account to change. It reports whether the operation succeeded with this step.
func (s Steps) Commands(ctx context.Context, job KeycloakCommands) (bool, error) {
	progress, inProgress, found, err := s.Store.Operation(ctx, job.Operation)
	if err != nil || !found || !inProgress {
		return false, err
	}
	operation := progress.Operation
	principal, account, err := s.Store.Principal(ctx, operation.Principal, s.Issuer)
	if err != nil {
		return false, err
	}
	want, done := operations.AccountTarget(operation.Kind, principal, progress.Pending)
	if account != "" {
		if err := s.converge(ctx, account, want); err != nil {
			return false, err
		}
	}
	if !done {
		return false, nil
	}
	return s.finish(ctx, operation.ID, operations.AccountStep, 0,
		func(tx Tx, operation operations.Operation, pending []operations.Step) error {
			principal, _, err := tx.Lock(ctx, operation.Principal)
			if err != nil {
				return err
			}
			if still, _ := operations.AccountTarget(operation.Kind, principal, pending); still != want {
				return errNotConfirmed
			}
			return nil
		})
}

// converge brings the account at Keycloak to want and reads it back, and returns nil once it matches.
func (s Steps) converge(ctx context.Context, account string, want principals.AccountState) error {
	current, exists, err := s.Accounts.Account(ctx, account)
	if err != nil {
		return err
	}
	switch want {
	case principals.AccountDeleted:
		if exists {
			if err := s.Accounts.DeleteAccount(ctx, account); err != nil {
				return err
			}
		}
	case principals.AccountDisabled:
		if !exists {
			return nil
		}
		if current.Enabled {
			if err := s.Accounts.SetEnabled(ctx, account, false); err != nil {
				return err
			}
		}
		if err := s.Accounts.SignOut(ctx, account); err != nil {
			return err
		}
	case principals.AccountEnabled:
		if !exists {
			return errNoAccount
		}
		if !current.Enabled {
			if err := s.Accounts.SetEnabled(ctx, account, true); err != nil {
				return err
			}
		}
	}
	return s.confirm(ctx, account, want)
}

// confirm reads the account back and returns nil when it is as want.
func (s Steps) confirm(ctx context.Context, account string, want principals.AccountState) error {
	current, exists, err := s.Accounts.Account(ctx, account)
	if err != nil {
		return err
	}
	switch want {
	case principals.AccountDeleted:
		if exists {
			return errNotConfirmed
		}
	case principals.AccountDisabled:
		if !exists {
			return nil
		}
		if current.Enabled {
			return errNotConfirmed
		}
		count, err := s.Accounts.LoginSessions(ctx, account)
		if err != nil {
			return err
		}
		if count > 0 {
			return errNotConfirmed
		}
	case principals.AccountEnabled:
		if !exists {
			return errNoAccount
		}
		if !current.Enabled {
			return errNotConfirmed
		}
	}
	return nil
}

// Install carries out the minimum step of the registered domain service that job names: it installs
// the principal's current authority version there and records the acknowledgement. The authority
// version only rises and a minimum is never lowered, so a later operation on the principal can only
// raise what is installed (ADR 0068). It reports whether the operation succeeded with this step.
func (s Steps) Install(ctx context.Context, job Installation) (bool, error) {
	progress, inProgress, found, err := s.Store.Operation(ctx, job.Operation)
	if err != nil || !found || !inProgress {
		return false, err
	}
	principal, _, err := s.Store.Principal(ctx, progress.Operation.Principal, s.Issuer)
	if err != nil {
		return false, err
	}
	if err := s.Minimums.Install(ctx, job.Service, principal.ID, principal.AuthorityVersion); err != nil {
		return false, err
	}
	return s.finish(ctx, progress.Operation.ID, operations.Step{Kind: operations.Minimum, Target: job.Service}, principal.AuthorityVersion, nil)
}

// finish marks the operation's step done in one transaction, with the minimum that a registered
// domain service acknowledged, once holds, when it is given, still holds of the operation and its
// pending steps. When the Keycloak step alone remains pending, it records that step's job again, which
// an erasure waits for. When no step is pending any more, it marks the operation succeeded, and an
// erasure removes the principal's name and address, sets it to erased and writes PrincipalErased
// (design section 07). The operation's lock makes the steps that finish together complete it once. It
// reports whether the operation succeeded.
func (s Steps) finish(ctx context.Context, id string, step operations.Step, acknowledged int64,
	holds func(Tx, operations.Operation, []operations.Step) error) (bool, error) {
	succeeded := false
	err := s.Store.Atomically(ctx, func(tx Tx) error {
		succeeded = false
		operation, inProgress, err := tx.LockOperation(ctx, id)
		if err != nil || !inProgress {
			return err
		}
		if holds != nil {
			pending, err := tx.Pending(ctx, id)
			if err != nil {
				return err
			}
			if err := holds(tx, operation, pending); err != nil {
				return err
			}
		}
		now := s.Now()
		if err := tx.Done(ctx, id, step, acknowledged, now); err != nil {
			return err
		}
		pending, err := tx.Pending(ctx, id)
		if err != nil {
			return err
		}
		if operations.OnlyKeycloakPending(pending) {
			return tx.Schedule(ctx, KeycloakCommands{Operation: id})
		}
		if len(pending) > 0 {
			return nil
		}
		if err := tx.Succeed(ctx, id, now); err != nil {
			return err
		}
		succeeded = true
		if operation.Kind != operations.Erase {
			return nil
		}
		principal, _, err := tx.Lock(ctx, operation.Principal)
		if err != nil || principal.State == principals.Erased {
			return err
		}
		if err := tx.Save(ctx, principal.Erase()); err != nil {
			return err
		}
		return publish(ctx, tx, principals.PrincipalErased, principal.ID)
	})
	return succeeded && err == nil, err
}

// Watch repeats every pending step of the operations in progress, by recording its job again unless it
// waits or runs already, so that a step is repeated until it is done whatever became of its job. It
// returns the operations that are in progress beyond OverdueAfter, with their pending steps, which the
// job signals.
func (s Steps) Watch(ctx context.Context) ([]Overdue, error) {
	inProgress, err := s.Store.InProgress(ctx)
	if err != nil {
		return nil, err
	}
	now := s.Now()
	var overdue []Overdue
	for _, progress := range inProgress {
		err := s.Store.Atomically(ctx, func(tx Tx) error {
			return schedule(ctx, tx, operations.Operation{ID: progress.Operation.ID, Steps: progress.Pending})
		})
		if err != nil {
			return nil, err
		}
		if age := now.Sub(progress.Operation.StartedAt); age > OverdueAfter {
			overdue = append(overdue, Overdue{Progress: progress, Age: age})
		}
	}
	return overdue, nil
}

// Compare compares every account at Keycloak with the principal linked to it, and brings each account
// that differs to what Identity's state of the principal requires. It changes Keycloak and never
// Identity (Identity ADR 0003). It returns how many accounts it changed.
func (s Steps) Compare(ctx context.Context) (int, error) {
	changed := 0
	err := s.Accounts.Accounts(ctx, func(page []Account) error {
		ids := make([]string, 0, len(page))
		for _, account := range page {
			ids = append(ids, account.ID)
		}
		linked, err := s.Store.Linked(ctx, s.Issuer, ids)
		if err != nil {
			return err
		}
		for _, account := range page {
			principal, ok := linked[account.ID]
			if !ok {
				continue
			}
			want := principal.AccountState()
			if matches(account, want) {
				continue
			}
			if err := s.converge(ctx, account.ID, want); err != nil {
				return err
			}
			changed++
		}
		return nil
	})
	return changed, err
}

// matches reports whether an account that exists is as want.
func matches(account Account, want principals.AccountState) bool {
	switch want {
	case principals.AccountEnabled:
		return account.Enabled
	case principals.AccountDisabled:
		return !account.Enabled
	}
	return false
}
