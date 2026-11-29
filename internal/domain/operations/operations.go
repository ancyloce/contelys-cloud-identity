// Package operations is an operation on a whole principal (design sections 07 and 08): a disable, an
// enable or an erasure, which an operator command records (Identity ADR 0007). It has one step for the
// principal's account at Keycloak and one for each registered domain service that must acknowledge the
// principal's minimum authority version (ADR 0050). An operation is in progress until every step is done, and a
// step is repeated until it is done; nothing is taken off the list to finish an operation.
package operations

import (
	"crypto/rand"
	"time"

	"github.com/ancyloce/contelys-cloud-identity/internal/domain/principals"
)

// Kind is what an operation does to its principal.
type Kind string

// The kinds of operation, one for each operator command.
const (
	Disable Kind = "disable"
	Enable  Kind = "enable"
	Erase   Kind = "erase"
)

// StepKind is what a step waits for.
type StepKind string

// The kinds of step.
const (
	// Keycloak is the principal's account at Keycloak, which is done when reading Keycloak's state back
	// confirms that the account is what Identity's state requires (Identity ADR 0003).
	Keycloak StepKind = "keycloak"
	// Minimum is a registered domain service's acknowledgement of the principal's minimum authority
	// version, its answer 204 to the shared operation (ADR 0068).
	Minimum StepKind = "minimum"
)

// Account is the target of the Keycloak step.
const Account = "account"

// Step is one step of an operation: the account at Keycloak, or a registered domain service, by its
// slug, that must acknowledge.
type Step struct {
	Kind   StepKind
	Target string
}

// Operation is one operation on a principal.
type Operation struct {
	ID        string
	Kind      Kind
	Principal string
	// Operator is who started it, and Reason why.
	Operator, Reason string
	StartedAt        time.Time
	Steps            []Step
}

// New returns the operation of kind on principal that operator starts at now for reason. Its Keycloak
// step brings the account to what the principal's state requires, and a disable and an erasure also
// wait for each of registered, the registered domain services, to acknowledge the minimum.
func New(kind Kind, principal, operator, reason string, registered []string, now time.Time) Operation {
	steps := []Step{{Keycloak, Account}}
	if kind != Enable {
		for _, service := range registered {
			steps = append(steps, Step{Minimum, service})
		}
	}
	return Operation{
		ID: rand.Text(), Kind: kind, Principal: principal, Operator: operator, Reason: reason, StartedAt: now, Steps: steps,
	}
}

// AccountTarget returns what the Keycloak step of an operation of kind brings its principal's account
// to, with pending the operation's steps that are still pending. It is what the principal's state
// requires, but an erasure deletes the account only once every registered domain service has
// acknowledged the minimum, so that the principal is disabled strictly first (design section 07).
func AccountTarget(kind Kind, principal principals.Principal, pending []Step) principals.AccountState {
	if kind == Erase && !waitsForMinimums(pending) {
		return principals.AccountDeleted
	}
	return principal.Account()
}

// waitsForMinimums reports whether pending holds a minimum step.
func waitsForMinimums(pending []Step) bool {
	for _, step := range pending {
		if step.Kind == Minimum {
			return true
		}
	}
	return false
}

// Restorer is the operator, and RestoreReason the reason, of the operations that the reading of
// Identity's own topic at start records after a restore (Identity ADR 0008).
const (
	Restorer      = "identity"
	RestoreReason = "restore"
)

// Restoring returns the kind of the operation that brings Keycloak and the registered domain services
// back to a principal that the reading of Identity's own topic changed from before to after, and false
// when none is needed. recorded tells whether the reading recorded the principal, which before then
// does not describe. A change of state needs the operation of the new state, and so does a principal
// that is not active and whose authority version rose, because its minimum must be installed again.
func Restoring(before principals.Principal, recorded bool, after principals.Principal) (Kind, bool) {
	switch {
	case recorded, before.State != after.State:
	case after.State != principals.Active && after.AuthorityVersion > before.AuthorityVersion:
	default:
		return "", false
	}
	switch after.State {
	case principals.Active:
		return Enable, true
	case principals.Erased:
		return Erase, true
	}
	return Disable, true
}
