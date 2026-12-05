// Package operations is an operation on a whole principal (design sections 07 and 08): a disable, an
// enable or an erasure, which an operator command records (Identity ADR 0007). It has one step for the
// principal's account at Keycloak and one for each registered domain service that must acknowledge the
// principal's minimum authority version (ADR 0050). An operation is in progress until every step is done, and
// a step is repeated until it is done; nothing is taken off the list to finish an operation.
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

// Step is one step of an operation: the account at Keycloak, or a registered domain service, by its
// slug, that must acknowledge.
type Step struct {
	Kind   StepKind
	Target string
}

// AccountStep is the Keycloak step of every operation, whose target is the principal's account.
var AccountStep = Step{Kind: Keycloak, Target: "account"}

// String names the step by its kind and its target, such as minimum:projects, as the signal of an
// operation in progress beyond its threshold does (design section 07).
func (s Step) String() string { return string(s.Kind) + ":" + s.Target }

// StepState is how far a step is: pending until it is done, and then done.
type StepState string

// The states of a step.
const (
	Pending StepState = "pending"
	Done    StepState = "done"
)

// State is how far an operation is: in progress until every step is done, and then succeeded.
type State string

// The states of an operation.
const (
	InProgress State = "in_progress"
	Succeeded  State = "succeeded"
)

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
	steps := []Step{AccountStep}
	if kind != Enable {
		steps = append(steps, minimums(registered)...)
	}
	return Operation{
		ID: rand.Text(), Kind: kind, Principal: principal, Operator: operator, Reason: reason, StartedAt: now, Steps: steps,
	}
}

// minimums returns the minimum step of each of registered, the registered domain services.
func minimums(registered []string) []Step {
	steps := make([]Step, 0, len(registered))
	for _, service := range registered {
		steps = append(steps, Step{Minimum, service})
	}
	return steps
}

// AccountTarget returns what the Keycloak step of an operation of kind brings its principal's account
// to, with pending the operation's steps that are still pending, and whether the step is done once the
// account is so. The target is what the principal's state requires, but an erasure deletes the account
// only once every registered domain service has acknowledged the minimum, so that the principal is
// disabled strictly first (design section 07): until then its step stays pending.
func AccountTarget(kind Kind, principal principals.Principal, pending []Step) (target principals.AccountState, done bool) {
	target = principal.AccountState()
	if kind != Erase {
		return target, true
	}
	if !waitsForMinimums(pending) {
		target = principals.AccountDeleted
	}
	return target, target == principals.AccountDeleted
}

// OnlyKeycloakPending reports whether pending, an operation's pending steps, holds its Keycloak step
// and no minimum step any more. An erasure's Keycloak step waits for that before it deletes the
// account, so its job runs again then.
func OnlyKeycloakPending(pending []Step) bool {
	return len(pending) > 0 && !waitsForMinimums(pending)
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

// Reading is what the reading of Identity's own topic at start changed of one principal (Identity ADR
// 0008): the principal before the reading's first change, unless the reading recorded the principal
// because the database did not know it, which Before then does not describe.
type Reading struct {
	Before   principals.Principal
	Recorded bool
}

// Restoring returns the operation, started at now, that brings Keycloak and the registered domain
// services back to a principal that the reading of Identity's own topic left as after, and false when
// none is needed. A change of state needs the operation of the new state. A principal whose authority
// version rose needs its minimum installed again in each of registered, whatever its state, because
// the reading re-applied a disable whose minimum the restore took back (Identity ADR 0008, ADR 0050):
// also when an enable after it left the principal active, whose operation then waits for the
// acknowledgements as a disable's does. A principal that the reading recorded is above every version
// that it was admitted at.
func Restoring(reading Reading, after principals.Principal, registered []string, now time.Time) (Operation, bool) {
	raised := reading.Recorded || after.AuthorityVersion > reading.Before.AuthorityVersion
	if !raised && reading.Before.State == after.State {
		return Operation{}, false
	}
	kind := Disable
	switch after.State {
	case principals.Active:
		kind = Enable
	case principals.Erased:
		kind = Erase
	}
	operation := New(kind, after.ID, Restorer, RestoreReason, registered, now)
	if kind == Enable && raised {
		operation.Steps = append(operation.Steps, minimums(registered)...)
	}
	return operation, true
}
