// Package principals is the principal (design section 08): the one record of a person that Identity
// admits. An issuer and a subject that Keycloak asserts map to exactly one principal, whose identifier
// is random and never reused. An address is never an identifier.
package principals

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
)

// State is whether a principal may use the application.
type State string

// The states of a principal.
const (
	Active   State = "active"
	Disabled State = "disabled"
	Erased   State = "erased"
)

// Principal is a person whom Identity admits.
type Principal struct {
	ID    string
	State State
	// AuthorityVersion only rises (ADR 0050), and Revision rises with every event of the principal.
	AuthorityVersion int64
	Revision         int64
	// Name and Address are copies of what Keycloak asserts, refreshed at each sign-in.
	Name, Address string
	// LimitKey names the principal in Edge's rate limits. It is not the identifier and never changes.
	LimitKey string
}

// Subject is who Keycloak asserts a person is.
type Subject struct {
	Issuer, Subject string
}

// New returns the principal of a person's first sign-in: active, at authority version 1 and revision
// 1, with a random identifier and a random limit key.
func New(name, address string) Principal {
	return Principal{
		ID:               rand.Text(),
		State:            Active,
		AuthorityVersion: 1,
		Revision:         1,
		Name:             name,
		Address:          address,
		LimitKey:         newLimitKey(),
	}
}

// newLimitKey returns a random limit key.
func newLimitKey() string {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return base64.RawURLEncoding.EncodeToString(key)
}

// The changes of state that design section 07 refuses.
var (
	// ErrNotActive is a disable of a principal that is not active.
	ErrNotActive = errors.New("the principal is not active")
	// ErrNotDisabled is an enable of a principal that is not disabled.
	ErrNotDisabled = errors.New("the principal is not disabled")
	// ErrErasing is an enable or an erasure of a principal whose erasure is recorded already.
	ErrErasing = errors.New("the principal is erased or being erased")
)

// Disable returns the principal disabled, at an authority version one higher, so that every registered
// domain service that installs it as its minimum refuses what the principal was admitted for before
// (ADR 0050). Only an active principal can be disabled.
func (p Principal) Disable() (Principal, error) {
	if p.State != Active {
		return p, ErrNotActive
	}
	p.State = Disabled
	p.AuthorityVersion++
	return p, nil
}

// Enable returns the principal active again, at the same authority version, which never falls. Only a
// disabled principal whose erasure is not recorded can be enabled; erasing tells whether it is.
func (p Principal) Enable(erasing bool) (Principal, error) {
	switch {
	case erasing:
		return p, ErrErasing
	case p.State != Disabled:
		return p, ErrNotDisabled
	}
	p.State = Active
	return p, nil
}

// StartErasure returns the principal as an erasure starts it: disabled strictly first, which disables
// an active principal and leaves a disabled one as it is (design section 07). A principal whose erasure
// is recorded already, which erasing tells, cannot be erased again.
func (p Principal) StartErasure(erasing bool) (Principal, error) {
	if erasing || p.State == Erased {
		return p, ErrErasing
	}
	if p.State == Active {
		return p.Disable()
	}
	return p, nil
}

// Erase returns the principal as a completed erasure leaves it: erased, without its name and its copy
// of the address. The identifier stays, so that it is never issued again.
func (p Principal) Erase() Principal {
	p.State, p.Name, p.Address = Erased, "", ""
	return p
}

// Recorded returns the principal that the reading of Identity's own topic at start records for an
// event about a principal that the database does not know, because it was registered after the point
// that the database was restored to (Identity ADR 0008). It is disabled, or erased for an erasure, at
// an authority version above the event's, so that a minimum of it refuses what it was admitted for,
// and at the event's revision. Nobody can sign in as it, because its link to a subject is lost.
func Recorded(event Event) Principal {
	state := Disabled
	if event.Kind == PrincipalErased {
		state = Erased
	}
	return Principal{
		ID:               event.Principal,
		State:            state,
		AuthorityVersion: event.AuthorityVersion + 1,
		Revision:         event.Revision,
		LimitKey:         newLimitKey(),
	}
}

// Reapply returns the principal after an event of its own that the reading of Identity's own topic at
// start finds above its revision (Identity ADR 0008): the event's revision, the higher of the two
// authority versions, and the event's change of state, of which an event of the kind Unknown has none.
// recorded tells whether the reading recorded the principal because the database did not know it; such
// a principal stays disabled, because nobody can sign in as it any more, and its authority version
// stays above every event's.
func (p Principal) Reapply(event Event, recorded bool) Principal {
	p.Revision = event.Revision
	version := event.AuthorityVersion
	if recorded {
		// Above every version that the lost principal was admitted at, as Recorded is.
		version++
	}
	p.AuthorityVersion = max(p.AuthorityVersion, version)
	switch event.Kind {
	case PrincipalDisabled:
		if p.State == Active {
			p.State = Disabled
		}
	case PrincipalEnabled:
		if p.State == Disabled && !recorded {
			p.State = Active
		}
	case PrincipalErased:
		p = p.Erase()
	}
	return p
}

// AccountState is what Keycloak's account of a principal must be, as Identity's state leads (Identity
// ADR 0003).
type AccountState int

// The states of a principal's account at Keycloak.
const (
	// AccountEnabled is an enabled account, of an active principal.
	AccountEnabled AccountState = iota + 1
	// AccountDisabled is a disabled account without login sessions, of a disabled principal, also
	// while its erasure waits for the registered domain services.
	AccountDisabled
	// AccountDeleted is no account at all, of an erased principal, or of one whose erasure deletes
	// the account once the principal is disabled strictly (design section 07).
	AccountDeleted
)

// AccountState returns what Keycloak's account of the principal must be.
func (p Principal) AccountState() AccountState {
	switch p.State {
	case Erased:
		return AccountDeleted
	case Disabled:
		return AccountDisabled
	}
	return AccountEnabled
}

// Described reports whether Identity holds the principal's name and address. It holds none of an
// erased principal, whose erasure removed them, nor of a principal that the reading of Identity's own
// topic recorded after a restore, which never had them at Identity (Identity ADR 0008).
func (p Principal) Described() bool {
	return p.State != Erased && p.Address != ""
}
