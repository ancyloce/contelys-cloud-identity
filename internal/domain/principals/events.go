package principals

// EventKind names an event of the principal family (design section 08).
type EventKind int

// The events of the principal family.
const (
	// PrincipalRegistered is the first sign-in that created the principal.
	PrincipalRegistered EventKind = iota + 1
	// SessionEnded is a session of the principal that ended, for any cause.
	SessionEnded
	// PrincipalDisabled is a disable that committed, or the disable with which an erasure starts.
	PrincipalDisabled
	// PrincipalEnabled is an enable that committed.
	PrincipalEnabled
	// PrincipalErased is an erasure that completed.
	PrincipalErased
	// Unknown is an event of a type that this version of Identity does not know, which a later version
	// published and the reading of Identity's own topic at start finds. It carries what every event
	// carries, and Identity never publishes it.
	Unknown
)

// Event is a change of a principal that the principal family publishes. Every event raises the
// principal's revision (Q24 of the plan), and carries the principal's authority version and revision
// after the change, never an address, a name or a credential.
type Event struct {
	Kind                       EventKind
	Principal                  string
	AuthorityVersion, Revision int64
	// Session is the session's identifier of a SessionEnded, which the internal token's sid carries.
	Session string
}
