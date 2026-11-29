package principals

// EventKind names an event of the principal family (design section 08).
type EventKind int

// The events of the principal family that Identity publishes so far. The disable, enable and erasure
// of T17 to T19 add theirs.
const (
	// Registered is the first sign-in that created the principal.
	Registered EventKind = iota + 1
	// SessionEnded is a session of the principal that ended, for any cause.
	SessionEnded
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
