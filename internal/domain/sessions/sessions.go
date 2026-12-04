// Package sessions is a browser's session at Identity and the sign-in attempt that leads to it (design
// section 04). A cookie carries a random secret, of which Identity stores only the digest.
package sessions

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// NewSecret returns a random 256-bit value, as a cookie carries it.
func NewSecret() string {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	return base64.RawURLEncoding.EncodeToString(secret)
}

// Digest is what Identity stores of a secret.
func Digest(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// EndCause is why a session ended, which its record keeps (design section 08).
type EndCause string

// The causes of a session's end (design section 04).
const (
	SignedOut           EndCause = "sign_out"
	LoggedOutAtKeycloak EndCause = "back_channel_logout"
	PastItsLimit        EndCause = "limit"
	// Revoked is the disable or the erasure of the session's principal (design section 07).
	Revoked EndCause = "revocation"
	// Restored is an ending that the reading of Identity's own topic at start re-applies after a
	// restore (Identity ADR 0008).
	Restored EndCause = "restore"
)

// The limits of a session (design section 04). Both are provisional values.
const (
	// IdleLimit ends a session after that long without a request.
	IdleLimit = time.Hour
	// AbsoluteLimit ends a session that long after its sign-in in any case.
	AbsoluteLimit = 12 * time.Hour
	// SeenInterval is the shortest time between two writes of the time a session was last seen, so
	// that admission writes at most once in that time for a session in use.
	SeenInterval = 5 * time.Minute
)

// Session is one browser's session of a principal.
type Session struct {
	// ID travels in the internal token as its sid. It is not the cookie's value.
	ID        string
	Principal string
	// LoginSession is Keycloak's login-session identifier, the sid of its ID token.
	LoginSession string
	SignedInAt   time.Time
	// LastSeenAt is the time of the request that admission last recorded.
	LastSeenAt time.Time
}

// New returns the session that a sign-in of principal at now starts.
func New(principal, loginSession string, now time.Time) Session {
	return Session{ID: rand.Text(), Principal: principal, LoginSession: loginSession, SignedInAt: now, LastSeenAt: now}
}

// Overdue reports whether the session has passed its idle limit or its absolute limit at now, so that
// it must end.
func (s Session) Overdue(now time.Time) bool {
	return !now.Before(s.LastSeenAt.Add(IdleLimit)) || !now.Before(s.SignedInAt.Add(AbsoluteLimit))
}

// SeenDue reports whether a request at now must record that the session was seen, because the last
// record is at least SeenInterval old.
func (s Session) SeenDue(now time.Time) bool {
	return !now.Before(s.LastSeenAt.Add(SeenInterval))
}

// OverdueCutoffs are the times before which a session's last request, or its sign-in, makes it
// overdue at now, as a query of all sessions compares them.
func OverdueCutoffs(now time.Time) (lastSeen, signedIn time.Time) {
	return now.Add(-IdleLimit), now.Add(-AbsoluteLimit)
}

// CrossSite reports whether a request breaks the cross-site rule (design section 04, ADR 0051): it
// carries an Origin that is not applicationOrigin, or it has an unsafe method and no Origin. A nil
// origin is a request without the header. A WebSocket handshake always carries one.
func CrossSite(origin *string, method, applicationOrigin string) bool {
	if origin == nil {
		return !safe(method)
	}
	return *origin != applicationOrigin
}

// safe reports whether method is safe in the sense of RFC 9110, section 9.2.1.
func safe(method string) bool {
	switch method {
	case "GET", "HEAD", "OPTIONS", "TRACE":
		return true
	}
	return false
}

// AttemptLifetime is how long a sign-in attempt can be completed.
const AttemptLifetime = 10 * time.Minute

// ErrInvalidReturnPath is a return path that is not a path of the application origin, or that is
// longer than MaxReturnPath.
var ErrInvalidReturnPath = errors.New("the return path is not a path of the application origin")

// MaxReturnPath is the most characters that a return path holds, the maxLength of returnTo in
// Identity's contract. An attempt keeps its path in the database until it expires.
const MaxReturnPath = 2048

// Attempt is one sign-in that a browser started: the state that Keycloak hands back, the PKCE
// verifier, the nonce that the ID token must carry, and the path to return to. It is used once.
type Attempt struct {
	State, Verifier, Nonce, ReturnPath string
	ExpiresAt                          time.Time
}

// NewAttempt starts a sign-in at now that returns to returnPath, or to / when it is empty.
func NewAttempt(returnPath string, now time.Time) (Attempt, error) {
	if returnPath == "" {
		returnPath = "/"
	}
	if utf8.RuneCountInString(returnPath) > MaxReturnPath || !ownPath(returnPath) {
		return Attempt{}, ErrInvalidReturnPath
	}
	return Attempt{
		State:      NewSecret(),
		Verifier:   NewSecret(),
		Nonce:      NewSecret(),
		ReturnPath: returnPath,
		ExpiresAt:  now.Add(AttemptLifetime),
	}, nil
}

// Expired reports whether the attempt can no longer be completed at now.
func (a Attempt) Expired(now time.Time) bool {
	return !now.Before(a.ExpiresAt)
}

// ownPath reports whether p is a path of the application origin, so that a redirect to it stays on
// that origin: one leading slash, no backslash that a browser reads as one, and no scheme or host.
func ownPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n\t") {
		return false
	}
	u, err := url.Parse(p)
	return err == nil && u.Scheme == "" && u.Host == "" && u.User == nil
}
