// Package admission decides, for every request on a route that is not anonymous, whether its caller is
// admitted, from the current state in the database and never from a cache (design section 05,
// Identity ADR 0004).
package admission

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ancyloce/contelys-cloud-identity/internal/application/tokens"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/principals"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/sessions"
)

// The refusals of admission, in the order in which admission decides (design section 05). Any other
// error means that Identity cannot decide, and nothing is admitted.
var (
	// ErrCrossSite is a request that breaks the cross-site rule.
	ErrCrossSite = errors.New("the request breaks the cross-site rule")
	// ErrNoSession is a request without a session that admits it: no cookie, or a cookie that is no
	// session's value, or a session that has ended or passed one of its limits.
	ErrNoSession = errors.New("no session that admits the request")
	// ErrNotActive is a session whose principal is disabled or erased.
	ErrNotActive = errors.New("the principal is not active")
)

// Deadline is how long admission may take. When it passes, admission answers that it cannot decide,
// and never admits late (design section 05). It is a provisional value.
const Deadline = 250 * time.Millisecond

// The largest internal token and limit key that Identity's contract allows, which Edge's limits on the
// headers of an answer rely on (design section 05).
const (
	InternalTokenMaxBytes = 1024
	LimitKeyMaxBytes      = 64
)

// Found is a session that has not ended, with what admission needs of its principal.
type Found struct {
	Session   sessions.Session
	Principal principals.Principal
}

// Sessions reads the sessions as admission needs them.
type Sessions interface {
	// Find returns the session of a cookie's value that has not ended, with its principal, or
	// ErrNoSession.
	Find(ctx context.Context, cookie string) (Found, error)
	// Seen records that the session of a cookie's value was seen at now, unless a record within
	// sessions.SeenInterval before now exists already.
	Seen(ctx context.Context, cookie string, now time.Time) error
}

// Request is what Edge forwards about the request that it authenticates.
type Request struct {
	// Cookie is the value of the session cookie, or "" without one.
	Cookie string
	// Origin is the request's Origin header, or nil when it carries none.
	Origin *string
	// Method is the request's method, and RequestID the request ID that Edge set.
	Method, RequestID string
}

// Admitted is what an admitted request carries on: the internal token in place of the cookie, and the
// caller's limit key.
type Admitted struct {
	Token, LimitKey string
}

// Service is the use case of admission.
type Service struct {
	Sessions Sessions
	Tokens   tokens.Signer
	// ApplicationOrigin is the origin of the authoring app, the one origin that the cross-site rule
	// admits.
	ApplicationOrigin string
	Now               func() time.Time
}

// Admit decides for one request within Deadline, in the order of design section 05: the cross-site
// rule, the session, the principal. It returns the internal token and the limit key of an admitted
// request, one of the refusals above, or another error when it cannot decide in time.
func (s Service) Admit(ctx context.Context, request Request) (Admitted, error) {
	ctx, cancel := context.WithTimeout(ctx, Deadline)
	defer cancel()
	if sessions.CrossSite(request.Origin, request.Method, s.ApplicationOrigin) {
		return Admitted{}, ErrCrossSite
	}
	if request.Cookie == "" {
		return Admitted{}, ErrNoSession
	}
	found, err := s.Sessions.Find(ctx, request.Cookie)
	if err != nil {
		return Admitted{}, err
	}
	now := s.Now()
	if found.Session.Overdue(now) {
		return Admitted{}, ErrNoSession
	}
	if found.Principal.State != principals.Active {
		return Admitted{}, ErrNotActive
	}
	if found.Session.SeenDue(now) {
		if err := s.Sessions.Seen(ctx, request.Cookie, now); err != nil {
			return Admitted{}, err
		}
	}
	token, err := s.Tokens.SignInternal(tokens.Internal{
		Principal:        found.Principal.ID,
		Session:          found.Session.ID,
		AuthorityVersion: found.Principal.AuthorityVersion,
		RequestID:        request.RequestID,
		IssuedAt:         now,
		Expiry:           now.Add(tokens.InternalLifetime),
	})
	if err != nil {
		return Admitted{}, err
	}
	if len(token) > InternalTokenMaxBytes || len(found.Principal.LimitKey) > LimitKeyMaxBytes {
		return Admitted{}, fmt.Errorf("the internal token has %d bytes and the limit key %d, beyond the contract's limits",
			len(token), len(found.Principal.LimitKey))
	}
	// A decision that the deadline overtook is never admitted late.
	if err := ctx.Err(); err != nil {
		return Admitted{}, err
	}
	return Admitted{Token: token, LimitKey: found.Principal.LimitKey}, nil
}
