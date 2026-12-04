// Package tokens is what Identity signs, and the port through which the use cases sign it: the internal
// token of an admitted request (design section 05, ADR 0052), the workload token of a call with no user
// (design section 06, ADR 0040), and the keys that verify both.
package tokens

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"
)

// InternalLifetime is how long an internal token is valid.
const InternalLifetime = 60 * time.Second

// WorkloadLifetime is how long a workload token is valid, a provisional value (design section 06).
const WorkloadLifetime = 5 * time.Minute

// Self is Identity's slug, the caller of the workload tokens that it mints for its own calls.
const Self = "identity"

// Internal is the content of an internal token.
type Internal struct {
	// Principal is its sub, and Session its sid, the session's identifier.
	Principal, Session string
	// AuthorityVersion is the principal's authority version when the request was admitted.
	AuthorityVersion int64
	// RequestID is the request ID that Edge sent, which becomes the token's jti.
	RequestID        string
	IssuedAt, Expiry time.Time
}

// Workload is the content of a workload token.
type Workload struct {
	// Caller is the slug of the calling deployable, its sub, and Target the slug of the one deployable
	// that it may call, its aud.
	Caller, Target string
	// Operations are the operationId values that the target's access file permits the caller, sorted.
	Operations       []string
	IssuedAt, Expiry time.Time
}

// PublicKey is a key that verifies tokens, named by its key ID, with the typ of the tokens that it
// verifies, which the key set names for it so that a recipient accepts it for no other kind (ADR 0052).
type PublicKey struct {
	ID        string
	Key       ed25519.PublicKey
	TokenType string
}

// Signer signs tokens and publishes the keys that verify them.
type Signer interface {
	SignInternal(Internal) (string, error)
	SignWorkload(Workload) (string, error)
	PublicKeys() ([]PublicKey, error)
}

// KeySet is the use case of the key set: the keys that verify Identity's tokens, which any deployable
// reads without a token (design section 05).
type KeySet struct {
	Signer Signer
}

// Keys returns the keys of the key set.
func (k KeySet) Keys() ([]PublicKey, error) {
	return k.Signer.PublicKeys()
}

// slug is the form of a deployable's slug in Identity's contract and in the access files.
var slug = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// IsSlug reports whether s has the form of a deployable's slug.
func IsSlug(s string) bool { return slug.MatchString(s) }

// Pair is a calling deployable and the one target that it calls, by their slugs.
type Pair struct {
	Caller, Target string
}

// Permits holds, for each pair that an access file lists, the operationId values of the target that
// the caller may call, sorted. It is read from the access files of the installed set (Identity ADR
// 0009).
type Permits map[Pair][]string

// Digest is the SHA-256 digest of a deployable's secret, the only form of it that Identity holds.
type Digest [sha256.Size]byte

// MaxDigests is how many digests of its secret a deployable may have: two while its secret rotates,
// and one otherwise (design section 06).
const MaxDigests = 2

// UnmarshalText reads a digest in lowercase hex, its form in Identity's configuration.
func (d *Digest) UnmarshalText(text []byte) error {
	if len(text) != hex.EncodedLen(len(d)) || strings.ToLower(string(text)) != string(text) {
		return errors.New("a digest is SHA-256 in lowercase hex")
	}
	if _, err := hex.Decode(d[:], text); err != nil {
		return errors.New("a digest is SHA-256 in lowercase hex")
	}
	return nil
}

// ErrCredentialsInvalid is a request whose slug is unknown or whose secret is wrong.
var ErrCredentialsInvalid = errors.New("the slug is unknown or the secret is wrong")

// ErrTargetNotPermitted is a pair of caller and target for which no access file lists an operation.
var ErrTargetNotPermitted = errors.New("no access file lists an operation of the target for the caller")

// Issued is a signed workload token and the time when it expires.
type Issued struct {
	Token     string
	ExpiresAt time.Time
}

// Workloads is the use case of workload tokens, which Identity's own code mints (Identity ADR 0006).
type Workloads struct {
	Signer Signer
	// Secrets holds the digests of each deployable's secret by its slug: one, or two while its secret
	// rotates, either of which it accepts (design section 06).
	Secrets map[string][]Digest
	Permits Permits
	Now     func() time.Time
}

// Issue authenticates the deployable caller by its secret, and issues it a workload token for target
// that lists the operations that target's access file permits it. It returns ErrCredentialsInvalid or
// ErrTargetNotPermitted when it refuses. No secret authenticates Identity itself, whose tokens only its
// own process mints, with Own.
func (w Workloads) Issue(caller, secret, target string) (Issued, error) {
	if caller == Self || !w.authentic(caller, secret) {
		return Issued{}, ErrCredentialsInvalid
	}
	return w.mint(caller, target)
}

// Own mints in process the workload token of one of Identity's own calls to target, such as the
// installation of a minimum authority version (design section 06).
func (w Workloads) Own(target string) (Issued, error) {
	return w.mint(Self, target)
}

// authentic reports whether secret is caller's, by comparing its digest with each of caller's in
// constant time.
func (w Workloads) authentic(caller, secret string) bool {
	presented := Digest(sha256.Sum256([]byte(secret)))
	matched := 0
	for _, digest := range w.Secrets[caller] {
		matched |= subtle.ConstantTimeCompare(presented[:], digest[:])
	}
	return matched == 1
}

// mint signs the workload token of caller for target.
func (w Workloads) mint(caller, target string) (Issued, error) {
	operations := w.Permits[Pair{Caller: caller, Target: target}]
	if len(operations) == 0 {
		return Issued{}, ErrTargetNotPermitted
	}
	// A token's times are whole seconds, so that expiresAt in the answer repeats its exp.
	issuedAt := w.Now().Truncate(time.Second)
	token := Workload{Caller: caller, Target: target, Operations: operations, IssuedAt: issuedAt, Expiry: issuedAt.Add(WorkloadLifetime)}
	signed, err := w.Signer.SignWorkload(token)
	if err != nil {
		return Issued{}, err
	}
	return Issued{Token: signed, ExpiresAt: token.Expiry}, nil
}
