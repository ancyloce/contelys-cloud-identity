// Package registrations holds the rules of a registration request (design section 03): what counts as
// one address, the limit of requests for one address, and how long an account that was never verified
// is kept. The record of a request holds only the digest of its address; the job that creates the
// account holds the address until River removes the finished job (design section 03).
package registrations

import (
	"crypto/sha256"
	"errors"
	"net/mail"
	"strings"
	"time"
)

// The provisional values of design section 03.
const (
	// Limit is how many requests for one address within Window have an effect.
	Limit = 3
	// Window is the time over which Limit counts, and how long a request is kept.
	Window = time.Hour
	// UnverifiedLifetime is how long an account whose address was never verified is kept.
	UnverifiedLifetime = 7 * 24 * time.Hour
)

// MaxAddressBytes is the longest address that Identity's contract accepts.
const MaxAddressBytes = 254

// ErrInvalidAddress is a value that is not one address.
var ErrInvalidAddress = errors.New("the value is not one address")

// Normalize returns address as Keycloak keeps it, in lower case, or ErrInvalidAddress when it is not
// one bare address of at most MaxAddressBytes: no name, no comment, no list and no surrounding space.
func Normalize(address string) (string, error) {
	if address == "" || len(address) > MaxAddressBytes {
		return "", ErrInvalidAddress
	}
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed.Name != "" || parsed.Address != address {
		return "", ErrInvalidAddress
	}
	local, domain, _ := strings.Cut(address, "@")
	if local == "" || !strings.Contains(domain, ".") {
		return "", ErrInvalidAddress
	}
	return strings.ToLower(address), nil
}

// Digest is what Identity stores of a normalized address, to count its requests.
func Digest(normalized string) []byte {
	sum := sha256.Sum256([]byte(normalized))
	return sum[:]
}
