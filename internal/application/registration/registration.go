// Package registration registers a person with nothing but an address (design section 03, Identity
// ADR 0002). The route records the request and answers alike for every address, and a job creates the
// Keycloak account and has Keycloak send its link. No principal exists before the first sign-in.
package registration

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ancyloce/contelys-cloud-identity/internal/domain/registrations"
)

// Accounts are Keycloak's accounts, through its Admin API. Every command can be repeated (Identity ADR
// 0003).
type Accounts interface {
	// CreateAccount creates an enabled account whose username and address are address, unverified,
	// and returns its identifier. It returns false and no identifier when an account with the address
	// exists already, which Keycloak answers 409, and ErrRefused when Keycloak refuses the address.
	CreateAccount(ctx context.Context, address string) (id string, created bool, err error)
	// FindAccount returns the account whose username is exactly address, and false without one.
	FindAccount(ctx context.Context, address string) (Account, bool, error)
	// HasPassword reports whether the account holds a credential of type password.
	HasPassword(ctx context.Context, id string) (bool, error)
	// SendLink asks Keycloak to send its action email, whose link verifies the address and leads the
	// person to set a password and give their name.
	SendLink(ctx context.Context, id string) error
	// UnverifiedAccounts returns the accounts whose address was never verified and that were created
	// before createdBefore.
	UnverifiedAccounts(ctx context.Context, createdBefore time.Time) ([]Account, error)
	// DeleteAccount deletes an account, and succeeds when it is gone already.
	DeleteAccount(ctx context.Context, id string) error
}

// ErrRefused is an address that Keycloak refuses to create an account for. Repeating the creation
// cannot help.
var ErrRefused = errors.New("Keycloak refuses the address")

// Outcome is what the creation of one registration request did, by which Identity counts the creations
// (design section 12).
type Outcome string

// The outcomes of a creation: the link sent; no link, because the address's account is verified or
// holds a password; or no account, because Keycloak refuses the address.
const (
	LinkSent     Outcome = "link_sent"
	AccountInUse Outcome = "account_in_use"
	Refused      Outcome = "refused"
)

// Outcomes lists the outcomes of a creation.
var Outcomes = []Outcome{LinkSent, AccountInUse, Refused}

// Account is a Keycloak account, as registration needs it.
type Account struct {
	ID       string
	Verified bool
	Created  time.Time
}

// Store is Identity's database as registration uses it. Atomically runs work in one transaction, which
// commits when work returns nil. It runs work again when the database aborted the transaction to
// break a deadlock.
type Store interface {
	Atomically(ctx context.Context, work func(Tx) error) error
	// DeleteRequestsBefore removes the registration requests recorded before cutoff.
	DeleteRequestsBefore(ctx context.Context, cutoff time.Time) error
}

// Job is work that a job of Identity carries out after the transaction that records it commits. Its
// Kind names it among Identity's jobs.
type Job interface {
	Kind() string
}

// Tx is Identity's database inside one transaction.
type Tx interface {
	// CountRequests takes the lock of the requests for digest until the transaction ends, so that
	// the requests for one address are counted one at a time, and returns how many were recorded at
	// or after since.
	CountRequests(ctx context.Context, digest []byte, since time.Time) (int, error)
	// RecordRequest records a request for digest at now.
	RecordRequest(ctx context.Context, digest []byte, now time.Time) error
	// Schedule records job, which a job of Identity carries out once the transaction commits.
	Schedule(ctx context.Context, job Job) error
}

// Creation is the job that creates the account of one registration request and has Keycloak send its
// link.
type Creation struct {
	Address string `json:"address"`
}

// Kind names the job.
func (Creation) Kind() string { return "create_account" }

// Expiry is the periodic job that removes the registration requests older than the limit's window,
// and the accounts that were never verified within their lifetime.
type Expiry struct{}

// Kind names the job.
func (Expiry) Kind() string { return "registration_expiry" }

// Service is the use case of registration.
type Service struct {
	Store    Store
	Accounts Accounts
	Now      func() time.Time
}

// Register accepts a request for address. It returns registrations.ErrInvalidAddress for a value that
// is not one address, and otherwise answers alike whether or not the address has an account: within
// the limit it records the request and the job that creates the account, and beyond it does nothing
// (design section 03).
func (s Service) Register(ctx context.Context, address string) error {
	normalized, err := registrations.Normalize(address)
	if err != nil {
		return err
	}
	digest := registrations.Digest(normalized)
	now := s.Now()
	return s.Store.Atomically(ctx, func(tx Tx) error {
		count, err := tx.CountRequests(ctx, digest, now.Add(-registrations.Window))
		if err != nil || count >= registrations.Limit {
			return err
		}
		if err := tx.RecordRequest(ctx, digest, now); err != nil {
			return err
		}
		return tx.Schedule(ctx, Creation{Address: normalized})
	})
}

// Create carries out one registration request, the work of Creation, and returns its outcome. It
// creates the account and has Keycloak send the link. When an account with the address exists, which
// is also what a repeated creation finds after its first answer was lost, it sends the link again only
// while the account is unverified and holds no password, and otherwise sends nothing (design section
// 03). It returns ErrRefused when Keycloak refuses the address.
func (s Service) Create(ctx context.Context, job Creation) (Outcome, error) {
	id, created, err := s.Accounts.CreateAccount(ctx, job.Address)
	if err != nil {
		return "", err
	}
	if created {
		return s.sendLink(ctx, id)
	}
	account, found, err := s.Accounts.FindAccount(ctx, job.Address)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("Keycloak answered that the account exists, and then found none")
	}
	if account.Verified {
		return AccountInUse, nil
	}
	password, err := s.Accounts.HasPassword(ctx, account.ID)
	if err != nil {
		return "", err
	}
	if password {
		return AccountInUse, nil
	}
	return s.sendLink(ctx, account.ID)
}

// sendLink has Keycloak send the link of the account that id names.
func (s Service) sendLink(ctx context.Context, id string) (Outcome, error) {
	if err := s.Accounts.SendLink(ctx, id); err != nil {
		return "", err
	}
	return LinkSent, nil
}

// Expire removes the registration requests that the limit no longer counts, and deletes the accounts
// that were never verified within registrations.UnverifiedLifetime, the work of Expiry. Such an
// account has no principal, because a principal is created only at a first sign-in, from a verified
// address.
func (s Service) Expire(ctx context.Context) error {
	now := s.Now()
	if err := s.Store.DeleteRequestsBefore(ctx, now.Add(-registrations.Window)); err != nil {
		return err
	}
	accounts, err := s.Accounts.UnverifiedAccounts(ctx, now.Add(-registrations.UnverifiedLifetime))
	if err != nil {
		return err
	}
	for _, account := range accounts {
		if err := s.Accounts.DeleteAccount(ctx, account.ID); err != nil {
			return err
		}
	}
	return nil
}
