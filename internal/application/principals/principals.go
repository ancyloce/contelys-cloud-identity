// Package principals answers what a caller may read of its own principal (design section 10): the
// route /me.
package principals

import (
	"context"
	"errors"

	model "github.com/ancyloce/contelys-cloud-identity/internal/domain/principals"
)

// ErrUnknown is a caller whose principal is unknown or may not use the application.
var ErrUnknown = errors.New("no active principal")

// Store finds a principal by its identifier, and reports false when there is none.
type Store interface {
	Find(ctx context.Context, id string) (model.Principal, bool, error)
}

// Service is the use case of a caller's own principal.
type Service struct {
	Store Store
}

// Me returns the principal that an internal token names, with its name and address, or ErrUnknown
// when it is unknown or not active.
func (s Service) Me(ctx context.Context, id string) (model.Principal, error) {
	principal, found, err := s.Store.Find(ctx, id)
	if err != nil {
		return model.Principal{}, err
	}
	if !found || principal.State != model.Active {
		return model.Principal{}, ErrUnknown
	}
	return principal, nil
}
