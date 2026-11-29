// Package principals answers what a caller may read of principals: its own, on the route /me (design
// section 10), and those of a lookup by another deployable (design section 08).
package principals

import (
	"context"
	"errors"

	model "github.com/ancyloce/contelys-cloud-identity/internal/domain/principals"
)

// ErrUnknown is a caller whose principal is unknown or may not use the application.
var ErrUnknown = errors.New("no active principal")

// Store finds principals by their identifiers: one, reporting false when there is none, or those of
// several that exist, in any order.
type Store interface {
	Find(ctx context.Context, id string) (model.Principal, bool, error)
	FindAll(ctx context.Context, ids []string) ([]model.Principal, error)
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

// Lookup is the answer to a lookup: each principal found, in the order of the request, and the
// identifiers of the request that name none.
type Lookup struct {
	Found   []model.Principal
	Unknown []string
}

// LookUp answers each of ids, distinct identifiers, once: in Found with its principal, whose name and
// address an erased principal no longer has, or in Unknown.
func (s Service) LookUp(ctx context.Context, ids []string) (Lookup, error) {
	found, err := s.Store.FindAll(ctx, ids)
	if err != nil {
		return Lookup{}, err
	}
	byID := make(map[string]model.Principal, len(found))
	for _, principal := range found {
		byID[principal.ID] = principal
	}
	lookup := Lookup{Found: []model.Principal{}, Unknown: []string{}}
	for _, id := range ids {
		if principal, ok := byID[id]; ok {
			lookup.Found = append(lookup.Found, principal)
		} else {
			lookup.Unknown = append(lookup.Unknown, id)
		}
	}
	return lookup, nil
}
