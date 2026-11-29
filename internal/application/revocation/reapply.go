package revocation

import (
	"context"
	"time"

	"github.com/ancyloce/contelys-cloud-identity/internal/domain/operations"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/principals"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/sessions"
)

// Reapplied is what the reading of Identity's own topic at start found and did: how many events it
// read, how many it applied, how many principals it recorded because the database did not know them,
// and how many operations it recorded.
type Reapplied struct {
	Events, Applied, Recorded, Operations int
}

// Reapply applies events, Identity's own events that its topic holds after the last position that its
// database recorded as published, in their order, in one transaction (Identity ADR 0008). Without a
// restore there are none. An event whose revision is not above its principal's changes nothing, so a
// second reading is harmless. An event about a principal that the database does not know records the
// principal as disabled, or as erased, because it was registered after the restore point. Each applied
// SessionEnded ends its session again, and each PrincipalDisabled and PrincipalErased every session of
// its principal. Then, for each principal that the reading changed so that Keycloak or a registered
// domain service may hold an older state, an operation with the restore as its reason brings them back
// to Identity's state and installs the minimum again. No event is published, because the topic holds
// them all already.
func (s Service) Reapply(ctx context.Context, events []principals.Event) (Reapplied, error) {
	if len(events) == 0 {
		return Reapplied{}, nil
	}
	var result Reapplied
	err := s.Store.Atomically(ctx, func(tx Tx) error {
		result = Reapplied{Events: len(events)}
		now := s.Now()
		// changes holds what the reading changed of each principal, and changed the principals in the
		// order of their first change.
		changes := map[string]change{}
		var changed []string
		for _, event := range events {
			principal, _, found, err := tx.Lock(ctx, event.Principal)
			if err != nil {
				return err
			}
			if !found {
				if err := tx.Insert(ctx, principals.Recorded(event)); err != nil {
					return err
				}
				changes[event.Principal] = change{recorded: true}
				changed = append(changed, event.Principal)
				result.Recorded++
				continue
			}
			if event.Revision <= principal.Revision {
				continue
			}
			first, seen := changes[principal.ID]
			if !seen {
				first = change{before: principal}
				changes[principal.ID] = first
				changed = append(changed, principal.ID)
			}
			next := principal.Reapply(event, first.recorded)
			if err := tx.Save(ctx, next); err != nil {
				return err
			}
			if err := tx.SetRevision(ctx, next.ID, next.Revision); err != nil {
				return err
			}
			if err := endAgain(ctx, tx, event, now); err != nil {
				return err
			}
			result.Applied++
		}
		for _, id := range changed {
			principal, _, _, err := tx.Lock(ctx, id)
			if err != nil {
				return err
			}
			kind, needed := operations.Restoring(changes[id].before, changes[id].recorded, principal)
			if !needed {
				continue
			}
			operation := operations.New(kind, id, operations.Restorer, operations.RestoreReason, s.Registered, now)
			if err := tx.Record(ctx, operation); err != nil {
				return err
			}
			if err := schedule(ctx, tx, operation); err != nil {
				return err
			}
			result.Operations++
		}
		return nil
	})
	if err != nil {
		return Reapplied{}, err
	}
	return result, nil
}

// change is what the reading changed of one principal: its state before the reading's first change,
// unless the reading recorded it because the database did not know it.
type change struct {
	before   principals.Principal
	recorded bool
}

// endAgain ends the sessions that an applied event ended before the restore.
func endAgain(ctx context.Context, tx Tx, event principals.Event, now time.Time) error {
	switch event.Kind {
	case principals.SessionEnded:
		return tx.EndSession(ctx, event.Session, now, sessions.Restored)
	case principals.PrincipalDisabled, principals.PrincipalErased:
		_, err := tx.EndSessions(ctx, event.Principal, now, sessions.Restored)
		return err
	}
	return nil
}
