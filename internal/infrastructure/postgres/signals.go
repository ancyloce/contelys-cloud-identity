package postgres

import (
	"context"
	"time"
)

// State is what Identity's signals report of the database (design section 12).
type State struct {
	// LiveSessions counts the sessions that have not ended.
	LiveSessions int64
	// OldestOperation is the age of the oldest operation in progress, or 0 without one.
	OldestOperation time.Duration
	// AcknowledgementsMissing counts, by the slug of each registered domain service that owes any, the
	// acknowledgements that operations in progress still wait for.
	AcknowledgementsMissing map[string]int64
}

// State reads the state that the signals report.
func (d *Database) State(ctx context.Context) (State, error) {
	row, err := d.queries.ReadState(ctx)
	if err != nil {
		return State{}, err
	}
	missing, err := d.queries.CountMissingAcknowledgements(ctx)
	if err != nil {
		return State{}, err
	}
	state := State{
		LiveSessions:            row.LiveSessions,
		OldestOperation:         time.Duration(row.OldestOperationSeconds * float64(time.Second)),
		AcknowledgementsMissing: make(map[string]int64, len(missing)),
	}
	for _, service := range missing {
		state.AcknowledgementsMissing[service.Target] = service.Missing
	}
	return state, nil
}
