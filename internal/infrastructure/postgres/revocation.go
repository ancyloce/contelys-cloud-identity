package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/ancyloce/contelys-cloud-identity/internal/application/revocation"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/operations"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/principals"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/sessions"
	"github.com/ancyloce/contelys-cloud-identity/internal/infrastructure/postgres/gen"
)

// Revocation is the store of the operations on a whole principal.
type Revocation struct {
	db   *Database
	jobs Jobs
}

var _ revocation.Store = Revocation{}

// Revocation returns the store of the operations, which inserts their jobs through jobs.
func (d *Database) Revocation(jobs Jobs) Revocation { return Revocation{db: d, jobs: jobs} }

// Atomically runs work in one transaction.
func (r Revocation) Atomically(ctx context.Context, work func(revocation.Tx) error) error {
	return r.db.atomically(ctx, func(tx pgx.Tx, queries *gen.Queries) error {
		return work(revocationTx{transaction{tx: tx, queries: queries, jobs: r.jobs}})
	})
}

// revocationTx is the store of the operations inside one transaction.
type revocationTx struct{ transaction }

// Lock locks the principal's row and returns it.
func (t revocationTx) Lock(ctx context.Context, id string) (principals.Principal, bool, error) {
	row, err := t.queries.LockPrincipal(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return principals.Principal{}, false, nil
	}
	if err != nil {
		return principals.Principal{}, false, err
	}
	return principal(row.Principal), true, nil
}

// Erasing reports whether an erasure of principal is recorded.
func (t revocationTx) Erasing(ctx context.Context, principal string) (bool, error) {
	return t.queries.ErasureRecorded(ctx, gen.ErasureRecordedParams{PrincipalID: principal, Erase: string(operations.Erase)})
}

// Save writes the principal's state, authority version, name and address; an empty name or address is
// none, as an erased principal has.
func (t revocationTx) Save(ctx context.Context, p principals.Principal) error {
	return t.queries.SavePrincipal(ctx, gen.SavePrincipalParams{
		ID: p.ID, State: string(p.State), AuthorityVersion: p.AuthorityVersion, Name: optional(p.Name), Address: optional(p.Address),
	})
}

// EndSessions ends every session of principal that has not ended.
func (t revocationTx) EndSessions(ctx context.Context, principal string, now time.Time, cause sessions.EndCause) ([]sessions.Session, error) {
	rows, err := t.queries.EndPrincipalSessions(ctx, gen.EndPrincipalSessionsParams{PrincipalID: principal, Now: timestamp(now), Cause: text(string(cause))})
	return ended(rows, err, func(r gen.EndPrincipalSessionsRow) gen.EndOverdueSessionsRow { return gen.EndOverdueSessionsRow(r) })
}

// EndSession ends the session that id names, unless it has ended.
func (t revocationTx) EndSession(ctx context.Context, id string, now time.Time, cause sessions.EndCause) error {
	_, err := t.queries.EndSession(ctx, gen.EndSessionParams{ID: id, Now: timestamp(now), Cause: text(string(cause))})
	return err
}

// Insert writes a principal that the database does not know, without a name or an address.
func (t revocationTx) Insert(ctx context.Context, p principals.Principal) error {
	return t.queries.InsertPrincipal(ctx, gen.InsertPrincipalParams{
		ID: p.ID, State: string(p.State), AuthorityVersion: p.AuthorityVersion, Revision: p.Revision,
		Name: optional(p.Name), Address: optional(p.Address), LimitKey: p.LimitKey,
	})
}

// SetRevision raises the principal's revision to revision.
func (t revocationTx) SetRevision(ctx context.Context, id string, revision int64) error {
	return t.queries.SetRevision(ctx, gen.SetRevisionParams{ID: id, Revision: revision})
}

// Record writes the operation, its steps, all pending, and its audit record.
func (t revocationTx) Record(ctx context.Context, operation operations.Operation) error {
	if err := t.queries.InsertOperation(ctx, gen.InsertOperationParams{
		ID: operation.ID, Kind: string(operation.Kind), PrincipalID: operation.Principal,
		Operator: operation.Operator, Reason: operation.Reason, StartedAt: timestamp(operation.StartedAt),
		InProgress: string(operations.InProgress),
	}); err != nil {
		return err
	}
	for _, step := range operation.Steps {
		if err := t.queries.InsertOperationStep(ctx, gen.InsertOperationStepParams{
			OperationID: operation.ID, Kind: string(step.Kind), Target: step.Target, Pending: string(operations.Pending),
		}); err != nil {
			return err
		}
	}
	return t.queries.InsertAudit(ctx, gen.InsertAuditParams{
		RecordedAt: timestamp(operation.StartedAt), Actor: operation.Operator, Action: string(operation.Kind),
		PrincipalID: operation.Principal, Reason: operation.Reason, OperationID: text(operation.ID),
	})
}

// Schedule inserts job unless a job with the same arguments waits or runs already, so that a step's
// job that is repeated is never inserted twice.
func (t revocationTx) Schedule(ctx context.Context, job revocation.Job) error {
	_, err := t.jobs.InsertTx(ctx, t.tx, job, &river.InsertOpts{UniqueOpts: unique})
	return err
}

// unique makes a job unique by its arguments among the jobs that wait or run, River's states before a
// job's end.
var unique = river.UniqueOpts{ByArgs: true, ByState: []rivertype.JobState{
	rivertype.JobStateAvailable, rivertype.JobStatePending, rivertype.JobStateRetryable,
	rivertype.JobStateRunning, rivertype.JobStateScheduled,
}}

// optional is s, or no value when it is empty.
func optional(s string) pgtype.Text { return pgtype.Text{String: s, Valid: s != ""} }

// Operation returns the operation that id names with its pending steps, and false when no operation in
// progress has that id.
func (r Revocation) Operation(ctx context.Context, id string) (revocation.Progress, bool, error) {
	row, err := r.db.queries.FindOperation(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return revocation.Progress{}, false, nil
	}
	if err != nil || operations.State(row.State) != operations.InProgress {
		return revocation.Progress{}, false, err
	}
	pending, err := pendingSteps(ctx, r.db.queries, id)
	if err != nil {
		return revocation.Progress{}, false, err
	}
	return revocation.Progress{Operation: operation(gen.LockOperationRow(row)), Pending: pending}, true, nil
}

// Principal returns the principal that id names and its account at Keycloak, the subject of its link
// from issuer.
func (r Revocation) Principal(ctx context.Context, id, issuer string) (principals.Principal, string, error) {
	row, err := r.db.queries.FindPrincipalAccount(ctx, gen.FindPrincipalAccountParams{ID: id, Issuer: issuer})
	if err != nil {
		return principals.Principal{}, "", err
	}
	return principal(row.Principal), row.Account, nil
}

// InProgress returns the operations in progress with their pending steps, the oldest first.
func (r Revocation) InProgress(ctx context.Context) ([]revocation.Progress, error) {
	rows, err := r.db.queries.PendingSteps(ctx, gen.PendingStepsParams{
		InProgress: string(operations.InProgress), Pending: string(operations.Pending),
	})
	if err != nil {
		return nil, err
	}
	var progress []revocation.Progress
	for _, row := range rows {
		if len(progress) == 0 || progress[len(progress)-1].Operation.ID != row.ID {
			progress = append(progress, revocation.Progress{Operation: operations.Operation{
				ID: row.ID, Kind: operations.Kind(row.Kind), Principal: row.PrincipalID, StartedAt: row.StartedAt.Time,
			}})
		}
		last := &progress[len(progress)-1]
		last.Pending = append(last.Pending, operations.Step{Kind: operations.StepKind(row.StepKind), Target: row.Target})
	}
	return progress, nil
}

// Linked returns the principals linked to accounts, subjects of issuer, by account.
func (r Revocation) Linked(ctx context.Context, issuer string, accounts []string) (map[string]principals.Principal, error) {
	rows, err := r.db.queries.LinkedPrincipals(ctx, gen.LinkedPrincipalsParams{Issuer: issuer, Subjects: accounts})
	if err != nil {
		return nil, err
	}
	linked := make(map[string]principals.Principal, len(rows))
	for _, row := range rows {
		linked[row.Subject] = principal(row.Principal)
	}
	return linked, nil
}

// LockOperation locks the operation that id names, and reports whether it is in progress.
func (t revocationTx) LockOperation(ctx context.Context, id string) (operations.Operation, bool, error) {
	row, err := t.queries.LockOperation(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return operations.Operation{}, false, nil
	}
	if err != nil {
		return operations.Operation{}, false, err
	}
	return operation(row), operations.State(row.State) == operations.InProgress, nil
}

// AccountDone marks the operation's Keycloak step done, which acknowledges no minimum.
func (t revocationTx) AccountDone(ctx context.Context, operation string, now time.Time) error {
	return t.markDone(ctx, operation, operations.AccountStep, pgtype.Int8{}, now)
}

// Acknowledged marks the minimum step of deployable done, with the minimum that it acknowledged.
func (t revocationTx) Acknowledged(ctx context.Context, operation, deployable string, minimum int64, now time.Time) error {
	step := operations.Step{Kind: operations.Minimum, Target: deployable}
	return t.markDone(ctx, operation, step, pgtype.Int8{Int64: minimum, Valid: true}, now)
}

// markDone marks the operation's step done at now, unless it is done already, with acknowledged.
func (t revocationTx) markDone(ctx context.Context, operation string, step operations.Step, acknowledged pgtype.Int8, now time.Time) error {
	return t.queries.MarkStepDone(ctx, gen.MarkStepDoneParams{
		OperationID: operation, Kind: string(step.Kind), Target: step.Target, Acknowledged: acknowledged, Now: timestamp(now),
		Done: string(operations.Done), Pending: string(operations.Pending),
	})
}

// Pending returns the operation's pending steps, its Keycloak step first.
func (t revocationTx) Pending(ctx context.Context, operation string) ([]operations.Step, error) {
	return pendingSteps(ctx, t.queries, operation)
}

// pendingSteps reads the operation's pending steps, its Keycloak step first.
func pendingSteps(ctx context.Context, queries *gen.Queries, operation string) ([]operations.Step, error) {
	rows, err := queries.PendingStepsOf(ctx, gen.PendingStepsOfParams{OperationID: operation, Pending: string(operations.Pending)})
	if err != nil {
		return nil, err
	}
	steps := make([]operations.Step, 0, len(rows))
	for _, row := range rows {
		steps = append(steps, operations.Step{Kind: operations.StepKind(row.Kind), Target: row.Target})
	}
	return steps, nil
}

// Succeed marks the operation succeeded.
func (t revocationTx) Succeed(ctx context.Context, operation string, now time.Time) error {
	return t.queries.SucceedOperation(ctx, gen.SucceedOperationParams{
		ID: operation, Now: timestamp(now), Succeeded: string(operations.Succeeded), InProgress: string(operations.InProgress),
	})
}

// operation maps an operation's row.
func operation(row gen.LockOperationRow) operations.Operation {
	return operations.Operation{
		ID: row.ID, Kind: operations.Kind(row.Kind), Principal: row.PrincipalID,
		Operator: row.Operator, Reason: row.Reason, StartedAt: row.StartedAt.Time,
	}
}
