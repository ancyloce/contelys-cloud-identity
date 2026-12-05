// Package jobs is Identity's interface layer over River (the layout standard, "Structure of a domain
// service"): the job handlers that turn each of Identity's jobs into the call of its use case. River
// repeats a job that returns an error, so every use case that a job calls can be repeated (Identity
// ADR 0003).
package jobs

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/riverqueue/river"

	"github.com/ancyloce/contelys-cloud-identity/internal/application/registration"
	"github.com/ancyloce/contelys-cloud-identity/internal/application/revocation"
	"github.com/ancyloce/contelys-cloud-identity/internal/application/signin"
)

// UseCases are what Identity's jobs call.
type UseCases struct {
	SignIn       signin.Service
	Registration registration.Service
	Revocation   revocation.Steps
}

// KindKey is the key of a job's kind in Identity's log lines and the label of it in Identity's
// signals. The label job is Prometheus's own, of the target that it scrapes.
const KindKey = "job_kind"

// KeycloakCommandKinds are the kinds of the jobs whose repeated commands to Keycloak Identity counts
// (design section 12): those that send commands for one account or one login session, each run of
// which after the first repeats them, and the comparison, which repeats the commands of every account
// that it brings back to Identity's state.
var KeycloakCommandKinds = []string{
	registration.Creation{}.Kind(), signin.LoginSessionDeletion{}.Kind(), revocation.KeycloakCommands{}.Kind(),
	revocation.Comparison{}.Kind(),
}

// Repeated counts commands to Keycloak that a job of kind repeated.
type Repeated func(ctx context.Context, kind string, commands int)

// Created counts a creation of a registration request that finished, with its outcome.
type Created func(ctx context.Context, outcome registration.Outcome)

// Register adds a worker for each of Identity's jobs to workers. Every worker logs a run that fails
// with logger, inside the job's span, the operations' jobs log their acknowledgements and signals
// with it, repeated counts the commands that the jobs of KeycloakCommandKinds repeat, and created
// counts the creations of registration requests by their outcome.
func Register(workers *river.Workers, useCases UseCases, logger *slog.Logger, repeated Repeated, created Created) {
	add(workers, logger, &deleteLoginSession{signIn: useCases.SignIn, repeated: repeated})
	add(workers, logger, &sessionExpiry{signIn: useCases.SignIn})
	add(workers, logger, &createAccount{registration: useCases.Registration, repeated: repeated, created: created})
	add(workers, logger, &registrationExpiry{registration: useCases.Registration})
	add(workers, logger, &keycloakCommands{revocation: useCases.Revocation, logger: logger, repeated: repeated})
	add(workers, logger, &installMinimum{revocation: useCases.Revocation, logger: logger})
	add(workers, logger, &operationWatch{revocation: useCases.Revocation, logger: logger})
	add(workers, logger, &keycloakComparison{revocation: useCases.Revocation, logger: logger, repeated: repeated})
}

// add adds worker to workers, with a log line for each of its runs that fails.
func add[T river.JobArgs](workers *river.Workers, logger *slog.Logger, worker river.Worker[T]) {
	river.AddWorker(workers, river.Worker[T](logged[T]{Worker: worker, logger: logger}))
}

// logged is a worker whose failed run is a log line that Identity writes inside the job's span, so
// that the line carries the run's trace identifier and the error can be found from the trace. River
// reports the same failure in a line of its own, outside the span.
type logged[T river.JobArgs] struct {
	river.Worker[T]
	logger *slog.Logger
}

func (w logged[T]) Work(ctx context.Context, job *river.Job[T]) error {
	err := w.Worker.Work(ctx, job)
	if err != nil {
		w.logger.WarnContext(ctx, "a job's run failed", KindKey, job.Kind, "job_id", job.ID, "attempt", job.Attempt, "error", err)
	}
	return err
}

// commandTimeout bounds a job that calls out: one that sends commands to Keycloak, or that installs a
// minimum in a registered domain service.
const commandTimeout = 30 * time.Second

// expiryTimeout bounds the job that removes the registration requests that the limit no longer
// counts, and deletes their accounts.
const expiryTimeout = 5 * time.Minute

// repeats counts a run of job that repeats its commands to Keycloak: every attempt after the first.
func repeats[T river.JobArgs](ctx context.Context, repeated Repeated, job *river.Job[T]) {
	if job.Attempt > 1 {
		repeated(ctx, job.Kind, 1)
	}
}

type deleteLoginSession struct {
	river.WorkerDefaults[signin.LoginSessionDeletion]
	signIn   signin.Service
	repeated Repeated
}

func (w *deleteLoginSession) Timeout(*river.Job[signin.LoginSessionDeletion]) time.Duration {
	return commandTimeout
}

func (w *deleteLoginSession) Work(ctx context.Context, job *river.Job[signin.LoginSessionDeletion]) error {
	repeats(ctx, w.repeated, job)
	return w.signIn.DeleteLoginSession(ctx, job.Args)
}

type sessionExpiry struct {
	river.WorkerDefaults[signin.SessionExpiry]
	signIn signin.Service
}

func (w *sessionExpiry) Work(ctx context.Context, _ *river.Job[signin.SessionExpiry]) error {
	return w.signIn.Expire(ctx)
}

type createAccount struct {
	river.WorkerDefaults[registration.Creation]
	registration registration.Service
	repeated     Repeated
	created      Created
}

func (w *createAccount) Timeout(*river.Job[registration.Creation]) time.Duration {
	return commandTimeout
}

// Work creates the account of one request and counts its outcome. An address that Keycloak refuses is
// counted as refused and cancelled, because repeating it cannot help. A run that fails otherwise
// counts nothing, and runs again.
func (w *createAccount) Work(ctx context.Context, job *river.Job[registration.Creation]) error {
	repeats(ctx, w.repeated, job)
	outcome, err := w.registration.Create(ctx, job.Args)
	if errors.Is(err, registration.ErrRefused) {
		w.created(ctx, registration.Refused)
		return river.JobCancel(err)
	}
	if err != nil {
		return err
	}
	w.created(ctx, outcome)
	return nil
}

type registrationExpiry struct {
	river.WorkerDefaults[registration.Expiry]
	registration registration.Service
}

func (w *registrationExpiry) Timeout(*river.Job[registration.Expiry]) time.Duration {
	return expiryTimeout
}

func (w *registrationExpiry) Work(ctx context.Context, _ *river.Job[registration.Expiry]) error {
	return w.registration.Expire(ctx)
}

// stepRetryCap is the longest wait before a step's job that failed runs again, so that a step that
// waits for Keycloak or a registered domain service finishes soon after it can be reached.
const stepRetryCap = time.Minute

// stepRetry is when a step's job that failed for the attempt-th time runs again: attempt squared
// seconds later, and at most stepRetryCap.
func stepRetry(attempt int) time.Time {
	return time.Now().Add(min(time.Duration(attempt*attempt)*time.Second, stepRetryCap))
}

type keycloakCommands struct {
	river.WorkerDefaults[revocation.KeycloakCommands]
	revocation revocation.Steps
	logger     *slog.Logger
	repeated   Repeated
}

func (w *keycloakCommands) Timeout(*river.Job[revocation.KeycloakCommands]) time.Duration {
	return commandTimeout
}

func (w *keycloakCommands) NextRetry(job *river.Job[revocation.KeycloakCommands]) time.Time {
	return stepRetry(job.Attempt)
}

func (w *keycloakCommands) Work(ctx context.Context, job *river.Job[revocation.KeycloakCommands]) error {
	repeats(ctx, w.repeated, job)
	succeeded, err := w.revocation.Commands(ctx, job.Args)
	if succeeded {
		w.logger.InfoContext(ctx, "the operation succeeded", "operation", job.Args.Operation)
	}
	return err
}

type installMinimum struct {
	river.WorkerDefaults[revocation.Installation]
	revocation revocation.Steps
	logger     *slog.Logger
}

func (w *installMinimum) Timeout(*river.Job[revocation.Installation]) time.Duration {
	return commandTimeout
}

func (w *installMinimum) NextRetry(job *river.Job[revocation.Installation]) time.Time {
	return stepRetry(job.Attempt)
}

// Work installs the minimum in one registered domain service, and logs its acknowledgement.
func (w *installMinimum) Work(ctx context.Context, job *river.Job[revocation.Installation]) error {
	succeeded, err := w.revocation.Install(ctx, job.Args)
	if err != nil {
		return err
	}
	w.logger.InfoContext(ctx, "a registered domain service acknowledged the minimum authority version",
		"operation", job.Args.Operation, "deployable", job.Args.Deployable)
	if succeeded {
		w.logger.InfoContext(ctx, "the operation succeeded", "operation", job.Args.Operation)
	}
	return nil
}

type operationWatch struct {
	river.WorkerDefaults[revocation.Watch]
	revocation revocation.Steps
	logger     *slog.Logger
}

// Work repeats the pending steps and signals each operation in progress beyond its threshold with a
// warning, which names the operation and its pending steps, such as minimum:projects, and never its
// principal (design section 12).
func (w *operationWatch) Work(ctx context.Context, _ *river.Job[revocation.Watch]) error {
	overdue, err := w.revocation.Watch(ctx)
	for _, o := range overdue {
		pending := make([]string, 0, len(o.Pending))
		for _, step := range o.Pending {
			pending = append(pending, step.String())
		}
		w.logger.WarnContext(ctx, "an operation is in progress beyond its threshold",
			"operation", o.Operation.ID, "kind", string(o.Operation.Kind), "age", o.Age.Round(time.Second).String(),
			"pending_steps", pending, "threshold", revocation.OverdueAfter.String())
	}
	return err
}

type keycloakComparison struct {
	river.WorkerDefaults[revocation.Comparison]
	revocation revocation.Steps
	logger     *slog.Logger
	repeated   Repeated
}

// comparisonTimeout bounds one comparison, which pages through every account of the realm.
const comparisonTimeout = 10 * time.Minute

func (w *keycloakComparison) Timeout(*river.Job[revocation.Comparison]) time.Duration {
	return comparisonTimeout
}

// Work compares Keycloak's accounts with Identity's principals. When it changed accounts that differed,
// the two stores had drifted: it warns, and counts the commands that it repeated, one for each account.
func (w *keycloakComparison) Work(ctx context.Context, job *river.Job[revocation.Comparison]) error {
	changed, err := w.revocation.Compare(ctx)
	if changed > 0 {
		w.repeated(ctx, job.Kind, changed)
		w.logger.WarnContext(ctx, "the comparison with Keycloak changed accounts that differed from Identity's state", "accounts", changed)
	}
	return err
}
