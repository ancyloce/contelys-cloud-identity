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
	Revocation   revocation.Service
}

// Register adds a worker for each of Identity's jobs to workers. The operations' jobs log their
// acknowledgements and signals with logger.
func Register(workers *river.Workers, useCases UseCases, logger *slog.Logger) {
	river.AddWorker(workers, &deleteLoginSession{signIn: useCases.SignIn})
	river.AddWorker(workers, &sessionExpiry{signIn: useCases.SignIn})
	river.AddWorker(workers, &createAccount{registration: useCases.Registration})
	river.AddWorker(workers, &registrationExpiry{registration: useCases.Registration})
	river.AddWorker(workers, &keycloakCommands{revocation: useCases.Revocation, logger: logger})
	river.AddWorker(workers, &installMinimum{revocation: useCases.Revocation, logger: logger})
	river.AddWorker(workers, &operationWatch{revocation: useCases.Revocation, logger: logger})
	river.AddWorker(workers, &keycloakComparison{revocation: useCases.Revocation, logger: logger})
}

// commandTimeout bounds a job that calls out: one that sends commands to Keycloak, or that installs a
// minimum in a registered domain service.
const commandTimeout = 30 * time.Second

type deleteLoginSession struct {
	river.WorkerDefaults[signin.LoginSessionDeletion]
	signIn signin.Service
}

func (w *deleteLoginSession) Timeout(*river.Job[signin.LoginSessionDeletion]) time.Duration {
	return commandTimeout
}

func (w *deleteLoginSession) Work(ctx context.Context, job *river.Job[signin.LoginSessionDeletion]) error {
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
}

func (w *createAccount) Timeout(*river.Job[registration.Creation]) time.Duration {
	return commandTimeout
}

// Work creates the account of one request. An address that Keycloak refuses is cancelled, because
// repeating it cannot help.
func (w *createAccount) Work(ctx context.Context, job *river.Job[registration.Creation]) error {
	err := w.registration.Create(ctx, job.Args)
	if errors.Is(err, registration.ErrRefused) {
		return river.JobCancel(err)
	}
	return err
}

type registrationExpiry struct {
	river.WorkerDefaults[registration.Expiry]
	registration registration.Service
}

func (w *registrationExpiry) Timeout(*river.Job[registration.Expiry]) time.Duration {
	return 5 * time.Minute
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
	revocation revocation.Service
	logger     *slog.Logger
}

func (w *keycloakCommands) Timeout(*river.Job[revocation.KeycloakCommands]) time.Duration {
	return commandTimeout
}

func (w *keycloakCommands) NextRetry(job *river.Job[revocation.KeycloakCommands]) time.Time {
	return stepRetry(job.Attempt)
}

func (w *keycloakCommands) Work(ctx context.Context, job *river.Job[revocation.KeycloakCommands]) error {
	succeeded, err := w.revocation.Commands(ctx, job.Args)
	if succeeded {
		w.logger.InfoContext(ctx, "the operation succeeded", "operation", job.Args.Operation)
	}
	return err
}

type installMinimum struct {
	river.WorkerDefaults[revocation.Installation]
	revocation revocation.Service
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
		"operation", job.Args.Operation, "service", job.Args.Service)
	if succeeded {
		w.logger.InfoContext(ctx, "the operation succeeded", "operation", job.Args.Operation)
	}
	return nil
}

type operationWatch struct {
	river.WorkerDefaults[revocation.Watch]
	revocation revocation.Service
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
	revocation revocation.Service
	logger     *slog.Logger
}

// comparisonTimeout bounds one comparison, which pages through every account of the realm.
const comparisonTimeout = 10 * time.Minute

func (w *keycloakComparison) Timeout(*river.Job[revocation.Comparison]) time.Duration {
	return comparisonTimeout
}

// Work compares Keycloak's accounts with Identity's principals, and warns when it changed accounts that
// differed.
func (w *keycloakComparison) Work(ctx context.Context, _ *river.Job[revocation.Comparison]) error {
	changed, err := w.revocation.Compare(ctx)
	if changed > 0 {
		w.logger.WarnContext(ctx, "the comparison with Keycloak changed accounts that differed from Identity's state", "accounts", changed)
	}
	return err
}
