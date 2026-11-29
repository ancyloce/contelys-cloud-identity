// Package jobs is Identity's interface layer over River (the layout standard, "Structure of a domain
// service"): the job handlers that turn each of Identity's jobs into the call of its use case. River
// repeats a job that returns an error, so every use case that a job calls can be repeated (Identity
// ADR 0003).
package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/riverqueue/river"

	"github.com/ancyloce/contelys-cloud-identity/internal/application/registration"
	"github.com/ancyloce/contelys-cloud-identity/internal/application/signin"
)

// UseCases are what Identity's jobs call.
type UseCases struct {
	SignIn       signin.Service
	Registration registration.Service
}

// Register adds a worker for each of Identity's jobs to workers.
func Register(workers *river.Workers, useCases UseCases) {
	river.AddWorker(workers, &deleteLoginSession{signIn: useCases.SignIn})
	river.AddWorker(workers, &sessionExpiry{signIn: useCases.SignIn})
	river.AddWorker(workers, &createAccount{registration: useCases.Registration})
	river.AddWorker(workers, &registrationExpiry{registration: useCases.Registration})
}

// commandTimeout bounds a job that sends commands to Keycloak.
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
