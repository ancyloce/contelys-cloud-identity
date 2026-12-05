package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	otelprometheus "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/ancyloce/contelys-cloud-identity/internal/application/registration"
	"github.com/ancyloce/contelys-cloud-identity/internal/infrastructure/postgres"
	"github.com/ancyloce/contelys-cloud-identity/internal/interfaces/httpapi"
	"github.com/ancyloce/contelys-cloud-identity/internal/interfaces/jobs"
)

// instrumentation names the meter of Identity's own signals.
const instrumentation = "github.com/ancyloce/contelys-cloud-identity"

// signals are Identity's signals (design section 12). Prometheus scrapes them from scrape, which the
// listener serves. The latency of the authentication endpoint and its answers by status come from the
// shared service library's handler, as the histogram http.server.request.duration of OpenTelemetry's
// conventions (ADR 0026), and the lag of the outbox from its relay.
type signals struct {
	scrape         http.Handler
	signIns        metric.Int64Counter
	registrations  metric.Int64Counter
	repeated       metric.Int64Counter
	keycloakFailed metric.Int64Counter
	meter          metric.Meter
}

// newSignals installs the process's meter provider, whose resource names the process as service, and
// creates Identity's own signals. The only values of their labels are the outcomes of a sign-in and of
// a registration's creation, and the kinds of the jobs that send commands to Keycloak: no label carries
// an address, a name, a principal's identifier, a cookie or a token. Each counter starts at 0 for every
// value of its label, so that a rule that reads its rate has a series before the first event.
func newSignals(service string) (*signals, error) {
	registry := prometheus.NewRegistry()
	exporter, err := otelprometheus.New(otelprometheus.WithRegisterer(registry))
	if err != nil {
		return nil, err
	}
	provider := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(exporter),
		sdkmetric.WithResource(resource.NewSchemaless(attribute.String("service.name", service))),
	)
	otel.SetMeterProvider(provider)

	// One scrape at a time: a scrape reads the database, and the scrapes of whoever can reach the
	// listener must never take the pool's connections from admission (ADR 0036).
	s := &signals{
		scrape: promhttp.HandlerFor(registry, promhttp.HandlerOpts{MaxRequestsInFlight: 1}),
		meter:  provider.Meter(instrumentation),
	}
	if s.signIns, err = s.meter.Int64Counter("identity.sign_ins", metric.WithUnit("{sign_in}"),
		metric.WithDescription("The sign-ins that reached the callback, by their outcome.")); err != nil {
		return nil, err
	}
	if s.registrations, err = s.meter.Int64Counter("identity.registrations", metric.WithUnit("{registration}"),
		metric.WithDescription("The creations of registration requests that finished, by their outcome.")); err != nil {
		return nil, err
	}
	if s.repeated, err = s.meter.Int64Counter("identity.keycloak.commands_repeated", metric.WithUnit("{command}"),
		metric.WithDescription("The commands to Keycloak that Identity repeated: each run of a job after its first, and each account that the comparison brought back to Identity's state.")); err != nil {
		return nil, err
	}
	if s.keycloakFailed, err = s.meter.Int64Counter("identity.keycloak.calls_failed", metric.WithUnit("{call}"),
		metric.WithDescription("The calls to Keycloak that got no answer, or an answer of 5xx.")); err != nil {
		return nil, err
	}
	for _, outcome := range httpapi.SignInOutcomes {
		s.signIns.Add(context.Background(), 0, metric.WithAttributes(attribute.String("outcome", outcome)))
	}
	for _, outcome := range registration.Outcomes {
		s.registrations.Add(context.Background(), 0, metric.WithAttributes(attribute.String("outcome", string(outcome))))
	}
	for _, kind := range jobs.KeycloakCommandKinds {
		s.repeated.Add(context.Background(), 0, metric.WithAttributes(attribute.String(jobs.KindKey, kind)))
	}
	s.keycloakFailed.Add(context.Background(), 0)
	return s, nil
}

// signedIn counts one sign-in with its outcome.
func (s *signals) signedIn(ctx context.Context, outcome string) {
	s.signIns.Add(ctx, 1, metric.WithAttributes(attribute.String("outcome", outcome)))
}

// registered counts one creation of a registration request with its outcome.
func (s *signals) registered(ctx context.Context, outcome registration.Outcome) {
	s.registrations.Add(ctx, 1, metric.WithAttributes(attribute.String("outcome", string(outcome))))
}

// repeatedCommands counts commands to Keycloak that a job of kind repeated.
func (s *signals) repeatedCommands(ctx context.Context, kind string, commands int) {
	s.repeated.Add(ctx, int64(commands), metric.WithAttributes(attribute.String(jobs.KindKey, kind)))
}

// keycloakTransport carries Identity's calls to Keycloak over next, bounds each by timeout, and counts
// as failed each call that got no answer within it, or an answer of 5xx (design section 12). It bounds
// the calls itself, and not the client, so that it tells its own timeout from a caller that gave up:
// a browser that leaves the callback, or a job at its own deadline, says nothing of Keycloak, and its
// call is not counted.
func (s *signals) keycloakTransport(next http.RoundTripper, timeout time.Duration) http.RoundTripper {
	return failureCounting{next: next, timeout: timeout, failed: s.keycloakFailed}
}

// failureCounting is a transport that bounds each call by timeout and counts the calls that failed in
// failed.
type failureCounting struct {
	next    http.RoundTripper
	timeout time.Duration
	failed  metric.Int64Counter
}

func (f failureCounting) RoundTrip(request *http.Request) (*http.Response, error) {
	caller := request.Context()
	ctx, cancel := context.WithTimeout(caller, f.timeout)
	answer, err := f.next.RoundTrip(request.WithContext(ctx))
	if err != nil {
		cancel()
		if caller.Err() == nil {
			f.failed.Add(caller, 1)
		}
		return nil, err
	}
	if answer.StatusCode >= http.StatusInternalServerError {
		f.failed.Add(caller, 1)
	}
	answer.Body = boundedBody{ReadCloser: answer.Body, cancel: cancel}
	return answer, nil
}

// boundedBody is the body of an answer, read within its call's timeout, which Close ends.
type boundedBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b boundedBody) Close() error {
	defer b.cancel()
	return b.ReadCloser.Close()
}

// stateTimeout bounds the reading of the database for one scrape.
const stateTimeout = 2 * time.Second

// dueStates are the states of River's jobs that wait for their time to come or for a worker.
var dueStates = []rivertype.JobState{rivertype.JobStateAvailable, rivertype.JobStateScheduled, rivertype.JobStateRetryable}

// observe reports what the database holds at each scrape: the sessions that have not ended, the age of
// the oldest operation in progress, the acknowledgements still missing of each registered domain
// service, by its slug, also when it is none, and, from River's jobs, how long the oldest job that is
// due has waited. A scrape while the database cannot be read reports none of the four.
func (s *signals) observe(database *postgres.Database, queue *river.Client[pgx.Tx], registered []string) error {
	sessions, err := s.meter.Int64ObservableGauge("identity.sessions", metric.WithUnit("{session}"),
		metric.WithDescription("The sessions that have not ended."))
	if err != nil {
		return err
	}
	oldest, err := s.meter.Float64ObservableGauge("identity.operation.oldest_age", metric.WithUnit("s"),
		metric.WithDescription("The age of the oldest operation in progress, or 0 without one."))
	if err != nil {
		return err
	}
	missing, err := s.meter.Int64ObservableGauge("identity.operation.acknowledgements_missing", metric.WithUnit("{acknowledgement}"),
		metric.WithDescription("The acknowledgements that operations in progress still wait for, by the registered domain service that owes them."))
	if err != nil {
		return err
	}
	// River moves a job whose time has come to the workers within seconds, so a few seconds are usual,
	// and an age that keeps growing says that the jobs do not run.
	waiting, err := s.meter.Float64ObservableGauge("identity.jobs.oldest_due_age", metric.WithUnit("s"),
		metric.WithDescription("How long the oldest job whose time has come has waited for a worker, or 0 without one."))
	if err != nil {
		return err
	}
	_, err = s.meter.RegisterCallback(func(ctx context.Context, observer metric.Observer) error {
		ctx, cancel := context.WithTimeout(ctx, stateTimeout)
		defer cancel()
		state, err := database.State(ctx)
		if err != nil {
			return err
		}
		due, err := queue.JobList(ctx, river.NewJobListParams().States(dueStates...).
			OrderBy(river.JobListOrderByScheduledAt, river.SortOrderAsc).First(1))
		if err != nil {
			return err
		}
		observer.ObserveInt64(sessions, state.Sessions)
		observer.ObserveFloat64(oldest, state.OldestOperation.Seconds())
		for _, deployable := range registered {
			if _, owes := state.AcknowledgementsMissing[deployable]; !owes {
				observer.ObserveInt64(missing, 0, metric.WithAttributes(attribute.String(deployableLabel, deployable)))
			}
		}
		for deployable, count := range state.AcknowledgementsMissing {
			observer.ObserveInt64(missing, count, metric.WithAttributes(attribute.String(deployableLabel, deployable)))
		}
		age := time.Duration(0)
		if len(due.Jobs) > 0 {
			age = max(0, time.Since(due.Jobs[0].ScheduledAt))
		}
		observer.ObserveFloat64(waiting, age.Seconds())
		return nil
	}, sessions, oldest, missing, waiting)
	return err
}

// deployableLabel is the label of the registered domain service that owes an acknowledgement, by its
// slug.
const deployableLabel = "deployable"

// tracesPath is the path of OTLP's receiver of spans over HTTP.
const tracesPath = "/v1/traces"

// collector returns the exporter that sends spans to the OpenTelemetry Collector at address, an https
// one, over OTLP/HTTP, verifying the Collector's certificate against the installation's certificate
// authority (ADR 0039).
func collector(ctx context.Context, address string, authority *x509.CertPool) (sdktrace.SpanExporter, error) {
	return otlptracehttp.New(ctx,
		otlptracehttp.WithEndpointURL(strings.TrimSuffix(address, "/")+tracesPath),
		otlptracehttp.WithTLSClientConfig(&tls.Config{RootCAs: authority}))
}
