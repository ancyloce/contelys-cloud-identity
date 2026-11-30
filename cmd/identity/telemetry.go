package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"strings"
	"time"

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
	scrape   http.Handler
	signIns  metric.Int64Counter
	repeated metric.Int64Counter
	meter    metric.Meter
}

// newSignals installs the process's meter provider, whose resource names the process as service, and
// creates Identity's own signals. The only values of their labels are the outcomes of a sign-in and
// the kinds of the jobs that send commands to Keycloak: no label carries an address, a name, a
// principal's identifier, a cookie or a token. Each counter starts at 0 for every value of its label,
// so that a rule that reads its rate has a series before the first event.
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
	if s.repeated, err = s.meter.Int64Counter("identity.keycloak.commands_repeated", metric.WithUnit("{command}"),
		metric.WithDescription("The commands to Keycloak that Identity repeated: each run of a job after its first, and each account that the comparison brought back to Identity's state.")); err != nil {
		return nil, err
	}
	for _, outcome := range httpapi.SignInOutcomes {
		s.signIns.Add(context.Background(), 0, metric.WithAttributes(attribute.String("outcome", outcome)))
	}
	for _, kind := range jobs.CommandsToKeycloak {
		s.repeated.Add(context.Background(), 0, metric.WithAttributes(attribute.String(jobKind, kind)))
	}
	return s, nil
}

// signedIn counts one sign-in with its outcome.
func (s *signals) signedIn(ctx context.Context, outcome string) {
	s.signIns.Add(ctx, 1, metric.WithAttributes(attribute.String("outcome", outcome)))
}

// jobKind is the label of the kind of a job. The label job is Prometheus's own, of the target that it
// scrapes.
const jobKind = "job_kind"

// repeatedCommands counts commands to Keycloak that a job of kind repeated.
func (s *signals) repeatedCommands(ctx context.Context, kind string, commands int) {
	s.repeated.Add(ctx, int64(commands), metric.WithAttributes(attribute.String(jobKind, kind)))
}

// stateTimeout bounds the reading of the database for one scrape.
const stateTimeout = 2 * time.Second

// observe reports what the database holds at each scrape: the live sessions, the age of the oldest
// operation in progress, and the acknowledgements still missing of each registered domain service, by
// its slug, also when it is none. A scrape while the database cannot be read reports none of the three.
func (s *signals) observe(database *postgres.Database, registered []string) error {
	live, err := s.meter.Int64ObservableGauge("identity.session.live", metric.WithUnit("{session}"),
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
	_, err = s.meter.RegisterCallback(func(ctx context.Context, observer metric.Observer) error {
		ctx, cancel := context.WithTimeout(ctx, stateTimeout)
		defer cancel()
		state, err := database.State(ctx)
		if err != nil {
			return err
		}
		observer.ObserveInt64(live, state.LiveSessions)
		observer.ObserveFloat64(oldest, state.OldestOperation.Seconds())
		for _, service := range registered {
			if _, waiting := state.AcknowledgementsMissing[service]; !waiting {
				observer.ObserveInt64(missing, 0, metric.WithAttributes(attribute.String("service", service)))
			}
		}
		for service, count := range state.AcknowledgementsMissing {
			observer.ObserveInt64(missing, count, metric.WithAttributes(attribute.String("service", service)))
		}
		return nil
	}, live, oldest, missing)
	return err
}

// tracesPath is the path of OTLP's receiver of spans over HTTP.
const tracesPath = "/v1/traces"

// collector returns the exporter that sends spans to the OpenTelemetry Collector at address over
// OTLP/HTTP, verifying the Collector's certificate against the installation's certificate authority
// when the address is an https one (ADR 0039).
func collector(ctx context.Context, address string, authority *x509.CertPool) (sdktrace.SpanExporter, error) {
	return otlptracehttp.New(ctx,
		otlptracehttp.WithEndpointURL(strings.TrimSuffix(address, "/")+tracesPath),
		otlptracehttp.WithTLSClientConfig(&tls.Config{RootCAs: authority}))
}
