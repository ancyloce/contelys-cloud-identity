// Command identity is Identity's composition root (Identity ADR 0009). Without a subcommand it serves
// Identity's routes and internal operations over HTTPS, with its configuration from the file that
// Ansible renders, its telemetry and its health endpoints from the shared service library.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	_ "time/tzdata" // The image FROM scratch holds no time-zone data of its own.

	"github.com/riverqueue/river"

	"github.com/ancyloce/contelys-cloud-libs-service/config"
	"github.com/ancyloce/contelys-cloud-libs-service/health"
	"github.com/ancyloce/contelys-cloud-libs-service/jobqueue"
	"github.com/ancyloce/contelys-cloud-libs-service/outbox"
	"github.com/ancyloce/contelys-cloud-libs-service/telemetry"
	"github.com/ancyloce/contelys-cloud-libs-service/tokens"

	"github.com/ancyloce/contelys-cloud-identity/internal/application/admission"
	"github.com/ancyloce/contelys-cloud-identity/internal/application/principals"
	"github.com/ancyloce/contelys-cloud-identity/internal/application/registration"
	"github.com/ancyloce/contelys-cloud-identity/internal/application/revocation"
	"github.com/ancyloce/contelys-cloud-identity/internal/application/signin"
	issuing "github.com/ancyloce/contelys-cloud-identity/internal/application/tokens"
	"github.com/ancyloce/contelys-cloud-identity/internal/infrastructure/clients/authorityminimums"
	"github.com/ancyloce/contelys-cloud-identity/internal/infrastructure/events"
	"github.com/ancyloce/contelys-cloud-identity/internal/infrastructure/keycloak"
	"github.com/ancyloce/contelys-cloud-identity/internal/infrastructure/postgres"
	"github.com/ancyloce/contelys-cloud-identity/internal/infrastructure/signing"
	"github.com/ancyloce/contelys-cloud-identity/internal/interfaces/commands"
	"github.com/ancyloce/contelys-cloud-identity/internal/interfaces/httpapi"
	"github.com/ancyloce/contelys-cloud-identity/internal/interfaces/jobs"
)

// slug is Identity's slug, which names it in its telemetry and which its certificate carries.
const slug = issuing.Self

// settings is Identity's configuration. Every path names a file that the deployment mounts; the
// secrets among them reach Identity only as files (ADR 0020).
type settings struct {
	// Listen is the address that Identity serves HTTPS on, such as ":8443".
	Listen string `yaml:"listen"`
	TLS    struct {
		// Certificate and Key are Identity's certificate, for the name identity, and its key.
		Certificate string `yaml:"certificate"`
		Key         string `yaml:"key"`
		// Authority is the installation's certificate authority, which verifies the client
		// certificates that callers present (ADR 0039).
		Authority string `yaml:"authority"`
	} `yaml:"tls"`
	Database struct {
		// URL is Identity's database, without a password.
		URL string `yaml:"url"`
		// PasswordFile holds the database password.
		PasswordFile string `yaml:"password_file"`
	} `yaml:"database"`
	SigningKeys struct {
		// Internal and Workload hold the keys that sign internal and workload tokens, each an
		// Ed25519 key in PKCS #8 PEM (ADR 0052).
		Internal string `yaml:"internal"`
		Workload string `yaml:"workload"`
		// Published names the public keys of each kind, each an Ed25519 key in PKIX PEM, that the
		// key set publishes beside the signing keys while a key rotates: the new key before it
		// signs, and then the old key until the tokens that it signed have expired (design section
		// 12).
		Published struct {
			Internal []string `yaml:"internal"`
			Workload []string `yaml:"workload"`
		} `yaml:"published"`
	} `yaml:"signing_keys"`
	// ApplicationOrigin is the origin of the authoring app, such as https://app.example.test, whose
	// paths a sign-in returns to and whose callback Keycloak redirects to.
	ApplicationOrigin string `yaml:"application_origin"`
	Keycloak          struct {
		// PublicURL is the authentication hostname, such as https://auth.example.test, which names
		// the realm's issuer and its authorization endpoint (ADR 0064).
		PublicURL string `yaml:"public_url"`
		// InternalURL is Keycloak's internal address, such as https://keycloak:8443, of its token
		// and keys endpoints, which Identity configures statically, without discovery.
		InternalURL string `yaml:"internal_url"`
		Realm       string `yaml:"realm"`
		// ClientID is the client through which Identity signs browsers in, and ClientSecretFile
		// holds its secret.
		ClientID         string `yaml:"client_id"`
		ClientSecretFile string `yaml:"client_secret_file"`
		// AdminClientID is the client whose service account calls the Admin API, and
		// AdminClientSecretFile holds its secret (design section 09).
		AdminClientID         string `yaml:"admin_client_id"`
		AdminClientSecretFile string `yaml:"admin_client_secret_file"`
	} `yaml:"keycloak"`
	Kafka struct {
		// Brokers are the addresses of Kafka's brokers, to which the relay publishes Identity's
		// events (design section 08).
		Brokers []string `yaml:"brokers"`
		// TLS connects to every broker over TLS and verifies its certificate against the
		// installation's certificate authority, for the name in the broker's address, as the VM
		// profile requires (design section 12). Without it Identity connects in plain text, as the
		// single-VM evaluation profile does.
		TLS bool `yaml:"tls"`
	} `yaml:"kafka"`
	Edge struct {
		// InternalURL is the address of Edge's internal listener, such as https://edge:9444, through
		// which Identity installs minimum authority versions in the registered domain services
		// (design section 07). Edge's certificate carries the name edge (ADR 0039).
		InternalURL string `yaml:"internal_url"`
	} `yaml:"edge"`
	// AccessFiles is the directory of the access files of the installed set, one access/<target
	// slug>.yaml of the shared contracts for each target, which the deployment renders (Identity ADR
	// 0009). Identity reads them at its start.
	AccessFiles string `yaml:"access_files"`
	// SecretDigests holds, by the slug of each deployable that requests workload tokens, the digests
	// of its secret: SHA-256 of the secret as the deployable presents it, without the final line
	// break of its file, in lowercase hex. A deployable has one digest, or two while its secret
	// rotates (design section 06).
	SecretDigests map[string][]issuing.Digest `yaml:"secret_digests"`
	Telemetry     struct {
		// CollectorURL is the address of the OpenTelemetry Collector's OTLP receiver over HTTPS, such as
		// https://collector:4318, to which Identity sends its spans. Without it the spans are dropped.
		// The key is provisional until issue 11 of the phase 1 platform places the Collector.
		CollectorURL string `yaml:"collector_url"`
	} `yaml:"telemetry"`
}

func validate(s settings) error {
	for _, setting := range []struct{ name, value string }{
		{"listen", s.Listen},
		{"tls.certificate", s.TLS.Certificate},
		{"tls.key", s.TLS.Key},
		{"tls.authority", s.TLS.Authority},
		{"database.url", s.Database.URL},
		{"database.password_file", s.Database.PasswordFile},
		{"signing_keys.internal", s.SigningKeys.Internal},
		{"signing_keys.workload", s.SigningKeys.Workload},
		{"application_origin", s.ApplicationOrigin},
		{"keycloak.public_url", s.Keycloak.PublicURL},
		{"keycloak.internal_url", s.Keycloak.InternalURL},
		{"keycloak.realm", s.Keycloak.Realm},
		{"keycloak.client_id", s.Keycloak.ClientID},
		{"keycloak.client_secret_file", s.Keycloak.ClientSecretFile},
		{"keycloak.admin_client_id", s.Keycloak.AdminClientID},
		{"keycloak.admin_client_secret_file", s.Keycloak.AdminClientSecretFile},
		{"edge.internal_url", s.Edge.InternalURL},
		{"access_files", s.AccessFiles},
	} {
		if setting.value == "" {
			return fmt.Errorf("%s is required", setting.name)
		}
	}
	if len(s.Kafka.Brokers) == 0 || slices.Contains(s.Kafka.Brokers, "") {
		return errors.New("kafka.brokers is required, and names no empty address")
	}
	if slices.Contains(s.SigningKeys.Published.Internal, "") || slices.Contains(s.SigningKeys.Published.Workload, "") {
		return errors.New("signing_keys.published names no empty path")
	}
	// TLS alone, as on every internal connection (ADR 0039): the clients' secrets, the Admin API's
	// token and the workload tokens travel over these.
	for _, setting := range []struct{ name, value string }{
		{"keycloak.internal_url", s.Keycloak.InternalURL},
		{"edge.internal_url", s.Edge.InternalURL},
		{"telemetry.collector_url", s.Telemetry.CollectorURL},
	} {
		if setting.value == "" {
			continue
		}
		if address, err := url.Parse(setting.value); err != nil || address.Host == "" || address.Scheme != "https" {
			return fmt.Errorf("%s is an https address", setting.name)
		}
	}
	for _, deployable := range slices.Sorted(maps.Keys(s.SecretDigests)) {
		digests := s.SecretDigests[deployable]
		if !issuing.IsSlug(deployable) {
			return fmt.Errorf("secret_digests: %q is not a deployable's slug", deployable)
		}
		if len(digests) == 0 || len(digests) > issuing.MaxDigests {
			return fmt.Errorf("secret_digests.%s: one or two digests are required", deployable)
		}
		for n, digest := range digests {
			if slices.Contains(digests[:n], digest) {
				return fmt.Errorf("secret_digests.%s: a digest is listed twice", deployable)
			}
		}
	}
	return nil
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout))
}

// run runs the command line args and returns the process's exit code. It writes to out. Without a
// subcommand Identity serves; health checks the readiness of the instance on this host; disable,
// enable and erase are the operator commands.
func run(ctx context.Context, args []string, out io.Writer) int {
	if len(args) > 0 {
		switch {
		case args[0] == "health":
			return checkHealth(ctx, args[1:], out)
		case slices.Contains(commands.Kinds, args[0]):
			return operate(ctx, args[0], args[1:], out)
		}
	}
	return serve(ctx, args, out)
}

// configFlag parses args for the flag -config of the command name, which every command takes, and
// refuses any other argument, such as a misspelt subcommand.
func configFlag(name string, args []string, out io.Writer) (string, bool) {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(out)
	path := flags.String("config", "", "the configuration file that Ansible renders")
	if err := flags.Parse(args); err != nil {
		return "", false
	}
	if flags.NArg() > 0 {
		fmt.Fprintln(out, name+": unexpected arguments:", strings.Join(flags.Args(), " "))
		return "", false
	}
	return *path, true
}

// operate runs the operator command kind: it records the operation in Identity's database, with the
// registered domain services of the access files, and the jobs of the running instances carry it out
// (design section 07). It exits 0 once the operation is recorded, 1 when the operation is refused or
// cannot be recorded, and 2 for a command line or a configuration that it cannot use.
func operate(ctx context.Context, kind string, args []string, out io.Writer) int {
	path, request, err := commands.ParseOperation(kind, args, out)
	if err != nil {
		return 2
	}
	name := "identity " + kind
	store, err := openConfig(path)
	if err != nil {
		fmt.Fprintln(out, name+":", err)
		return 2
	}
	values := store.Current().Values
	installed, err := readAccess(values.AccessFiles)
	if err != nil {
		fmt.Fprintln(out, name+":", err)
		return 2
	}
	database, err := postgres.Open(values.Database.URL, values.Database.PasswordFile)
	if err != nil {
		fmt.Fprintln(out, name+":", err)
		return 2
	}
	defer database.Close()
	// River's client only inserts the jobs here, which the running instances work. It holds Identity's
	// workers, because River accepts only the jobs of a kind that its workers know, and starts no queue,
	// so that none of them runs in the command.
	workers := river.NewWorkers()
	jobs.Register(workers, jobs.UseCases{}, nil, nil, nil)
	jobsClient, err := jobqueue.New(database.Pool(), jobqueue.Options{Workers: workers})
	if err != nil {
		fmt.Fprintln(out, name+":", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(ctx, operatorTimeout)
	defer cancel()
	return commands.Record(ctx, revocation.Service{
		Store: database.Revocation(jobsClient), Registered: installed.registered, Now: time.Now,
	}, request, out)
}

// operatorTimeout bounds an operator command.
const operatorTimeout = 30 * time.Second

// openConfig opens the configuration file at path.
func openConfig(path string) (*config.Store[settings], error) {
	if path == "" {
		return nil, errors.New("no configuration file: pass -config")
	}
	return config.Open(path, config.Options[settings]{Validate: validate})
}

// checkHealth asks the instance that the configuration describes, on this host, whether it is ready,
// and exits 0 when it is, so that Docker and Compose check readiness without a shell.
func checkHealth(ctx context.Context, args []string, out io.Writer) int {
	path, ok := configFlag(slug+" health", args, out)
	if !ok {
		return 2
	}
	store, err := openConfig(path)
	if err != nil {
		fmt.Fprintln(out, "identity health:", err)
		return 2
	}
	values := store.Current().Values
	address, err := localAddress(values.Listen)
	if err != nil {
		fmt.Fprintln(out, "identity health: listen:", err)
		return 2
	}
	authority, err := readPool(values.TLS.Authority)
	if err != nil {
		fmt.Fprintln(out, "identity health:", err)
		return 2
	}
	if err := commands.Health(ctx, address, authority, slug); err != nil {
		fmt.Fprintln(out, "identity health:", err)
		return 1
	}
	return 0
}

// localAddress is where a command on this host reaches the listen address: its own host, or the
// loopback address when it listens on every address.
func localAddress(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", err
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port), nil
}

// serve serves until ctx ends or the process receives SIGTERM or SIGINT.
func serve(ctx context.Context, args []string, out io.Writer) int {
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
	defer stop()
	path, ok := configFlag(slug, args, out)
	if !ok {
		return 2
	}

	// Every log line and every span is redacted, and the spans are dropped until the configuration
	// names the Collector that receives them (design section 12).
	spans := &redactedSpans{}
	logger, shutdown := telemetry.Setup(slug, spans, out)
	logger = slog.New(redacting{logger.Handler()})
	// What a library writes through the default logger, as River's migrations do, takes the same way.
	slog.SetDefault(logger)
	defer func() {
		// The last spans leave within the limit, also when the Collector cannot be reached.
		flushing, cancel := context.WithTimeout(context.WithoutCancel(ctx), flushTimeout)
		defer cancel()
		_ = shutdown(flushing)
	}()
	ownSignals, err := newSignals(slug)
	if err != nil {
		logger.Error("the signals could not be set up", "error", err)
		return 1
	}
	store, err := openConfig(path)
	if err != nil {
		logger.Error("the configuration was refused", "error", err)
		return 1
	}
	go store.Watch(ctx, time.Second, func(err error) {
		if errors.Is(err, config.ErrRestartRequired) {
			logger.Warn("a changed configuration waits for the next restart", "error", err)
			return
		}
		logger.Error("a changed configuration was refused", "error", err)
	})
	values := store.Current().Values

	authority, err := readPool(values.TLS.Authority)
	if err != nil {
		logger.Error("the certificate authority was refused", "error", err)
		return 1
	}
	tlsConfig, err := serverTLS(values, authority)
	if err != nil {
		logger.Error("the TLS files were refused", "error", err)
		return 1
	}
	if values.Telemetry.CollectorURL != "" {
		destination, err := collector(ctx, values.Telemetry.CollectorURL, authority)
		if err != nil {
			logger.Error("the spans cannot be sent", "error", err)
			return 1
		}
		spans.sendTo(destination)
	}
	database, err := postgres.Open(values.Database.URL, values.Database.PasswordFile)
	if err != nil {
		logger.Error("the database settings were refused", "error", err)
		return 1
	}
	defer database.Close()
	keys := signing.NewKeys(signing.Files{
		Internal: signing.KeyFiles{Signing: values.SigningKeys.Internal, Published: values.SigningKeys.Published.Internal},
		Workload: signing.KeyFiles{Signing: values.SigningKeys.Workload, Published: values.SigningKeys.Published.Workload},
	})
	installed, err := readAccess(values.AccessFiles)
	if err != nil {
		logger.Error("the access files were refused", "error", err)
		return 1
	}
	workloads := issuing.Workloads{Signer: keys, Secrets: values.SecretDigests, Permits: installed.permits, Now: time.Now}
	// A browser's Origin never ends with a slash.
	applicationOrigin := strings.TrimSuffix(values.ApplicationOrigin, "/")
	// Identity trusts only the installation's certificate authority (ADR 0039).
	keycloakClient := &http.Client{
		Transport: ownSignals.keycloakTransport(&http.Transport{TLSClientConfig: &tls.Config{RootCAs: authority}}, keycloakTimeout),
	}
	authorizationServer := keycloak.New(keycloak.Settings{
		PublicURL:        values.Keycloak.PublicURL,
		InternalURL:      values.Keycloak.InternalURL,
		Realm:            values.Keycloak.Realm,
		ClientID:         values.Keycloak.ClientID,
		ClientSecretFile: values.Keycloak.ClientSecretFile,
		RedirectURL:      applicationOrigin + callbackPath,
		Client:           keycloakClient,
	})
	admin := keycloak.NewAdmin(keycloak.AdminSettings{
		InternalURL:      values.Keycloak.InternalURL,
		Realm:            values.Keycloak.Realm,
		ClientID:         values.Keycloak.AdminClientID,
		ClientSecretFile: values.Keycloak.AdminClientSecretFile,
		Client:           keycloakClient,
	})

	// River's client inserts the jobs in the use cases' transactions, and works them once the
	// migrations are applied. Its workers call the use cases, which are built with it, so they join
	// its bundle before it starts.
	workers := river.NewWorkers()
	jobsClient, err := jobqueue.New(database.Pool(), jobqueue.Options{
		Workers: workers,
		Queues:  map[string]jobqueue.Queue{river.QueueDefault: {Concurrency: jobConcurrency}},
		Periodic: []jobqueue.Periodic{
			{Every: sessionExpiryEvery, Args: signin.SessionExpiry{}},
			{Every: registrationExpiryEvery, Args: registration.Expiry{}},
			{Every: operationWatchEvery, Args: revocation.Watch{}},
			{Every: comparisonEvery, Args: revocation.Comparison{}},
		},
		// River writes its own lines about a job outside the job's span: they carry the job's
		// identifier, which the span carries too, and no trace identifier.
		Logger: logger.With("component", riverComponent),
	})
	if err != nil {
		logger.Error("the jobs could not be set up", "error", err)
		return 1
	}
	if err := ownSignals.observe(database, jobsClient, installed.registered); err != nil {
		logger.Error("the signals could not be set up", "error", err)
		return 1
	}
	// In the VM profile the relay and the reading of the own topic reach Kafka over TLS, each broker
	// verified for the name in its address (design section 12).
	var kafkaTLS *tls.Config
	if values.Kafka.TLS {
		kafkaTLS = &tls.Config{RootCAs: authority, MinVersion: tls.VersionTLS12}
	}
	relay, err := outbox.NewRelay(database.Pool(), outbox.RelayOptions{Source: slug, Brokers: values.Kafka.Brokers, Every: relayEvery, TLS: kafkaTLS})
	if err != nil {
		logger.Error("the relay could not be set up", "error", err)
		return 1
	}
	signIn := signin.Service{
		Attempts: database.Attempts(), Keycloak: authorizationServer, Admin: admin, Store: database.SignIn(jobsClient), Now: time.Now,
	}
	registering := registration.Service{Store: database.Registration(jobsClient), Accounts: admin, Now: time.Now}
	revocationStore := database.Revocation(jobsClient)
	revoking := revocation.Service{Store: revocationStore, Registered: installed.registered, Now: time.Now}
	steps := revocation.Steps{
		Store: revocationStore, Accounts: admin,
		Minimums: authorityminimums.Client{
			Edge: values.Edge.InternalURL,
			// Each call carries its trace to the registered domain service (ADR 0026).
			HTTP: &http.Client{
				Transport: telemetry.Transport(&http.Transport{TLSClientConfig: &tls.Config{RootCAs: authority, ServerName: httpapi.EdgeName}}),
				Timeout:   edgeTimeout,
			},
			// Identity mints the workload tokens of its own calls in process (design section 06).
			Token: func(target string) (string, error) {
				issued, err := workloads.Own(target)
				return issued.Token, err
			},
		},
		Issuer: authorizationServer.Issuer(), Now: time.Now,
	}
	jobs.Register(workers, jobs.UseCases{SignIn: signIn, Registration: registering, Revocation: steps}, logger, ownSignals.repeatedCommands, ownSignals.registered)
	// The reading of Identity's own topic comes before River's jobs and the relay start: a job that
	// raised a principal's revision first would make the reading skip that principal's events, and a
	// relay that published first would move the positions past events not read yet (Identity ADR 0008).
	reader := events.Reader{Pool: database.Pool(), Brokers: values.Kafka.Brokers, TLS: kafkaTLS}
	var topicRead atomic.Bool
	started := make(chan struct{})
	go func() {
		if !migrate(ctx, database, logger) {
			return
		}
		if !readOwnTopic(ctx, reader, revoking, logger) {
			return
		}
		topicRead.Store(true)
		if err := jobsClient.Start(ctx); err != nil {
			logger.Error("the jobs could not start", "error", err)
			return
		}
		close(started)
		relay.Run(ctx)
	}()

	// Identity verifies the internal tokens of its own authenticated routes as every recipient does,
	// with the shared library, against its own key set, which it reads from its own listener.
	own, err := localAddress(values.Listen)
	if err != nil {
		logger.Error("the listen address was refused", "error", err)
		return 1
	}
	verifier := tokens.New(tokens.Options{
		KeySet:     "https://" + own + "/internal/v1/keys",
		Client:     &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: authority, ServerName: slug}}, Timeout: keySetTimeout},
		Deployable: slug,
	})

	router, err := httpapi.New(func() (string, string) {
		snapshot := store.Current()
		return snapshot.Revision, snapshot.Digest
	}, httpapi.UseCases{
		SignIn: signIn,
		Admission: admission.Service{
			Sessions: database.Sessions(), Tokens: keys, ApplicationOrigin: applicationOrigin, Now: time.Now,
		},
		Registration: registering,
		Principals:   principals.Service{Store: database.Principals()},
		KeySet:       issuing.KeySet{Signer: keys},
		Workloads:    workloads,
		SignedIn:     ownSignals.signedIn,
		Logger:       logger,
	}, topicRead.Load, verifier, ownSignals.scrape,
		// Readiness says that Identity can decide admission (design section 12). Whether Keycloak
		// answers and whether the jobs run are series of the signals, and whether the relay publishes
		// is a check that does not take the instance out of routing.
		health.Check{Name: "database", Required: true, Run: database.Check},
		health.Check{Name: "signing-keys", Required: true, Run: keys.Check},
		// Admission reopens only once every revocation that the topic records is re-applied.
		health.Check{Name: "own-topic", Required: true, Run: func(context.Context) error {
			if !topicRead.Load() {
				return errTopicNotRead
			}
			return nil
		}},
		health.Check{Name: "relay", Required: false, Run: relay.Check},
	)
	if err != nil {
		logger.Error("the routes could not be registered", "error", err)
		return 1
	}
	server := &http.Server{
		Addr:              values.Listen,
		Handler:           router,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: headerTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	served := make(chan error, 1)
	go func() { served <- server.ListenAndServeTLS("", "") }()
	logger.Info("serving", "revision", store.Current().Revision)

	select {
	case err := <-served:
		logger.Error("the server stopped", "error", err)
		return 1
	case <-ctx.Done():
	}
	stopping, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopTimeout)
	defer cancel()
	if err := server.Shutdown(stopping); err != nil {
		logger.Error("the server did not stop in time", "error", err)
		return 1
	}
	select {
	case <-started:
		// A job that does not finish in time is rescued by another instance (jobqueue.Options).
		if err := jobsClient.Stop(stopping); err != nil {
			logger.Warn("the jobs did not stop in time", "error", err)
		}
	default:
	}
	return 0
}

// callbackPath is the path of the contract's operation completeSignIn, the one redirect address of the
// client identity in the realm.
const callbackPath = "/api/identity/v1/session/callback"

// keycloakTimeout bounds each call to Keycloak.
const keycloakTimeout = 5 * time.Second

// edgeTimeout bounds each call through Edge's internal listener. An installation waits for the
// protected writes in progress of its principal to commit (ADR 0050), so it may take longer than a
// read.
const edgeTimeout = 20 * time.Second

// keySetTimeout bounds each read of Identity's own key set from its own listener.
const keySetTimeout = 5 * time.Second

// headerTimeout bounds how long a caller may take to send a request's headers, and stopTimeout how
// long the server and the jobs may take to stop.
const (
	headerTimeout = 5 * time.Second
	stopTimeout   = 10 * time.Second
)

// The listener's bounds on what a caller holds. readTimeout bounds a whole request, whose body is at
// most 16 KiB. writeTimeout bounds a request and its answer, and is Edge's longest wait for an
// answer, its read timeout of 30 s, so that Identity never cuts an answer that Edge still awaits; a
// sign-in's callback takes at most two calls to Keycloak and a transaction. idleTimeout outlasts the
// 60 s for which Edge keeps an idle connection to an upstream, so that Edge, not Identity, closes
// it. maxHeaderBytes is the most that Edge accepts, four header lines of 16 KiB.
const (
	readTimeout    = 10 * time.Second
	writeTimeout   = 30 * time.Second
	idleTimeout    = 2 * time.Minute
	maxHeaderBytes = 64 << 10
)

// riverComponent marks the log lines that River writes itself.
const riverComponent = "river"

// flushTimeout bounds the sending of the last spans when an instance stops.
const flushTimeout = 5 * time.Second

// migrationRetry is how long an instance waits before it tries its migrations again.
const migrationRetry = 2 * time.Second

// The jobs: how many one instance works at once, and how often the periodic ones run. Sessions past
// their limits end within a minute, which Collaboration's connections wait for. Registration requests
// count for an hour and unverified accounts live seven days, so an hourly expiry is soon enough.
const (
	jobConcurrency          = 10
	sessionExpiryEvery      = time.Minute
	registrationExpiryEvery = time.Hour
	// operationWatchEvery is how often the pending steps of the operations are repeated and an
	// operation in progress beyond its threshold is signalled, and comparisonEvery how often Keycloak's
	// accounts are compared with Identity's principals, a provisional value.
	operationWatchEvery = time.Minute
	comparisonEvery     = time.Hour
	// relayEvery is how long the relay waits before it looks for events again.
	relayEvery = time.Second
)

// migrate applies the migrations at the start of every instance, before its database check can pass,
// and tries again until they are applied, so that an instance started before its database becomes
// ready once the database answers. It reports false when ctx ended first.
func migrate(ctx context.Context, database *postgres.Database, logger *slog.Logger) bool {
	for {
		err := database.Migrate(ctx)
		if err == nil {
			logger.Info("the migrations are applied")
			return true
		}
		logger.Warn("the migrations could not be applied, and are tried again", "error", err)
		select {
		case <-ctx.Done():
			return false
		case <-time.After(migrationRetry):
		}
	}
}

// errTopicNotRead is the readiness failure of an instance that has not read its own topic yet.
var errTopicNotRead = errors.New("Identity's own topic is not read yet")

// topicRetry is how long an instance waits before it reads its own topic again.
const topicRetry = 2 * time.Second

// readOwnTopic reads Identity's own topic from the last position that its database recorded as
// published and re-applies what it finds, before the instance reports ready (Identity ADR 0008), and
// tries again until it succeeds, so that an instance that starts while Kafka cannot be reached stays
// not ready until it can. It reports false when ctx ended first.
func readOwnTopic(ctx context.Context, reader events.Reader, revoking revocation.Service, logger *slog.Logger) bool {
	for {
		found, err := reader.Read(ctx)
		var result revocation.Reapplied
		if err == nil {
			result, err = revoking.Reapply(ctx, found)
		}
		if err == nil {
			logger.Info("Identity's own topic is read", "events", result.Events, "applied", result.Applied,
				"recorded", result.Recorded, "operations", result.Operations)
			return true
		}
		logger.Warn("Identity's own topic could not be read, and is read again", "error", err)
		select {
		case <-ctx.Done():
			return false
		case <-time.After(topicRetry):
		}
	}
}

// serverTLS serves Identity's certificate and asks every caller for a client certificate, which it
// verifies against the installation's certificate authority when one is presented. Only the
// authentication endpoint requires one (design section 12).
func serverTLS(s settings, authority *x509.CertPool) (*tls.Config, error) {
	certificate, err := tls.LoadX509KeyPair(s.TLS.Certificate, s.TLS.Key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    authority,
	}, nil
}

// readPool reads a certificate authority's PEM file into a pool that trusts it alone.
func readPool(path string) (*x509.CertPool, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(content) {
		return nil, fmt.Errorf("%s holds no certificate", path)
	}
	return pool, nil
}
