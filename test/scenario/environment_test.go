//go:build scenario

// Package scenario holds Identity's scenarios at the deployable contract seam (Identity ADR 0009,
// design section 13). Each scenario starts the image that the image target built, with inputs of its
// own, and drives it as Edge and the other deployables would. One run shares one Docker network, one
// throwaway certificate authority, one PostgreSQL, in which each scenario gets a database of its own,
// and one Keycloak at the test baseline, started when a scenario first needs it. testcontainers-go
// removes the containers, also when a run crashes, and the keys live only in memory and in temporary
// directories outside the repository.
package scenario

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/ancyloce/contelys-cloud-libs-service/outbox"

	"github.com/ancyloce/contelys-cloud-identity/test/fixture"
)

// image is the image under test: the one that the image target built, or the tag of it that
// SCENARIO_IMAGE_TAG names. A run that tests a build of its own tags the build and sets the
// variable, so that a parallel run's build under the same name does not replace it.
var image = tagged("contelys/identity", os.Getenv("SCENARIO_IMAGE_TAG"))

// tagged is repository with tag, or repository alone when tag is empty.
func tagged(repository, tag string) string {
	if tag == "" {
		return repository
	}
	return repository + ":" + tag
}

const (
	// postgresImage is the PostgreSQL of the tests, the shared service library's pin.
	postgresImage = "postgres:18-alpine@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71"
	// keycloakImage is the test baseline of design section 09, pinned by its index digest.
	keycloakImage = "quay.io/keycloak/keycloak:26.8.2@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3"

	// listener is the port that Identity serves HTTPS on in the scenarios.
	listener = "8443/tcp"
	// inputsDir is where an Identity container mounts its inputs.
	inputsDir = "/etc/identity"
	// identityName is the name that Identity's certificate carries (ADR 0039).
	identityName = "identity"
	// revision is the configuration revision that the scenarios' files carry.
	revision = "0123456789abcdef0123456789abcdef01234567"
	// authenticationHostname is Keycloak's public hostname in the scenarios (design section 09).
	authenticationHostname = "auth.example.test"
	// edgeName is the name that Edge's certificate carries (ADR 0039), which the stand-in for Edge's
	// internal listener presents too.
	edgeName = "edge"
)

// The environment that one run shares.
var (
	dockerNetwork *testcontainers.DockerNetwork
	ca            *fixture.Authority
	// sharedPostgres is the run's PostgreSQL, at the alias postgres on the run's network.
	sharedPostgres *postgresServer
	// password is the password of the role identity in every PostgreSQL of the run.
	password = rand.Text()
	// databases counts the databases that scenarios created, to name the next one.
	databases atomic.Int64
	// registered is the run's registered domain service, which every instance reaches as Edge's
	// internal listener.
	registered *registeredService
)

func TestMain(m *testing.M) {
	code, err := runWith(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "the scenarios' environment:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func runWith(m *testing.M) (int, error) {
	ctx := context.Background()
	var err error
	if ca, err = fixture.NewAuthority(); err != nil {
		return 0, err
	}
	if dockerNetwork, err = network.New(ctx); err != nil {
		return 0, err
	}
	defer func() { _ = dockerNetwork.Remove(ctx) }()
	if sharedPostgres, err = startPostgres(ctx, "postgres"); err != nil {
		return 0, err
	}
	defer func() { _ = testcontainers.TerminateContainer(sharedPostgres.container) }()
	if registered, err = startRegistered(ctx); err != nil {
		return 0, fmt.Errorf("the registered domain service: %w", err)
	}
	defer registered.close()
	if err = loadContracts(); err != nil {
		return 0, fmt.Errorf("the shared contracts: %w", err)
	}
	if traces, err = startTraceReceiver(); err != nil {
		return 0, fmt.Errorf("the receiver of the spans: %w", err)
	}
	err = startKafka(ctx)
	defer func() { _ = testcontainers.TerminateContainer(kafkaContainer) }()
	if err != nil {
		return 0, fmt.Errorf("Kafka: %w", err)
	}
	err = startMailpit(ctx)
	defer func() { _ = testcontainers.TerminateContainer(mailpit) }()
	if err != nil {
		return 0, fmt.Errorf("Mailpit: %w", err)
	}
	code := m.Run()
	stopKeycloak()
	// Every answer of the run is one that Identity's contract gives its operation, and every call of
	// the shared operation one that its contract takes (design section 13).
	if found := breaches(); len(found) > 0 {
		fmt.Fprintf(os.Stderr, "Identity broke a contract %d times:\n%s\n", len(found), strings.Join(found, "\n"))
		code = max(code, 1)
	}
	// The sample of the whole run holds no personal data and no credential (design section 12).
	if found := violations(); len(found) > 0 {
		fmt.Fprintf(os.Stderr, "the sample of the run holds what it must not, %d times:\n%s\n", len(found), strings.Join(found, "\n"))
		code = max(code, 1)
	}
	return code, nil
}

// postgresServer is one PostgreSQL on the run's network, with the role identity that Identity connects as.
type postgresServer struct {
	container *postgres.PostgresContainer
	alias     string
}

// startPostgres starts a PostgreSQL at alias on the run's network, which serves TLS with a certificate
// for alias from the run's authority, and creates the role identity in it.
func startPostgres(ctx context.Context, alias string) (*postgresServer, error) {
	certificate, key, _, err := ca.IssueCertificate(alias)
	if err != nil {
		return nil, err
	}
	c, err := postgres.Run(ctx, postgresImage,
		postgres.WithUsername("admin"), postgres.WithPassword(rand.Text()),
		postgres.BasicWaitStrategies(), network.WithNetwork([]string{alias}, dockerNetwork),
		servesTLS(certificate, key))
	if err != nil {
		return nil, err
	}
	d := &postgresServer{container: c, alias: alias}
	// rand.Text is base32, so the password needs no escaping.
	if err := d.exec(ctx, "CREATE ROLE identity LOGIN PASSWORD '"+password+"'"); err != nil {
		_ = testcontainers.TerminateContainer(c)
		return nil, err
	}
	return d, nil
}

// servesTLS makes PostgreSQL serve TLS with certificate and key. PostgreSQL reads a key only when its
// own user owns it with mode 0600, so the container installs both files so before the image's
// entrypoint starts the server with the module's command.
func servesTLS(certificate, key []byte) testcontainers.CustomizeRequestOption {
	const install = `install -o postgres -g postgres -m 0600 /tls/server.key /var/lib/postgresql/server.key &&
install -o postgres -g postgres -m 0644 /tls/server.crt /var/lib/postgresql/server.crt &&
exec docker-entrypoint.sh "$@" -c ssl=on -c ssl_cert_file=/var/lib/postgresql/server.crt -c ssl_key_file=/var/lib/postgresql/server.key`
	return func(request *testcontainers.GenericContainerRequest) error {
		request.Files = append(request.Files,
			testcontainers.ContainerFile{Reader: bytes.NewReader(certificate), ContainerFilePath: "/tls/server.crt", FileMode: 0o644},
			testcontainers.ContainerFile{Reader: bytes.NewReader(key), ContainerFilePath: "/tls/server.key", FileMode: 0o600})
		request.Entrypoint = []string{"sh", "-c", install, "sh"}
		return nil
	}
}

// databaseURL is the address at which Identity reaches the database name on the PostgreSQL at alias,
// without a password, over TLS that verifies the server's certificate for alias against the run's
// authority, as an installation's address does.
func databaseURL(alias, name string) string {
	return fmt.Sprintf("postgres://identity@%s:5432/%s?sslmode=verify-full&sslrootcert=%s/%s", alias, name, inputsDir, trustStore)
}

func (d *postgresServer) exec(ctx context.Context, sql string) error {
	conn, err := d.connect(ctx, "")
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	_, err = conn.Exec(ctx, sql)
	return err
}

// connect connects this process as the administrator to the database name, or to the administrator's
// own when name is empty.
func (d *postgresServer) connect(ctx context.Context, name string) (*pgx.Conn, error) {
	address, err := d.container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		return nil, err
	}
	config, err := pgx.ParseConfig(address)
	if err != nil {
		return nil, err
	}
	if name != "" {
		config.Database = name
	}
	return pgx.ConnectConfig(ctx, config)
}

// pool connects this process to the database name as the role identity, which owns it.
func (d *postgresServer) pool(ctx context.Context, name string) (*pgxpool.Pool, error) {
	address, err := d.container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		return nil, err
	}
	config, err := pgxpool.ParseConfig(address)
	if err != nil {
		return nil, err
	}
	config.ConnConfig.User, config.ConnConfig.Password, config.ConnConfig.Database = "identity", password, name
	return pgxpool.NewWithConfig(ctx, config)
}

// create creates an empty database that the role identity owns, and returns the address at which
// Identity reaches it, without a password.
func (d *postgresServer) create(t *testing.T) string {
	t.Helper()
	return d.database(t).url
}

// scenarioDatabase is the database of one scenario, which Identity reaches at url.
type scenarioDatabase struct {
	server    *postgresServer
	name, url string
}

// database creates a database that the role identity owns, in which nothing has been restored: the
// positions of its outbox are at the end of the run's topic of the principal family, which the events
// of earlier scenarios fill (seedPositions).
func (d *postgresServer) database(t *testing.T) *scenarioDatabase {
	t.Helper()
	name := fmt.Sprintf("identity_%d", databases.Add(1))
	if err := d.exec(context.Background(), "CREATE DATABASE "+name+" OWNER identity"); err != nil {
		t.Fatal(err)
	}
	if err := d.seedPositions(context.Background(), name); err != nil {
		t.Fatalf("the positions of the database %s: %v", name, err)
	}
	return &scenarioDatabase{server: d, name: name, url: databaseURL(d.alias, name)}
}

// seedPositions creates the outbox's tables in the database name, as the role identity, with the
// shared service library's own migrations, and records the end of each partition of the run's topic as
// the last position published. Without that, an instance on a new database would read the topic from
// its start, as after a restore to a point before its first event (Identity ADR 0008), and find the
// events of every earlier scenario of the run. An installation's topic holds only its own events.
func (d *postgresServer) seedPositions(ctx context.Context, name string) error {
	pool, err := d.pool(ctx, name)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := outbox.Migrate(ctx, pool); err != nil {
		return err
	}
	ends, err := topicEnds(ctx)
	if err != nil {
		return err
	}
	for partition, end := range ends {
		if end == 0 {
			continue
		}
		if _, err := pool.Exec(ctx, "INSERT INTO outbox_positions (topic, partition, last_offset) VALUES ($1, $2, $3)",
			principalTopic, partition, end-1); err != nil {
			return err
		}
	}
	return nil
}

// advance moves time forward by elapsed for every session in the database, as if that long had passed
// since each sign-in and each request it last recorded. The scenarios cannot wait for the hour and
// the twelve hours of the session's limits, so this stands in for the clock; every outcome is still
// read from Identity's answers and events.
func (s *scenarioDatabase) advance(t *testing.T, elapsed time.Duration) {
	t.Helper()
	s.exec(t, "UPDATE session SET signed_in_at = signed_in_at - make_interval(secs => $1), last_seen_at = last_seen_at - make_interval(secs => $1)",
		elapsed.Seconds())
}

// exec runs sql in the database as the administrator.
func (s *scenarioDatabase) exec(t *testing.T, sql string, arguments ...any) {
	t.Helper()
	ctx := context.Background()
	conn, err := s.server.connect(ctx, s.name)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, sql, arguments...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// inputs is what one Identity instance reads, in a directory that it mounts at /etc/identity: its
// configuration with the access files of the scenario's set, its certificate and the trust store, and
// its secrets as files (ADR 0020).
type inputs struct {
	// revision is the configuration revision that the file carries, which a rotation changes.
	dir, databaseURL, revision string
	// secrets holds the secrets of the scenario's deployables by their slugs, those whose digests the
	// configuration holds: one for each, or two while one rotates (design section 06).
	secrets map[string][]string
	// keys names the files of the signing keys that the configuration names, which a rotation changes:
	// the key that signs each kind, and the public keys that the key set publishes beside them.
	keys keyFiles
	// kafka is the configuration's section kafka, which reaches the run's broker without TLS unless a
	// scenario gives another.
	kafka string
	// keycloak is Keycloak's internal address, the run's Keycloak unless a scenario gives another.
	keycloak string
}

// keyFiles are the paths of signing keys in the inputs: the private key that signs each kind of token,
// and the public keys that are published while a key rotates (design section 12).
type keyFiles struct {
	internal, workload                   string
	publishedInternal, publishedWorkload []string
}

// The paths of the inputs, relative to the directory.
const (
	configFile          = "config.yaml"
	internalSigningKey  = "secrets/internal-signing-key.pem"
	workloadSigningKey  = "secrets/workload-signing-key.pem"
	databasePassword    = "secrets/database-password"
	keycloakSecret      = "secrets/keycloak-client-secret"
	keycloakAdminSecret = "secrets/keycloak-admin-client-secret"
	identityCertificate = "tls/identity.crt"
	identityKey         = "tls/identity.key"
	trustStore          = "tls/ca.crt"
	accessFiles         = "access"
)

// The access files of the scenarios' set, as the deployment renders them from the shared contracts
// (Identity ADR 0009). Identity's own is the one of the contracts. Projects stands for a registered
// domain service, with an operation of its own besides the shared one.
const (
	identityAccess = `protected_writes: false
operations:
  lookUpPrincipals: [notifications, organization-access]
`
	projectsAccess = `protected_writes: true
operations:
  installMinimumAuthorityVersion: [identity, organization-access]
  readProject: [sites, organization-access]
`
)

// deployables are the deployables of the scenarios that request workload tokens with a secret.
var deployables = []string{"notifications", "organization-access", "sites"}

// newInputs writes a complete set of inputs for an instance whose database is at databaseURL.
func newInputs(t *testing.T, databaseURL string) *inputs {
	t.Helper()
	in := &inputs{dir: t.TempDir(), databaseURL: databaseURL, revision: revision, secrets: map[string][]string{},
		keys:  keyFiles{internal: internalSigningKey, workload: workloadSigningKey},
		kafka: fmt.Sprintf("  brokers: [\"%s:9092\"]\n", kafkaName), keycloak: "https://" + keycloakName + ":8443"}
	for _, slug := range deployables {
		in.secrets[slug] = []string{rand.Text()}
	}
	in.write(t, accessFiles+"/identity.yaml", []byte(identityAccess))
	in.write(t, accessFiles+"/projects.yaml", []byte(projectsAccess))
	certificate, key, _ := ca.Issue(t, identityName)
	in.write(t, identityCertificate, certificate)
	in.write(t, identityKey, key)
	in.write(t, trustStore, ca.PEM)
	in.write(t, databasePassword, []byte(password+"\n"))
	in.write(t, internalSigningKey, fixture.SigningKey(t))
	in.write(t, workloadSigningKey, fixture.SigningKey(t))
	// A scenario that signs in replaces the secrets with those that the realm gives the clients
	// identity and identity-admin.
	in.write(t, keycloakSecret, []byte(rand.Text()))
	in.write(t, keycloakAdminSecret, []byte(rand.Text()))
	in.writeConfig(t)
	return in
}

// writeConfig writes the configuration of the inputs, with the digests of the deployables' secrets and
// the signing keys.
func (in *inputs) writeConfig(t *testing.T) {
	t.Helper()
	var published strings.Builder
	if len(in.keys.publishedInternal)+len(in.keys.publishedWorkload) > 0 {
		published.WriteString("  published:\n")
		for _, kind := range []struct {
			name  string
			files []string
		}{{"internal", in.keys.publishedInternal}, {"workload", in.keys.publishedWorkload}} {
			paths := make([]string, len(kind.files))
			for n, file := range kind.files {
				paths[n] = fmt.Sprintf("%q", inputsDir+"/"+file)
			}
			fmt.Fprintf(&published, "    %s: [%s]\n", kind.name, strings.Join(paths, ", "))
		}
	}
	var digests strings.Builder
	for _, slug := range slices.Sorted(maps.Keys(in.secrets)) {
		fmt.Fprintf(&digests, "  %s: [", slug)
		for n, secret := range in.secrets[slug] {
			if n > 0 {
				digests.WriteString(", ")
			}
			fmt.Fprintf(&digests, "%q", digest(secret))
		}
		digests.WriteString("]\n")
	}
	in.write(t, configFile, []byte(fmt.Sprintf(`revision: %s
listen: ":8443"
tls:
  certificate: %[2]s/%[3]s
  key: %[2]s/%[4]s
  authority: %[2]s/%[5]s
database:
  url: %[6]s
  password_file: %[2]s/%[7]s
signing_keys:
  internal: %[2]s/%[8]s
  workload: %[2]s/%[9]s
%[21]sapplication_origin: %[10]s
keycloak:
  public_url: https://%[11]s
  internal_url: %[12]s
  realm: %[13]s
  client_id: %[14]s
  client_secret_file: %[2]s/%[15]s
  admin_client_id: %[16]s
  admin_client_secret_file: %[2]s/%[17]s
kafka:
%[18]sedge:
  internal_url: %[22]s
access_files: %[2]s/%[19]s
telemetry:
  collector_url: %[23]s
secret_digests:
%[20]s`, in.revision, inputsDir, identityCertificate, identityKey, trustStore, in.databaseURL, databasePassword,
		in.keys.internal, in.keys.workload, applicationOrigin, authenticationHostname, in.keycloak, realmName,
		identityClientID, keycloakSecret, adminClientID, keycloakAdminSecret, in.kafka, accessFiles, digests.String(), published.String(),
		registered.address(), traces.url())))
}

// digest is the digest of a deployable's secret that Identity's configuration holds: SHA-256 in
// lowercase hex (design section 06).
func digest(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// write writes one input file, readable for the user that Identity runs as, as a deployment gives it.
func (in *inputs) write(t *testing.T, name string, content []byte) {
	t.Helper()
	path := filepath.Join(in.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(in.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// The file is written beside its place and renamed into it, so that Identity never reads half of it.
	next := path + ".next"
	if err := os.WriteFile(next, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(next, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, path); err != nil {
		t.Fatal(err)
	}
}

// read returns the content of one input file.
func (in *inputs) read(t *testing.T, name string) []byte {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(in.dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// remove removes one input file.
func (in *inputs) remove(t *testing.T, name string) {
	t.Helper()
	if err := os.Remove(filepath.Join(in.dir, name)); err != nil {
		t.Fatal(err)
	}
}

// identity is one running Identity instance, with the inputs that it mounts, and whether the scenario
// stopped it.
type identity struct {
	container *testcontainers.DockerContainer
	inputs    *inputs
	stopped   bool
}

// startIdentity starts an Identity instance that mounts in, and waits until it is live, which says
// nothing yet about whether it is ready.
func startIdentity(t *testing.T, in *inputs) *identity {
	t.Helper()
	c, err := testcontainers.GenericContainer(context.Background(), testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:          image,
			ExposedPorts:   []string{listener},
			Networks:       []string{dockerNetwork.Name},
			NetworkAliases: map[string][]string{dockerNetwork.Name: {identityName}},
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.Binds = append(hc.Binds, in.dir+":"+inputsDir+":ro")
				// The instance reaches the run's registered domain service in this process.
				hc.ExtraHosts = append(hc.ExtraHosts, hostGateway+":host-gateway")
			},
			WaitingFor: wait.ForHTTP("/livez").WithPort(listener).
				WithTLS(true, trust(identityName)).
				WithStartupTimeout(time.Minute),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, c)
	if c != nil {
		t.Cleanup(func() { printLogs(t, c) })
	}
	if err != nil {
		t.Fatalf("start Identity: %v", err)
	}
	instance := &identity{container: c.(*testcontainers.DockerContainer), inputs: in}
	// The instance's log and metrics join the run's sample before its container is removed.
	t.Cleanup(func() { sampleInstance(t, instance) })
	return instance
}

// stop stops the instance as a rolling restart does, with SIGTERM, and leaves the container to the
// scenario's cleanup.
func (i *identity) stop(t *testing.T) {
	t.Helper()
	timeout := 15 * time.Second
	i.stopped = true
	if err := i.container.Stop(context.Background(), &timeout); err != nil {
		t.Fatalf("stop Identity: %v", err)
	}
}

// printLogs shows the container's logs when the scenario failed.
func printLogs(t *testing.T, c testcontainers.Container) {
	if !t.Failed() {
		return
	}
	t.Logf("the container's logs:\n%s", output(c))
}

// output is what the container c wrote, or why it cannot be read.
func output(c testcontainers.Container) string {
	logs, err := c.Logs(context.Background())
	if err != nil {
		return err.Error()
	}
	defer logs.Close()
	content, err := io.ReadAll(logs)
	if err != nil {
		return err.Error()
	}
	return string(content)
}

// lastLines returns the last n lines that the container c wrote, or why they cannot be read.
func lastLines(c testcontainers.Container, n int) string {
	if c == nil {
		return "(no container)"
	}
	lines := strings.Split(strings.TrimSpace(output(c)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// trust verifies a server's certificate for name against the run's certificate authority alone.
func trust(name string) *tls.Config {
	return &tls.Config{RootCAs: ca.Pool(), ServerName: name}
}

// client sends requests to Identity over TLS and verifies its certificate against the run's
// certificate authority. It presents certificate when it is not nil.
func (i *identity) client(certificate *tls.Certificate) *http.Client {
	config := trust(identityName)
	if certificate != nil {
		config.Certificates = []tls.Certificate{*certificate}
	}
	return &http.Client{
		Transport: observing{next: &http.Transport{TLSClientConfig: config}},
		Timeout:   10 * time.Second,
		// A redirect is an answer of Identity's to look at, not to follow.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// url is the address of path on the instance, as this test process reaches it.
func (i *identity) url(t *testing.T, path string) string {
	t.Helper()
	endpoint, err := i.container.PortEndpoint(context.Background(), listener, "https")
	if err != nil {
		t.Fatal(err)
	}
	return endpoint + path
}

// send sends one request with body, which may be nil, and without a client certificate, as a caller
// through Edge's listeners does, and returns the answer with its body read.
func (i *identity) send(t *testing.T, method, path string, header http.Header, body []byte) (*http.Response, []byte) {
	t.Helper()
	request, err := http.NewRequest(method, i.url(t, path), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range header {
		request.Header[name] = values
	}
	answer, err := i.client(nil).Do(request)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer answer.Body.Close()
	answered, err := io.ReadAll(answer.Body)
	if err != nil {
		t.Fatal(err)
	}
	return answer, answered
}

// do sends one request without a body, presenting certificate when it is not nil, and returns the
// answer with its body read.
func (i *identity) do(t *testing.T, method, path string, header http.Header, certificate *tls.Certificate) (*http.Response, []byte) {
	t.Helper()
	request, err := http.NewRequest(method, i.url(t, path), nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range header {
		request.Header[name] = values
	}
	answer, err := i.client(certificate).Do(request)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer answer.Body.Close()
	body, err := io.ReadAll(answer.Body)
	if err != nil {
		t.Fatal(err)
	}
	return answer, body
}

// readiness is the body of GET /readyz.
type readiness struct {
	Ready  bool `json:"ready"`
	Checks []struct {
		Name     string `json:"name"`
		Required bool   `json:"required"`
		OK       bool   `json:"ok"`
	} `json:"checks"`
}

// failing names the required checks that failed.
func (r readiness) failing() []string {
	var names []string
	for _, check := range r.Checks {
		if check.Required && !check.OK {
			names = append(names, check.Name)
		}
	}
	return names
}

// readiness asks the instance whether it is ready, without a client certificate, as Edge's health
// checks and the platform's probes do (design section 12).
func (i *identity) readiness(t *testing.T) (int, readiness) {
	t.Helper()
	answer, body := i.do(t, http.MethodGet, "/readyz", nil, nil)
	var r readiness
	if err := json.Unmarshal(body, &r); err != nil {
		t.Fatalf("GET /readyz answered %d with %q: %v", answer.StatusCode, body, err)
	}
	return answer.StatusCode, r
}

// becomesReady waits until the instance reports ready, and fails the scenario with what it last
// answered.
func (i *identity) becomesReady(t *testing.T, when string) {
	t.Helper()
	eventually(t, 30*time.Second, func() (bool, string) {
		status, r := i.readiness(t)
		return status == http.StatusOK && r.Ready, when + ": " + describe(status, r)
	})
}

// becomesNotReady waits until the instance reports not ready, with exactly failing as the required
// checks that fail.
func (i *identity) becomesNotReady(t *testing.T, when string, failing ...string) {
	t.Helper()
	eventually(t, 30*time.Second, func() (bool, string) {
		status, r := i.readiness(t)
		return status == http.StatusServiceUnavailable && !r.Ready && slices.Equal(r.failing(), failing),
			when + ": " + describe(status, r)
	})
}

// describe says what GET /readyz answered, for a failed scenario.
func describe(status int, r readiness) string {
	return fmt.Sprintf("GET /readyz answered %d, ready %t, failing %v", status, r.Ready, r.failing())
}

// eventually asks condition every half second until it holds or timeout passes, and then fails the
// scenario with what condition last reported.
func eventually(t *testing.T, timeout time.Duration, condition func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		ok, state := condition()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after %s: %s", timeout, state)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// contains reports whether s holds every one of parts.
func contains(s string, parts ...string) bool {
	for _, part := range parts {
		if !strings.Contains(s, part) {
			return false
		}
	}
	return true
}

// forwarded is what Edge sends Identity's authentication endpoint about the request it authenticates
// (design section 05), with a request ID of its own.
func forwarded() http.Header {
	return http.Header{
		"X-Forwarded-Method": {http.MethodGet},
		"X-Forwarded-Proto":  {"https"},
		"X-Forwarded-Host":   {"app.example.test"},
		"X-Forwarded-Uri":    {"/api/projects/v1/projects"},
		"X-Request-Id":       {"request-" + rand.Text()},
	}
}

// edgeCall is what Edge sends Identity's authentication endpoint about the request it authenticates
// (design section 05). An empty method is GET, an empty proto https, an empty request ID a new one,
// and a nil origin no Origin header. websocket marks a WebSocket handshake, which Edge authenticates
// with the same call. header adds further headers.
type edgeCall struct {
	cookie, method, proto, requestID string
	origin                           *string
	websocket                        bool
	header                           http.Header
}

// call calls the authentication endpoint as Edge does for a request on an authenticated route: with
// Edge's certificate, the forwarded headers and the browser's session cookie when there is one. It
// returns the request ID that it sent with the answer.
func (i *identity) call(t *testing.T, c edgeCall) (requestID string, answer *http.Response, body []byte) {
	t.Helper()
	_, _, edge := ca.Issue(t, "edge")
	header := forwarded()
	header.Set("X-Forwarded-Method", cmp.Or(c.method, http.MethodGet))
	header.Set("X-Forwarded-Proto", cmp.Or(c.proto, "https"))
	if c.requestID != "" {
		header.Set("X-Request-Id", c.requestID)
	}
	if c.websocket {
		header.Set("X-Forwarded-Uri", "/api/collaboration/v1/documents/42/live")
	}
	if c.origin != nil {
		header["Origin"] = []string{*c.origin}
	}
	if c.cookie != "" {
		header.Set("Cookie", sessionCookie+"="+c.cookie)
	}
	for name, values := range c.header {
		header[name] = values
	}
	answer, body = i.do(t, http.MethodGet, authenticationPath, header, &edge)
	return header.Get("X-Request-Id"), answer, body
}

// authenticate calls the authentication endpoint for a GET without Origin, with the browser's session
// cookie when cookie is not empty.
func (i *identity) authenticate(t *testing.T, cookie string) (requestID string, answer *http.Response, body []byte) {
	t.Helper()
	return i.call(t, edgeCall{cookie: cookie})
}

// The cookies of a browser at Identity (design section 04).
const (
	sessionCookie = "__Host-session"
	signInCookie  = "__Host-sign-in"
)
