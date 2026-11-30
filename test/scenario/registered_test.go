//go:build scenario

package scenario

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ancyloce/contelys-cloud-libs-service/barrier"
	"github.com/ancyloce/contelys-cloud-libs-service/tokens"
)

// registeredSlug is the registered domain service of the scenarios, whose access file sets
// protected_writes (projectsAccess).
const registeredSlug = "projects"

// hostGateway is the name at which a container reaches this process, through Docker's host gateway,
// as Edge's scenarios reach their stubs.
const hostGateway = "host.docker.internal"

// registeredService is the run's registered domain service, Projects, behind a stand-in for Edge's
// internal listener: a Go TLS server in this process with a certificate for the name edge, which
// serves the shared operation that installs a minimum authority version under the service's slug with
// the shared service library's own write barrier (Identity ADR 0009, ADR 0068). Edge removes the
// slug before it forwards a call, and so does this server. Every instance's configuration names it as
// Edge's internal listener. The scenarios make the service's protected writes in its database with the
// library's check, as the service's own code would (ADR 0050).
type registeredService struct {
	pool        *pgxpool.Pool
	port        int
	certificate tls.Certificate

	mu       sync.Mutex
	server   *http.Server
	verifier *tokens.Verifier
	// traceparent is the traceparent header of the last call that reached the service.
	traceparent string
}

// traceContext is a traceparent header of W3C Trace Context, version 00.
var traceContext = regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)

// startRegistered creates the service's database and starts serving it at a port of every address of
// this process.
func startRegistered(ctx context.Context) (*registeredService, error) {
	if err := sharedPostgres.exec(ctx, "CREATE DATABASE registered OWNER identity"); err != nil {
		return nil, err
	}
	pool, err := sharedPostgres.pool(ctx, "registered")
	if err != nil {
		return nil, err
	}
	if err := barrier.Migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	_, _, certificate, err := ca.IssueCertificate(edgeName)
	if err != nil {
		pool.Close()
		return nil, err
	}
	r := &registeredService{pool: pool, certificate: certificate}
	if err := r.serve(0); err != nil {
		pool.Close()
		return nil, err
	}
	return r, nil
}

// address is the address that an instance's configuration names as Edge's internal listener.
func (r *registeredService) address() string {
	return fmt.Sprintf("https://%s:%d", hostGateway, r.port)
}

// serve listens at port of every address, the container connecting through the host gateway, or at a
// free port when port is 0.
func (r *registeredService) serve(port int) error {
	listener, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return err
	}
	routes := http.NewServeMux()
	routes.Handle("/"+registeredSlug+"/", http.StripPrefix("/"+registeredSlug, r.tracing(http.HandlerFunc(r.install))))
	server := &http.Server{Handler: routes, ReadHeaderTimeout: 5 * time.Second}
	r.mu.Lock()
	r.server, r.port = server, listener.Addr().(*net.TCPAddr).Port
	r.mu.Unlock()
	go func() {
		_ = server.Serve(tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{r.certificate}}))
	}()
	return nil
}

// tracing notes the traceparent header of each call before next serves it, so that a scenario can tell
// whether Identity's calls through Edge's internal listener carry their trace (ADR 0026).
func (r *registeredService) tracing(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		r.mu.Lock()
		r.traceparent = request.Header.Get("traceparent")
		r.mu.Unlock()
		next.ServeHTTP(w, request)
	})
}

// lastTraceparent is the traceparent header of the last call that reached the service.
func (r *registeredService) lastTraceparent() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.traceparent
}

// install serves the shared operation with the library's handler, verifying workload tokens against
// the key set of the instance that the scenario trusts, and answers 503 while it trusts none.
func (r *registeredService) install(w http.ResponseWriter, request *http.Request) {
	r.mu.Lock()
	verifier := r.verifier
	r.mu.Unlock()
	if verifier == nil {
		http.Error(w, "no instance of Identity is trusted", http.StatusServiceUnavailable)
		return
	}
	// What Identity sends is what the shared operation's contract takes (ticket T21).
	checkCall(request)
	barrier.Handler(r.pool, verifier).ServeHTTP(w, request)
}

// trust makes the service verify workload tokens against the key set of instance, as a recipient
// reads Identity's key set, until the scenario ends.
func (r *registeredService) trust(t *testing.T, instance *identity) {
	t.Helper()
	verifier := tokens.New(tokens.Options{
		KeySet:     instance.url(t, "/internal/v1/keys"),
		Client:     &http.Client{Transport: &http.Transport{TLSClientConfig: trust(identityName)}, Timeout: 5 * time.Second},
		Deployable: registeredSlug,
	})
	r.mu.Lock()
	r.verifier = verifier
	r.mu.Unlock()
	t.Cleanup(func() {
		r.mu.Lock()
		r.verifier = nil
		r.mu.Unlock()
	})
}

// stop closes the service, so that Edge's internal listener cannot reach it, until start or the end of
// the scenario serves it again at the same port.
func (r *registeredService) stop(t *testing.T) {
	t.Helper()
	r.mu.Lock()
	server := r.server
	r.server = nil
	r.mu.Unlock()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		r.mu.Lock()
		stopped := r.server == nil
		r.mu.Unlock()
		if stopped {
			r.start(t)
		}
	})
}

func (r *registeredService) start(t *testing.T) {
	t.Helper()
	if err := r.serve(r.port); err != nil {
		t.Fatalf("serve the registered domain service again: %v", err)
	}
}

// close stops the service at the end of the run.
func (r *registeredService) close() {
	r.mu.Lock()
	server := r.server
	r.mu.Unlock()
	if server != nil {
		_ = server.Close()
	}
	r.pool.Close()
}

// protectedWrite is a protected write of the service in progress: its transaction has passed the
// write barrier's check and has not committed yet.
type protectedWrite struct {
	tx pgx.Tx
}

// begin starts a protected write of principal with the authority version of its internal token, as
// the service's own code would, and returns it once it has passed the barrier's check, or the check's
// refusal.
func (r *registeredService) begin(t *testing.T, principal string, authorityVersion int64) (*protectedWrite, error) {
	t.Helper()
	ctx := context.Background()
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	if err := barrier.Check(ctx, tx, barrier.AuthorityVersion{Kind: barrier.Principal, ID: principal, Version: authorityVersion}); err != nil {
		_ = tx.Rollback(ctx)
		return nil, err
	}
	return &protectedWrite{tx: tx}, nil
}

// commit commits the write.
func (w *protectedWrite) commit() error {
	err := w.tx.Commit(context.Background())
	if errors.Is(err, pgx.ErrTxClosed) {
		return errors.New("the write was rolled back")
	}
	return err
}

// write makes one protected write of principal with authorityVersion, and returns the barrier's
// refusal or nil once it has committed.
func (r *registeredService) write(t *testing.T, principal string, authorityVersion int64) error {
	t.Helper()
	write, err := r.begin(t, principal, authorityVersion)
	if err != nil {
		return err
	}
	return write.commit()
}

// forget removes the service's minimum of principal, as a restore of its database to a point before
// the minimum was installed would.
func (r *registeredService) forget(t *testing.T, principal string) {
	t.Helper()
	if _, err := r.pool.Exec(context.Background(), "DELETE FROM minimum_authority_versions WHERE kind = 'principal' AND id = $1", principal); err != nil {
		t.Fatal(err)
	}
}

// installationsWaiting counts the installations of a minimum that wait for the barrier's lock, behind
// protected writes in progress.
func (r *registeredService) installationsWaiting(t *testing.T) int {
	t.Helper()
	var waiting int
	err := r.pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_locks
		WHERE locktype = 'advisory' AND NOT granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&waiting)
	if err != nil {
		t.Fatal(err)
	}
	return waiting
}
