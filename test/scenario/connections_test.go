//go:build scenario

package scenario

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// An instance opens at most 10 connections to its database, the provisional budget of ADR 0036: on a
// host of any size and however many requests arrive together. It uses the whole budget before a
// request waits for a connection, and a request that waits is answered once one is free. A
// transaction that holds the table of registration requests keeps the registration of each address
// waiting on its connection, so more registrations at once than the budget fill the pool.
func TestAnInstanceKeepsToTenDatabaseConnections(t *testing.T) {
	const budget, together = 10, 16
	ctx := context.Background()
	k := startKeycloak(t)
	database := sharedPostgres.database(t)
	instance := startSignedInIdentity(t, k, database.url)

	// River takes the connection on which it listens just after the instance reports ready. A
	// registration whose account exists shows that River works its jobs, so the listener has its
	// connection before the registrations below take the pool's.
	first := newAddress("connections")
	if answer, body := instance.register(t, first); answer.StatusCode != http.StatusAccepted {
		t.Fatalf("the first registration: %s", describeAnswer(answer, body))
	}
	eventually(t, 30*time.Second, func() (bool, string) {
		accounts := k.accounts(t, first)
		return accounts == 1, fmt.Sprintf("the first registration gave %d accounts", accounts)
	})

	// The registrations end before the scenario does, also when it fails: closing the holder's
	// connection, which is deferred later and so runs first, releases the table.
	var waiting sync.WaitGroup
	defer waiting.Wait()
	holder, err := sharedPostgres.connect(ctx, database.name)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(ctx)
	hold, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hold.Exec(ctx, "LOCK TABLE registration_request IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	// This process connects as the administrator, so the connections of the role identity to the
	// scenario's database are the instance's. A second connection counts them, because PostgreSQL
	// shows a transaction the activity of its first look for as long as it lasts.
	watcher, err := sharedPostgres.connect(ctx, database.name)
	if err != nil {
		t.Fatal(err)
	}
	defer watcher.Close(ctx)
	held := func() int {
		t.Helper()
		var connections int
		if err := watcher.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND usename = 'identity'",
			database.name).Scan(&connections); err != nil {
			t.Fatal(err)
		}
		return connections
	}

	answers, bodies := make([]*http.Response, together), make([][]byte, together)
	for i := range together {
		waiting.Go(func() { answers[i], bodies[i] = instance.register(t, newAddress("connections")) })
	}
	most := 0
	deadline := time.Now().Add(5 * time.Second)
	for most < budget && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		most = max(most, held())
	}
	// The registrations that found no connection keep asking for one: for half a second more, none is
	// opened beyond the budget.
	for range 10 {
		time.Sleep(50 * time.Millisecond)
		most = max(most, held())
	}
	switch {
	case most > budget:
		t.Errorf("the instance held %d connections under %d registrations at once, over the %d of ADR 0036", most, together, budget)
	case most < budget:
		t.Errorf("the instance held %d connections under %d registrations at once, and not the %d of its budget", most, together, budget)
	}
	if most != budget {
		logActivity(ctx, t, watcher, database.name)
	}

	if err := hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	waiting.Wait()
	for i, answer := range answers {
		if answer == nil {
			t.Errorf("registration %d, which waited for a connection, got no answer", i+1)
		} else if answer.StatusCode != http.StatusAccepted {
			t.Errorf("registration %d, which waited for a connection: %s, want 202", i+1, describeAnswer(answer, bodies[i]))
		}
	}
}

// An address of the database that sets the pool's size is refused at start, because the budget sets
// it (design section 08): an instance exits 1, before it connects, whether the address names the
// parameter as it is or encoded.
func TestAnInstanceRefusesAnAddressThatSetsThePoolSize(t *testing.T) {
	database := sharedPostgres.database(t)
	for _, parameter := range []string{"pool_max_conns=50", "pool%5Fmax%5Fconns=50"} {
		code, output := runImage(t, newInputs(t, database.url+"&"+parameter), "-config", inputsDir+"/"+configFile)
		if code != 1 || !contains(output, "the database settings were refused", "pool_max_conns") {
			t.Errorf("an instance whose database address sets %s exited %d with %q, want 1 and the refusal", parameter, code, output)
		}
	}
}

// A database address whose connections do not all verify the server's certificate and name is refused
// at start, whether it sets another sslmode or none, which pgconn takes as prefer (ADR 0039): an
// instance exits 1, before it connects.
func TestAnInstanceRefusesADatabaseAddressThatDoesNotVerifyTheServer(t *testing.T) {
	database := sharedPostgres.database(t)
	address := fmt.Sprintf("postgres://identity@%s:5432/%s", sharedPostgres.alias, database.name)
	for _, mode := range []string{"?sslmode=disable", "?sslmode=require", "?sslmode=verify-ca", ""} {
		code, output := runImage(t, newInputs(t, address+mode), "-config", inputsDir+"/"+configFile)
		if code != 1 || !contains(output, "the database settings were refused", "sslmode=verify-full") {
			t.Errorf("an instance whose database address ends with %q exited %d with %q, want 1 and the refusal", mode, code, output)
		}
	}
}

// An internal address that is not https is refused at start, because the clients' secrets, the Admin
// API's token and the workload tokens travel over it (ADR 0039): an instance exits 1 before it
// connects.
func TestAnInstanceRefusesAnInternalAddressWithoutTLS(t *testing.T) {
	database := sharedPostgres.database(t)
	for _, setting := range []struct {
		name   string
		change func(t *testing.T, in *inputs)
	}{
		{"keycloak.internal_url", func(t *testing.T, in *inputs) {
			in.keycloak = "http://" + keycloakName + ":8080"
			in.writeConfig(t)
		}},
		{"edge.internal_url", func(t *testing.T, in *inputs) {
			config := string(in.read(t, configFile))
			changed := strings.Replace(config, "edge:\n  internal_url: https://", "edge:\n  internal_url: http://", 1)
			if changed == config {
				t.Fatal("the configuration names no https address of Edge")
			}
			in.write(t, configFile, []byte(changed))
		}},
	} {
		in := newInputs(t, database.url)
		setting.change(t, in)
		code, output := runImage(t, in, "-config", inputsDir+"/"+configFile)
		if code != 1 || !contains(output, "the configuration was refused", setting.name+" is an https address") {
			t.Errorf("an instance whose %s is not https exited %d with %q, want 1 and the refusal", setting.name, code, output)
		}
	}
}

// The listener bounds what a caller holds (design section 12): headers beyond the 64 KiB that Edge
// accepts are refused, and a request whose body does not arrive is cut once its time is out, so that
// no caller holds a connection and a handler for as long as it likes.
func TestTheListenerBoundsTheHeadersAndTheTimeOfARequest(t *testing.T) {
	instance := startIdentity(t, newInputs(t, sharedPostgres.create(t)))
	instance.becomesReady(t, "before the requests")

	padded := http.Header{"X-Padding": {strings.Repeat("a", 80<<10)}}
	if answer, body := instance.send(t, http.MethodGet, "/livez", padded, nil); answer.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("a request with 80 KiB of headers answered %s, want 431", describeAnswer(answer, body))
	}

	// A registration whose body is announced and never sent: its handler waits for the body.
	host := strings.TrimPrefix(instance.url(t, ""), "https://")
	connection, err := tls.Dial("tcp", host, trust(identityName))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	started := time.Now()
	if _, err := fmt.Fprintf(connection, "POST /api/identity/v1/registrations HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\n"+
		"Content-Type: application/json\r\nContent-Length: 100\r\n\r\n", identityName, applicationOrigin); err != nil {
		t.Fatal(err)
	}
	if err := connection.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(connection)
	if waited := time.Since(started); waited > 20*time.Second {
		t.Errorf("a request whose body never came held its connection for %s, want it cut after about 10 s", waited.Round(time.Second))
	}
}

// logActivity writes what each of the instance's connections to the database name is doing, for the
// reader of a failure.
func logActivity(ctx context.Context, t *testing.T, watcher *pgx.Conn, name string) {
	t.Helper()
	rows, err := watcher.Query(ctx, "SELECT state, coalesce(wait_event, ''), left(query, 70) FROM pg_stat_activity WHERE datname = $1 AND usename = 'identity' ORDER BY backend_start", name)
	if err != nil {
		t.Log(err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var state, wait, query string
		if err := rows.Scan(&state, &wait, &query); err != nil {
			t.Log(err)
			return
		}
		t.Logf("a connection of the instance: %s, waiting for %q: %s", state, wait, query)
	}
}
