//go:build scenario

package scenario

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/ancyloce/contelys-cloud-libs-service/barrier"
)

// The types of the family's revocation messages, as ce_type names them.
const (
	principalDisabled = "contelys.identity.v1.PrincipalDisabled"
	principalEnabled  = "contelys.identity.v1.PrincipalEnabled"
	principalErased   = "contelys.identity.v1.PrincipalErased"
)

// An operator disables a principal with one command, which names the principal, the reason and the
// operator, and only records the operation (Identity ADR 0007). From its commit admission refuses the
// principal: the command's transaction ended both of its sessions, so their next requests get 401,
// and a lookup answers the principal as disabled. The transaction wrote PrincipalDisabled with the
// raised authority version and a SessionEnded for each session, each at a revision of its own (design
// sections 07 and 08). A second disable, an enable of an active principal and a command for an unknown
// principal are refused and record nothing.
func TestAnOperatorDisablesAPrincipalAndAdmissionRefusesItAtOnce(t *testing.T) {
	k, instance := signInEnvironment(t)
	browser := instance.signIn(t, k)
	second := instance.signInAs(t, k, browser.address, browser.password)
	other := instance.signIn(t, k)
	if code, output := instance.command(t, "enable", browser.principal); code != 1 || !contains(output, "not disabled") {
		t.Errorf("an enable of an active principal exited %d with %q, want 1 and that it is not disabled", code, output)
	}

	operation := instance.operate(t, "disable", browser.principal)

	for _, session := range []signedIn{browser, second} {
		if _, answer, body := instance.authenticate(t, session.cookie); answer.StatusCode != http.StatusUnauthorized {
			t.Errorf("a request of a session of the disabled principal answered %d %s, want 401", answer.StatusCode, body)
		}
	}
	if _, answer, body := instance.authenticate(t, other.cookie); answer.StatusCode != http.StatusOK {
		t.Errorf("another principal's request answered %d %s, want 200", answer.StatusCode, body)
	}
	if state := instance.stateOf(t, browser.principal); state != "disabled" {
		t.Errorf("a lookup answers the principal as %s, want disabled", state)
	}

	events := eventsOf(t, browser.principal, 30*time.Second, func(events []published) bool {
		return len(ofType(events, principalDisabled)) == 1 && len(ofType(events, sessionEnded)) == 2
	})
	disabled := ofType(events, principalDisabled)[0]
	if disabled.AuthorityVersion != 2 {
		t.Errorf("PrincipalDisabled carries the authority version %d, want 2, raised from 1", disabled.AuthorityVersion)
	}
	var revisions []int64
	var ended []string
	for _, event := range events {
		expectCloudEvent(t, event)
		revisions = append(revisions, event.Revision)
		if event.Type == sessionEnded {
			ended = append(ended, event.Session)
		}
	}
	if compacted := slices.Compact(slices.Clone(revisions)); len(compacted) != len(revisions) {
		t.Errorf("the principal's events carry the revisions %v, want each its own", revisions)
	}
	slices.Sort(ended)
	if want := sorted(browser.session, second.session); !slices.Equal(ended, want) {
		t.Errorf("SessionEnded names the sessions %v, want %v", ended, want)
	}

	if code, output := instance.command(t, "disable", browser.principal); code != 1 || !contains(output, "not active") {
		t.Errorf("a second disable exited %d with %q, want 1 and that the principal is not active", code, output)
	}
	if code, output := instance.command(t, "erase", "unknown-principal"); code != 1 || !contains(output, "no principal") {
		t.Errorf("an erasure of an unknown principal exited %d with %q, want 1 and that there is no such principal", code, output)
	}
	if after := eventsOf(t, browser.principal, 10*time.Second, always); len(after) != len(events) {
		t.Errorf("the refused commands published %d events, want none", len(after)-len(events))
	}
	if operation == "" {
		t.Error("the command named no operation")
	}
}

// A disabled principal cannot sign in again, whatever Keycloak says. The disable's own Keycloak step
// disables the account, so the scenario enables it again behind Identity's back, as it is before that
// step has run: Keycloak then lets the person through, and Identity's callback answers 403
// principal_not_active and sets no session cookie (design sections 04 and 07).
func TestADisabledPrincipalCannotSignInAgainWhateverKeycloakSays(t *testing.T) {
	k, instance := signInEnvironment(t)
	registered.trust(t, instance)
	browser := instance.signIn(t, k)
	operation := instance.operate(t, "disable", browser.principal)
	eventually(t, time.Minute, func() (bool, string) { return succeeded(instance, operation), "the disable has not succeeded" })
	instance.compared(t)
	k.setEnabled(t, k.accountID(t, browser.address), true)

	started := instance.startSignIn(t, "/")
	completed := instance.complete(t, k.authorize(t, started.location, browser.address, browser.password), started.cookie.Value)

	if completed.answer.StatusCode != http.StatusForbidden || problemCode(completed.body) != "principal_not_active" || completed.session != nil {
		t.Errorf("the callback of the disabled principal's sign-in answered %d %s, with a session cookie %t, want 403 principal_not_active without one",
			completed.answer.StatusCode, completed.body, completed.session != nil)
	}
	if state := instance.stateOf(t, browser.principal); state != "disabled" {
		t.Errorf("after the refused sign-in a lookup answers the principal as %s, want disabled", state)
	}
}

// A disable whose transaction PostgreSQL aborts to break a deadlock runs again and records the
// operation. The ending of a session locks the session and then its principal, and a disable the
// principal and then its sessions, so the two can wait for each other (design section 07). The scenario
// stands in for an ending in progress: it holds the session's row, and once the disable waits for that
// row it asks for the principal's, as a sign-out does. It looks for a deadlock later than the disable
// does, so PostgreSQL aborts the disable.
func TestADisableThatPostgreSQLAbortsToBreakADeadlockRunsAgain(t *testing.T) {
	k := startKeycloak(t)
	database := sharedPostgres.database(t)
	instance := startSignedInIdentity(t, k, database.url)
	browser := instance.signIn(t, k)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	connection, err := sharedPostgres.connect(ctx, database.name)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	ending, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ending.Rollback(context.Background()) }()
	if _, err := ending.Exec(ctx, "SET LOCAL deadlock_timeout = '1min'"); err != nil {
		t.Fatal(err)
	}
	if held, err := ending.Exec(ctx, "SELECT FROM session WHERE id = $1 FOR UPDATE", browser.session); err != nil || held.RowsAffected() != 1 {
		t.Fatalf("the ending in progress holds %d sessions: %v", held.RowsAffected(), err)
	}
	crossed := make(chan error, 1)
	go func() {
		crossed <- func() error {
			// The disable waits for the session's row once a transaction waits for this one.
			for waiting := 0; waiting == 0; time.Sleep(50 * time.Millisecond) {
				err := ending.QueryRow(ctx, `SELECT count(*) FROM pg_locks
					WHERE locktype = 'transactionid' AND NOT granted AND transactionid = pg_current_xact_id()::xid`).Scan(&waiting)
				if err != nil {
					return err
				}
			}
			if _, err := ending.Exec(ctx, "SELECT FROM principal WHERE id = $1 FOR UPDATE", browser.principal); err != nil {
				return err
			}
			return ending.Rollback(ctx)
		}()
	}()

	code, output := instance.command(t, "disable", browser.principal)

	select {
	case err := <-crossed:
		if err != nil {
			t.Fatalf("the ending in progress: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the ending in progress never got the principal's row, and identity disable exited %d with %q", code, output)
	}
	if code != 0 || !operationLine.MatchString(output) {
		t.Fatalf("identity disable exited %d with %q, want 0 and the operation it recorded", code, output)
	}
	if _, answer, body := instance.authenticate(t, browser.cookie); answer.StatusCode != http.StatusUnauthorized {
		t.Errorf("a request of the disabled principal's session answered %d %s, want 401", answer.StatusCode, body)
	}
	if state := instance.stateOf(t, browser.principal); state != "disabled" {
		t.Errorf("a lookup answers the principal as %s, want disabled", state)
	}
}

// operationLine is how an operator command reports the operation that it recorded.
var operationLine = regexp.MustCompile(`recorded the operation ([A-Z0-9]+)`)

// operate runs the operator command kind for principal, as an operator does on a VM through Ansible,
// with the instance's configuration, and returns the identifier of the operation that it recorded.
func (i *identity) operate(t *testing.T, kind, principal string) string {
	t.Helper()
	code, output := i.command(t, kind, principal)
	match := operationLine.FindStringSubmatch(output)
	if code != 0 || match == nil {
		t.Fatalf("identity %s exited %d with %q, want 0 and the operation it recorded", kind, code, output)
	}
	return match[1]
}

// command runs the operator command kind for principal with a reason and an operator's name, and
// returns its exit code and what it wrote.
func (i *identity) command(t *testing.T, kind, principal string) (int, string) {
	t.Helper()
	return runWithInputs(t, i.inputs, kind, "-config", inputsDir+"/"+configFile,
		"-principal", principal, "-reason", "the scenario's reason", "-operator", "an operator")
}

// runWithInputs runs the image with args on the run's network, with the inputs mounted as an instance
// mounts them, until it exits, and returns its exit code and what it wrote.
func runWithInputs(t *testing.T, in *inputs, args ...string) (int, string) {
	t.Helper()
	ctx := context.Background()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:    image,
			Cmd:      args,
			Networks: []string{dockerNetwork.Name},
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.Binds = append(hc.Binds, in.dir+":"+inputsDir+":ro")
			},
			WaitingFor: wait.ForExit().WithExitTimeout(time.Minute),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("run identity %v: %v", args, err)
	}
	state, err := c.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return state.ExitCode, output(c)
}

// stateOf is the state of principal as Organization Access's lookup answers it.
func (i *identity) stateOf(t *testing.T, principal string) string {
	t.Helper()
	answer, body := i.lookUp(t, i.workloadToken(t, "organization-access", "identity"), principal)
	if answer.StatusCode != http.StatusOK {
		t.Fatalf("the lookup of the principal answered %d %s", answer.StatusCode, body)
	}
	found, _ := lookupResult(t, body)
	if len(found) != 1 {
		t.Fatalf("the lookup of the principal answered %s", body)
	}
	return found[0].State
}

// sorted returns values in order.
func sorted(values ...string) []string {
	slices.Sort(values)
	return values
}

// I12: a principal is disabled while one of its protected writes is in progress in a registered
// domain service. Keycloak's account is disabled and its login sessions signed out, and Identity
// installs the new minimum authority version in the service with a workload token that it mints in
// process. The installation waits for the write, which commits before the minimum is installed, and the
// operation succeeds only once the service has acknowledged. From then on a protected write with the
// authority version that the principal was admitted with is refused (design section 07, ADR 0050).
func TestADisableDuringAProtectedWriteCompletesOnlyAfterTheAcknowledgement(t *testing.T) {
	k, instance := signInEnvironment(t)
	registered.trust(t, instance)
	browser := instance.signIn(t, k)
	admitted := instance.admitted(t, browser.cookie).AuthorityVersion
	write, err := registered.begin(t, browser.principal, admitted)
	if err != nil {
		t.Fatalf("a protected write of the active principal was refused: %v", err)
	}

	operation := instance.operate(t, "disable", browser.principal)

	account := k.accountID(t, browser.address)
	eventually(t, time.Minute, func() (bool, string) {
		enabled, exists := k.accountState(t, account)
		sessions := k.loginSessions(t, account)
		return exists && !enabled && len(sessions) == 0, fmt.Sprintf("the account exists %t, is enabled %t, with the login sessions %v", exists, enabled, sessions)
	})
	eventually(t, time.Minute, func() (bool, string) {
		waiting := registered.installationsWaiting(t)
		return waiting > 0, fmt.Sprintf("%d installations wait for the protected write", waiting)
	})
	if succeeded(instance, operation) {
		t.Fatal("the operation succeeded while the installation waited for the protected write")
	}
	if err := write.commit(); err != nil {
		t.Fatalf("the protected write in progress did not commit: %v", err)
	}
	eventually(t, time.Minute, func() (bool, string) {
		return succeeded(instance, operation), "the operation has not succeeded"
	})
	if !logged(instance.container, `"msg":"a registered domain service acknowledged the minimum authority version"`,
		`"operation":"`+operation+`"`, `"deployable":"`+registeredSlug+`"`) {
		t.Error("Identity logged no acknowledgement of the registered domain service")
	}
	if trace := registered.lastTraceparent(); !traceContext.MatchString(trace) {
		t.Errorf("the installation carried the traceparent header %q, want its trace in W3C Trace Context (ADR 0026)", trace)
	}
	if err := registered.write(t, browser.principal, admitted); !errors.Is(err, barrier.ErrRevoked) {
		t.Errorf("a protected write with the authority version %d after the disable gave %v, want the barrier's refusal", admitted, err)
	}
	if err := registered.write(t, browser.principal, admitted+1); err != nil {
		t.Errorf("a protected write with the raised authority version %d was refused: %v", admitted+1, err)
	}
}

// succeeded reports whether the instance logged that operation succeeded.
func succeeded(i *identity, operation string) bool {
	return logged(i.container, `"msg":"the operation succeeded"`, `"operation":"`+operation+`"`)
}

// logged reports whether one line of what c wrote carries every one of parts.
func logged(c testcontainers.Container, parts ...string) bool {
	for _, line := range strings.Split(output(c), "\n") {
		if contains(line, parts...) {
			return true
		}
	}
	return false
}

// accountState reads whether the realm's account id is enabled, and whether it exists.
func (k *keycloak) accountState(t *testing.T, id string) (enabled, exists bool) {
	t.Helper()
	status, body := k.do(t, http.MethodGet, adminAPI+"/users/"+id, k.adminToken(t), nil)
	switch status {
	case http.StatusNotFound:
		return false, false
	case http.StatusOK:
	default:
		t.Fatalf("reading the account answered %d %s", status, body)
	}
	var account struct{ Enabled bool }
	if err := json.Unmarshal(body, &account); err != nil {
		t.Fatal(err)
	}
	return account.Enabled, true
}

// I13: a registered domain service cannot be reached during a disable. Keycloak's steps are done, but
// the operation stays in progress and the principal stays refused, and once it has been in progress
// beyond its threshold Identity signals it, naming the operation and not the principal. When the
// service can be reached again, the step is repeated, the service acknowledges, and the operation
// succeeds: nothing is taken off the list to finish it (design section 07).
func TestADisableStaysInProgressWhileARegisteredDomainServiceCannotBeReached(t *testing.T) {
	k := startKeycloak(t)
	database := sharedPostgres.database(t)
	instance := startSignedInIdentity(t, k, database.url)
	registered.trust(t, instance)
	browser := instance.signIn(t, k)
	admitted := instance.admitted(t, browser.cookie).AuthorityVersion
	registered.stop(t)

	operation := instance.operate(t, "disable", browser.principal)

	account := k.accountID(t, browser.address)
	eventually(t, time.Minute, func() (bool, string) {
		enabled, _ := k.accountState(t, account)
		return !enabled && len(k.loginSessions(t, account)) == 0, "the account is still enabled or signed in"
	})
	if _, answer, body := instance.authenticate(t, browser.cookie); answer.StatusCode != http.StatusUnauthorized {
		t.Errorf("a request of the disabled principal's session answered %d %s, want 401", answer.StatusCode, body)
	}
	if state := instance.stateOf(t, browser.principal); state != "disabled" {
		t.Errorf("a lookup answers the principal as %s, want disabled", state)
	}
	// The scenario cannot wait for the threshold of 15 minutes, so the operation's start moves back, as
	// advance stands in for the clock.
	database.exec(t, "UPDATE operation SET started_at = started_at - interval '16 minutes' WHERE id = $1", operation)
	eventually(t, 2*time.Minute, func() (bool, string) {
		return logged(instance.container, `"level":"WARN"`, `"msg":"an operation is in progress beyond its threshold"`,
			`"operation":"`+operation+`"`, `"kind":"disable"`, `"pending_steps":["minimum:`+registeredSlug+`"]`), "the operation is not signalled"
	})
	if logged(instance.container, `"msg":"an operation is in progress beyond its threshold"`, browser.principal) {
		t.Error("the signal names the principal")
	}
	if succeeded(instance, operation) {
		t.Fatal("the operation succeeded while the registered domain service could not be reached")
	}

	registered.start(t)
	eventually(t, 3*time.Minute, func() (bool, string) {
		return succeeded(instance, operation), "the operation has not succeeded since the service returned"
	})
	if err := registered.write(t, browser.principal, admitted); !errors.Is(err, barrier.ErrRevoked) {
		t.Errorf("a protected write with the authority version %d gave %v, want the barrier's refusal", admitted, err)
	}
}

// A command to Keycloak that fails is repeated until reading Keycloak's state back confirms it
// (Identity ADR 0003). While Keycloak cannot be reached, a disable still refuses the principal from its
// commit, the job of its Keycloak step fails and runs again, and the operation stays in progress
// although the registered domain service has acknowledged. Once Keycloak can be reached, the step
// disables the account and signs it out, and the operation succeeds (design section 07).
func TestACommandToKeycloakThatFailsIsRepeatedUntilKeycloakConfirmsIt(t *testing.T) {
	k, instance := signInEnvironment(t)
	registered.trust(t, instance)
	browser := instance.signIn(t, k)
	account := k.accountID(t, browser.address)
	resume := pause(t, k.container.GetContainerID())

	operation := instance.operate(t, "disable", browser.principal)

	if _, answer, body := instance.authenticate(t, browser.cookie); answer.StatusCode != http.StatusUnauthorized {
		t.Errorf("a request of the disabled principal's session answered %d %s, want 401", answer.StatusCode, body)
	}
	eventually(t, 2*time.Minute, func() (bool, string) {
		failed := logged(instance.container, "Job errored; retrying", `"job_kind":"keycloak_commands"`)
		acknowledged := logged(instance.container, `"msg":"a registered domain service acknowledged the minimum authority version"`, `"operation":"`+operation+`"`)
		return failed && acknowledged, fmt.Sprintf("a command to Keycloak has failed %t, and the registered domain service has acknowledged %t", failed, acknowledged)
	})
	if succeeded(instance, operation) {
		t.Fatal("the operation succeeded while Keycloak could not be reached")
	}

	resume()

	eventually(t, 3*time.Minute, func() (bool, string) {
		return succeeded(instance, operation), "the operation has not succeeded since Keycloak can be reached again"
	})
	if enabled, exists := k.accountState(t, account); !exists || enabled || len(k.loginSessions(t, account)) != 0 {
		t.Errorf("the account exists %t and is enabled %t, with the login sessions %v, want it disabled and signed out",
			exists, enabled, k.loginSessions(t, account))
	}
}

// An enable is a new operation: it enables Keycloak's account and publishes PrincipalEnabled, and the
// principal signs in again. Its authority version is not lowered, so the principal's new internal
// token carries the raised one, which the registered domain service accepts, and the sessions that the
// disable ended stay ended (design section 07).
func TestAnEnabledPrincipalKeepsItsAuthorityVersionAndItsEndedSessions(t *testing.T) {
	k, instance := signInEnvironment(t)
	registered.trust(t, instance)
	browser := instance.signIn(t, k)
	disable := instance.operate(t, "disable", browser.principal)
	eventually(t, time.Minute, func() (bool, string) { return succeeded(instance, disable), "the disable has not succeeded" })

	enable := instance.operate(t, "enable", browser.principal)

	eventually(t, time.Minute, func() (bool, string) { return succeeded(instance, enable), "the enable has not succeeded" })
	if enabled, exists := k.accountState(t, k.accountID(t, browser.address)); !exists || !enabled {
		t.Errorf("the account exists %t and is enabled %t, want an enabled account", exists, enabled)
	}
	if _, answer, body := instance.authenticate(t, browser.cookie); answer.StatusCode != http.StatusUnauthorized {
		t.Errorf("a request of the session that the disable ended answered %d %s, want 401", answer.StatusCode, body)
	}
	again := instance.signInAs(t, k, browser.address, browser.password)
	// The sign-in refreshes the name from Keycloak's ID token, so the account kept its attributes
	// through being disabled and enabled.
	answer, body := instance.lookUp(t, instance.workloadToken(t, "organization-access", "identity"), browser.principal)
	if found, _ := lookupResult(t, body); answer.StatusCode != http.StatusOK || len(found) != 1 ||
		found[0].State != "active" || found[0].Name != "A Person" || found[0].Address != browser.address {
		t.Errorf("a lookup of the enabled principal answered %d %s, want it active with its name and address", answer.StatusCode, body)
	}
	claims := instance.admitted(t, again.cookie)
	if again.principal != browser.principal || claims.AuthorityVersion != 2 {
		t.Errorf("the principal signed in again as %s at the authority version %d, want %s at 2", again.principal, claims.AuthorityVersion, browser.principal)
	}
	if err := registered.write(t, browser.principal, claims.AuthorityVersion); err != nil {
		t.Errorf("a protected write of the enabled principal was refused: %v", err)
	}
	events := eventsOf(t, browser.principal, 30*time.Second, func(events []published) bool {
		return len(ofType(events, principalEnabled)) == 1
	})
	disabled, enabled := ofType(events, principalDisabled)[0], ofType(events, principalEnabled)[0]
	if enabled.AuthorityVersion != disabled.AuthorityVersion || enabled.Revision <= disabled.Revision {
		t.Errorf("PrincipalEnabled carries the authority version %d and the revision %d after PrincipalDisabled's %d and %d, want the same version and a higher revision",
			enabled.AuthorityVersion, enabled.Revision, disabled.AuthorityVersion, disabled.Revision)
	}
}

// An erasure disables the principal strictly first: Keycloak's account is disabled and signed out, and
// it is deleted only once every registered domain service has acknowledged the minimum. Then the
// erasure removes the name and the address, sets the principal to erased and publishes
// PrincipalErased. The identifier stays, so a lookup answers it with its state alone, and it is never
// issued again: a person who registers the same address later gets a new subject and a new principal,
// and inherits nothing (design section 07).
func TestAnErasureDeletesTheAccountAndALaterRegistrationGivesANewPrincipal(t *testing.T) {
	k, instance := signInEnvironment(t)
	registered.trust(t, instance)
	browser := instance.signIn(t, k)
	account := k.accountID(t, browser.address)
	registered.stop(t)

	erase := instance.operate(t, "erase", browser.principal)

	if _, answer, body := instance.authenticate(t, browser.cookie); answer.StatusCode != http.StatusUnauthorized {
		t.Errorf("a request of the session of the principal being erased answered %d %s, want 401", answer.StatusCode, body)
	}
	eventually(t, time.Minute, func() (bool, string) {
		enabled, exists := k.accountState(t, account)
		return exists && !enabled && len(k.loginSessions(t, account)) == 0,
			fmt.Sprintf("while the minimum waits, the account exists %t and is enabled %t", exists, enabled)
	})
	if state := instance.stateOf(t, browser.principal); state != "disabled" {
		t.Errorf("while the minimum waits, a lookup answers the principal as %s, want disabled", state)
	}
	registered.start(t)
	eventually(t, 3*time.Minute, func() (bool, string) { return succeeded(instance, erase), "the erasure has not succeeded" })
	if _, exists := k.accountState(t, account); exists {
		t.Error("the erased principal's account still exists at Keycloak")
	}
	answer, body := instance.lookUp(t, instance.workloadToken(t, "organization-access", "identity"), browser.principal)
	if found, _ := lookupResult(t, body); answer.StatusCode != http.StatusOK || len(found) != 1 ||
		fmt.Sprint(found[0]) != fmt.Sprint(foundPrincipal{ID: browser.principal, State: "erased", Members: []string{"id", "state"}}) {
		t.Errorf("the lookup of the erased principal answered %d %s, want its state alone", answer.StatusCode, body)
	}
	events := eventsOf(t, browser.principal, 30*time.Second, func(events []published) bool {
		return len(ofType(events, principalErased)) == 1
	})
	if last := events[len(events)-1]; last.Type != principalErased || len(ofType(events, principalDisabled)) != 1 || len(ofType(events, sessionEnded)) != 1 {
		t.Errorf("the erasure published %+v, want PrincipalDisabled, SessionEnded and last PrincipalErased", events)
	}
	for _, kind := range []string{"erase", "enable"} {
		if code, output := instance.command(t, kind, browser.principal); code != 1 || !contains(output, "erased") {
			t.Errorf("identity %s of the erased principal exited %d with %q, want 1 and that it is erased", kind, code, output)
		}
	}

	k.createAccount(t, browser.address, map[string]any{
		"credentials": []map[string]any{{"type": "password", "value": browser.password, "temporary": false}},
	})
	again := instance.signInAs(t, k, browser.address, browser.password)
	if again.principal == browser.principal {
		t.Error("a later registration of the erased principal's address gave the same principal")
	}
	if state := instance.stateOf(t, again.principal); state != "active" {
		t.Errorf("the new principal is %s, want active", state)
	}
}

// A periodic comparison brings every account at Keycloak that differs from Identity's state back to
// it, and never changes Identity: Identity's state leads (Identity ADR 0003). The comparison runs
// when an instance becomes River's leader and once an hour after that, so a restart runs it.
func TestThePeriodicComparisonChangesKeycloakAndNeverIdentity(t *testing.T) {
	k, instance := signInEnvironment(t)
	registered.trust(t, instance)
	disabled, active := instance.signIn(t, k), instance.signIn(t, k)
	operation := instance.operate(t, "disable", disabled.principal)
	eventually(t, time.Minute, func() (bool, string) { return succeeded(instance, operation), "the disable has not succeeded" })
	instance.compared(t)
	disabledAccount, activeAccount := k.accountID(t, disabled.address), k.accountID(t, active.address)
	k.setEnabled(t, disabledAccount, true)
	k.setEnabled(t, activeAccount, false)

	instance.stop(t)
	instance.restart(t)

	eventually(t, 2*time.Minute, func() (bool, string) {
		disabledEnabled, _ := k.accountState(t, disabledAccount)
		activeEnabled, _ := k.accountState(t, activeAccount)
		return !disabledEnabled && activeEnabled, fmt.Sprintf("the disabled principal's account is enabled %t, the active one's %t", disabledEnabled, activeEnabled)
	})
	if !logged(instance.container, `"msg":"the comparison with Keycloak changed accounts that differed from Identity's state"`, `"accounts":2`) {
		t.Error("Identity did not report the two accounts that the comparison changed")
	}
	if state := instance.stateOf(t, disabled.principal); state != "disabled" {
		t.Errorf("the comparison left the disabled principal %s, want disabled", state)
	}
	if state := instance.stateOf(t, active.principal); state != "active" {
		t.Errorf("the comparison left the active principal %s, want active", state)
	}
}

// compared waits until the instance has worked the comparison with Keycloak that it runs when it
// becomes River's leader, after which the next one is an hour away. A scenario that changes an account
// behind Identity's back waits for it first, or that comparison may change the account back before the
// scenario has used it. A run that failed carries error_type, and River works the job again.
func (i *identity) compared(t *testing.T) {
	t.Helper()
	const runs, kind = "messaging_process_duration_seconds_count", `messaging_river_job_kind="keycloak_comparison"`
	eventually(t, time.Minute, func() (bool, string) {
		text := i.scrape(t)
		all, _ := series(text, runs, kind)
		failed, _ := series(text, runs, kind, "error_type=")
		return all > failed, fmt.Sprintf("the instance worked the comparison with Keycloak %v times and failed %v times, want a run that succeeded", all, failed)
	})
}

// setEnabled enables or disables the realm's account id through the Admin API, behind Identity's back.
func (k *keycloak) setEnabled(t *testing.T, id string, enabled bool) {
	t.Helper()
	token := k.adminToken(t)
	status, body := k.do(t, http.MethodGet, adminAPI+"/users/"+id, token, nil)
	var representation map[string]any
	if err := json.Unmarshal(body, &representation); status != http.StatusOK || err != nil {
		t.Fatalf("reading the account answered %d %s: %v", status, body, err)
	}
	representation["enabled"] = enabled
	if status, body := k.do(t, http.MethodPut, adminAPI+"/users/"+id, token, representation); status != http.StatusNoContent {
		t.Fatalf("changing the account answered %d %s", status, body)
	}
}
