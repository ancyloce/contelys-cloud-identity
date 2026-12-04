//go:build scenario

package scenario

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/client"

	"github.com/ancyloce/contelys-cloud-libs-service/barrier"
)

// I15: Identity's database is restored to a point before a disable, and Keycloak's database and the
// registered domain service's with it, because they share the cluster, while Kafka keeps the events
// published after that point. An instance on the restored database reads its own topic from the last
// position that the database recorded as published before it reports ready, and re-applies what it
// finds: the disable, so that the principal's session is refused when admission reopens, Keycloak's
// account is disabled again and the minimum is installed again; and the principal registered after the
// restore point is recorded as disabled, with the restore as the reason. A second reading at the next
// start finds the same events and changes nothing (Identity ADR 0008).
func TestARestoreToAPointBeforeADisableNeverReadmitsThePrincipal(t *testing.T) {
	k := startKeycloak(t)
	database := sharedPostgres.database(t)
	first := startSignedInIdentity(t, k, database.url)
	browser := first.signIn(t, k)
	admitted := first.admitted(t, browser.cookie).AuthorityVersion
	first.stop(t)
	restorePoint := database.snapshot(t)
	first.restart(t)
	// The restart gave the instance another port, at which the service reads its key set.
	registered.trust(t, first)

	operation := first.operate(t, "disable", browser.principal)
	eventually(t, time.Minute, func() (bool, string) { return succeeded(first, operation), "the disable has not succeeded" })
	later := first.signIn(t, k)
	eventsOf(t, browser.principal, 30*time.Second, func(events []published) bool { return len(ofType(events, principalDisabled)) == 1 })
	eventsOf(t, later.principal, 30*time.Second, func(events []published) bool { return len(ofType(events, principalRegistered)) == 1 })
	first.stop(t)
	// The restore returns Keycloak and the registered domain service to the same point.
	account := k.accountID(t, browser.address)
	k.setEnabled(t, account, true)
	registered.forget(t, browser.principal)
	if err := registered.write(t, browser.principal, admitted); err != nil {
		t.Fatalf("the restored registered domain service refused a write of the principal: %v", err)
	}

	restored := startSignedInIdentity(t, k, restorePoint.url)
	registered.trust(t, restored)

	if _, answer, body := restored.authenticate(t, browser.cookie); answer.StatusCode != http.StatusUnauthorized {
		t.Errorf("when admission reopened, the session of the principal disabled after the restore point answered %d %s, want 401", answer.StatusCode, body)
	}
	if state := restored.stateOf(t, browser.principal); state != "disabled" {
		t.Errorf("a lookup answers the principal disabled after the restore point as %s, want disabled", state)
	}
	answer, body := restored.lookUp(t, restored.workloadToken(t, "organization-access", "identity"), later.principal)
	if found, _ := lookupResult(t, body); answer.StatusCode != http.StatusOK || len(found) != 1 ||
		fmt.Sprint(found[0]) != fmt.Sprint(foundPrincipal{ID: later.principal, State: "disabled", Members: []string{"id", "state"}}) {
		t.Errorf("a lookup of the principal registered after the restore point answered %d %s, want it disabled, without the name and the address that Identity never learned",
			answer.StatusCode, body)
	}
	if !logged(restored.container, `"msg":"Identity's own topic is read"`, `"applied":2`, `"recorded":1`, `"operations":2`) {
		t.Errorf("the reading did not report two applied events, one recorded principal and two operations:\n%s", lastLines(restored.container, 20))
	}
	eventually(t, 2*time.Minute, func() (bool, string) {
		enabled, _ := k.accountState(t, account)
		err := registered.write(t, browser.principal, admitted)
		return !enabled && errors.Is(err, barrier.ErrRevoked),
			fmt.Sprintf("the account is enabled %t, and a write with the authority version %d gave %v", enabled, admitted, err)
	})

	restored.stop(t)
	restored.restart(t)
	readings := 0
	for _, line := range strings.Split(output(restored.container), "\n") {
		if contains(line, `"msg":"Identity's own topic is read"`, `"applied":0`, `"recorded":0`, `"operations":0`) {
			readings++
		}
	}
	if readings != 1 {
		t.Errorf("the second reading did not change nothing:\n%s", lastLines(restored.container, 20))
	}
	if _, answer, body := restored.authenticate(t, browser.cookie); answer.StatusCode != http.StatusUnauthorized {
		t.Errorf("after the second reading the session answered %d %s, want 401", answer.StatusCode, body)
	}
}

// A principal that was disabled and enabled again after the restore point is active when admission
// reopens, and the disable that the reading re-applies still gets its minimum installed again: the
// registered domain service, which the restore returned to a point before the disable, refuses a
// protected write at the authority version that the principal held before it, and accepts one at the
// raised version. The session that the disable ended stays ended (Identity ADR 0008, ADR 0050).
func TestARestoreToAPointBeforeADisableAndAnEnableInstallsTheMinimumAgain(t *testing.T) {
	k := startKeycloak(t)
	database := sharedPostgres.database(t)
	first := startSignedInIdentity(t, k, database.url)
	browser := first.signIn(t, k)
	admitted := first.admitted(t, browser.cookie).AuthorityVersion
	first.stop(t)
	restorePoint := database.snapshot(t)
	first.restart(t)
	// The restart gave the instance another port, at which the service reads its key set.
	registered.trust(t, first)

	disable := first.operate(t, "disable", browser.principal)
	eventually(t, time.Minute, func() (bool, string) { return succeeded(first, disable), "the disable has not succeeded" })
	enable := first.operate(t, "enable", browser.principal)
	eventually(t, time.Minute, func() (bool, string) { return succeeded(first, enable), "the enable has not succeeded" })
	eventsOf(t, browser.principal, 30*time.Second, func(events []published) bool { return len(ofType(events, principalEnabled)) == 1 })
	first.stop(t)
	// The restore returns the registered domain service to the same point. Keycloak's account is enabled
	// at both points.
	registered.forget(t, browser.principal)
	if err := registered.write(t, browser.principal, admitted); err != nil {
		t.Fatalf("the restored registered domain service refused a write of the principal: %v", err)
	}

	restored := startSignedInIdentity(t, k, restorePoint.url)
	registered.trust(t, restored)

	if state := restored.stateOf(t, browser.principal); state != "active" {
		t.Errorf("a lookup answers the principal enabled after the restore point as %s, want active", state)
	}
	if _, answer, body := restored.authenticate(t, browser.cookie); answer.StatusCode != http.StatusUnauthorized {
		t.Errorf("when admission reopened, the session that the disable ended answered %d %s, want 401", answer.StatusCode, body)
	}
	if !logged(restored.container, `"msg":"Identity's own topic is read"`, `"applied":3`, `"recorded":0`, `"operations":1`) {
		t.Errorf("the reading did not report three applied events, no recorded principal and one operation:\n%s", lastLines(restored.container, 20))
	}
	eventually(t, 2*time.Minute, func() (bool, string) {
		err := registered.write(t, browser.principal, admitted)
		return errors.Is(err, barrier.ErrRevoked), fmt.Sprintf("a write with the authority version %d gave %v", admitted, err)
	})
	if err := registered.write(t, browser.principal, admitted+1); err != nil {
		t.Errorf("a protected write with the raised authority version %d was refused: %v", admitted+1, err)
	}
}

// A record of a type that this version of Identity does not know, which a later version of Identity
// published, still raises the revision of its principal when the reading at start finds it, because
// every message of the family carries the principal, the authority version and the revision under the
// same numbers (the family's contract). It changes no state, and the principal's next event carries a
// higher revision than the unknown one (design section 08).
func TestARecordOfATypeThatThisVersionDoesNotKnowRaisesItsPrincipalsRevision(t *testing.T) {
	k := startKeycloak(t)
	database := sharedPostgres.database(t)
	instance := startSignedInIdentity(t, k, database.url)
	browser := instance.signIn(t, k)
	before := eventsOf(t, browser.principal, 30*time.Second, func(events []published) bool { return len(ofType(events, principalRegistered)) == 1 })
	instance.stop(t)
	const later = 40
	publishUnknown(t, browser.principal, before[0].AuthorityVersion, later)

	instance.restart(t)

	if !logged(instance.container, `"msg":"Identity's own topic is read"`, `"events":1`, `"applied":1`, `"recorded":0`, `"operations":0`) {
		t.Errorf("the reading did not report one applied event and no operation:\n%s", lastLines(instance.container, 20))
	}
	if _, answer, body := instance.authenticate(t, browser.cookie); answer.StatusCode != http.StatusOK {
		t.Errorf("after the reading the principal's session answered %d %s, want 200", answer.StatusCode, body)
	}
	instance.operate(t, "disable", browser.principal)
	events := eventsOf(t, browser.principal, 30*time.Second, func(events []published) bool { return len(ofType(events, principalDisabled)) == 1 })
	if disabled := ofType(events, principalDisabled)[0]; disabled.Revision <= later {
		t.Errorf("the principal's next event carries the revision %d, want one above the unknown record's %d", disabled.Revision, later)
	}
}

// An instance that starts while Kafka cannot be reached stays not ready, and answers every operation
// but its key set 503, because without reading its own topic it cannot know whether a restore left a
// revocation out, and Edge sends calls to every instance when none is ready (Identity ADR 0008). The
// instances that already run keep admitting, because admission does not need Kafka. Once Kafka can be
// reached, the instance reads its topic, becomes ready and admits (design section 12, R15 of the
// plan).
func TestAnInstanceThatStartsWhileKafkaCannotBeReachedStaysNotReady(t *testing.T) {
	k := startKeycloak(t)
	database := sharedPostgres.database(t)
	running := startSignedInIdentity(t, k, database.url)
	browser := running.signIn(t, k)
	unpause := pauseKafka(t)

	starting := startSignedInIdentityUnready(t, k, database.url)

	starting.becomesNotReady(t, "while Kafka cannot be reached", "own-topic")
	eventually(t, time.Minute, func() (bool, string) {
		return logged(starting.container, `"msg":"Identity's own topic could not be read, and is read again"`), "no reading has failed yet"
	})
	starting.becomesNotReady(t, "after a reading failed", "own-topic")
	if _, answer, body := running.authenticate(t, browser.cookie); answer.StatusCode != http.StatusOK {
		t.Errorf("the running instance answered %d %s while Kafka could not be reached, want 200", answer.StatusCode, body)
	}
	_, answer, body := starting.authenticate(t, browser.cookie)
	expectRefused(t, "the admission at an instance that has not read its topic", answer, body, http.StatusServiceUnavailable, "unavailable")
	if answer, body := starting.do(t, http.MethodGet, keySetPath, nil, nil); answer.StatusCode != http.StatusOK {
		t.Errorf("the key set at an instance that has not read its topic answered %d %s, want 200", answer.StatusCode, body)
	}
	unpause()
	eventually(t, 2*time.Minute, func() (bool, string) {
		status, r := starting.readiness(t)
		return status == http.StatusOK && r.Ready, "once Kafka can be reached: " + describe(status, r)
	})
	_, admitted, admittedBody := starting.authenticate(t, browser.cookie)
	expectAdmitted(t, "the admission once the topic is read", admitted, admittedBody)
}

// startSignedInIdentityUnready starts an instance as startSignedInIdentity does, without waiting until
// it is ready.
func startSignedInIdentityUnready(t *testing.T, k *keycloak, databaseURL string) *identity {
	t.Helper()
	in := newInputs(t, databaseURL)
	in.write(t, keycloakSecret, []byte(k.identitySecret))
	in.write(t, keycloakAdminSecret, []byte(k.adminSecret))
	return startIdentity(t, in)
}

// pauseKafka pauses the run's Kafka, so that nothing can reach it, until the function that it returns
// or the end of the scenario unpauses it.
func pauseKafka(t *testing.T) func() {
	t.Helper()
	return pause(t, kafkaContainer.GetContainerID())
}

// pause pauses the container that id names, so that nothing can reach it, until the function that it
// returns or the end of the scenario unpauses it.
func pause(t *testing.T, id string) func() {
	t.Helper()
	docker, err := client.New(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := docker.ContainerPause(ctx, id, client.ContainerPauseOptions{}); err != nil {
		t.Fatal(err)
	}
	paused := true
	unpause := func() {
		if !paused {
			return
		}
		paused = false
		if _, err := docker.ContainerUnpause(ctx, id, client.ContainerUnpauseOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		unpause()
		_ = docker.Close()
	})
	return unpause
}

// snapshot copies the database as it is now, the point that a later restore returns to, while no
// instance is connected to it.
func (s *scenarioDatabase) snapshot(t *testing.T) *scenarioDatabase {
	t.Helper()
	name := fmt.Sprintf("identity_%d", databases.Add(1))
	if err := s.server.exec(context.Background(), "CREATE DATABASE "+name+" TEMPLATE "+s.name+" OWNER identity"); err != nil {
		t.Fatal(err)
	}
	return &scenarioDatabase{server: s.server, name: name, url: fmt.Sprintf("postgres://identity@%s:5432/%s?sslmode=disable", s.server.alias, name)}
}

// restart starts the stopped instance again and waits until it is ready.
func (i *identity) restart(t *testing.T) {
	t.Helper()
	if err := i.container.Start(context.Background()); err != nil {
		t.Fatalf("start Identity again: %v", err)
	}
	i.becomesReady(t, "after the restart")
}
