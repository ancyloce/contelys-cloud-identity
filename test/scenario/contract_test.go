//go:build scenario

package scenario

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	contracts "github.com/ancyloce/contelys-cloud-contracts"

	"github.com/ancyloce/contelys-cloud-identity/test/contract"
)

// contractVersions are the versions of the shared contracts against which the run checks every
// exchange of its instances (ticket T21): the contracts module at the version that go.mod requires,
// which the project holds, and, under the target contract-test alone, the baselines of ADR 0057 that
// the target found in the parent checkout and names in contract.BaselinesVariable. The target
// scenario-test sets no such variable, and reads no file outside the project.
var contractVersions []*contract.Version

// broken are the breaches of a contract that the run has found.
var broken struct {
	sync.Mutex
	found []string
}

func loadContracts() error {
	required, err := contract.Load("the contracts that go.mod requires", contracts.OpenAPI)
	if err != nil {
		return err
	}
	contractVersions = []*contract.Version{required}
	listed := os.Getenv(contract.BaselinesVariable)
	if listed == "" {
		return nil
	}
	var baselines []contract.Baseline
	if err := json.Unmarshal([]byte(listed), &baselines); err != nil {
		return fmt.Errorf("%s: %w", contract.BaselinesVariable, err)
	}
	for _, baseline := range baselines {
		version, err := contract.Load(baseline.Name, os.DirFS(baseline.Dir))
		if err != nil {
			return err
		}
		contractVersions = append(contractVersions, version)
	}
	return nil
}

// checkAnswer checks one answer of Identity against every version of its contract.
func checkAnswer(request *http.Request, answer *http.Response, body []byte) {
	for _, version := range contractVersions {
		if _, err := version.CheckAnswer(request, answer.StatusCode, answer.Header, body); err != nil {
			breach(fmt.Sprintf("%s %s: %v", request.Method, request.URL.Path, err))
		}
	}
}

// checkCall checks one call that Identity made to the registered domain service against every version
// of the shared operation.
func checkCall(request *http.Request) {
	for _, version := range contractVersions {
		if err := version.CheckCall(request); err != nil {
			breach(err.Error())
		}
	}
}

func breach(what string) {
	broken.Lock()
	defer broken.Unlock()
	broken.found = append(broken.found, what)
}

// breaches are the breaches that the run has found so far.
func breaches() []string {
	broken.Lock()
	defer broken.Unlock()
	return slices.Clone(broken.found)
}

// walked are the answers that the walk below draws from Identity, each as "<operationId> <status>":
// every operation of the contract, with each answer that a caller can draw from a running instance,
// and the four answers of the authentication endpoint, on which Edge depends, its 503 among them. The
// other answers 503, and the 403 of a sign-in by a principal that is not active, belong to the
// scenarios that break what Identity depends on.
var walked = []string{
	"register 202", "register 400",
	"startSignIn 302", "startSignIn 400",
	"completeSignIn 302", "completeSignIn 400",
	"authenticate 200", "authenticate 401", "authenticate 403", "authenticate 503",
	"getMe 200", "getMe 401",
	"signOut 204", "signOut 401",
	"getKeys 200",
	"issueWorkloadToken 200", "issueWorkloadToken 400", "issueWorkloadToken 401", "issueWorkloadToken 403",
	"lookUpPrincipals 200", "lookUpPrincipals 400", "lookUpPrincipals 401", "lookUpPrincipals 403",
	"receiveBackChannelLogout 200", "receiveBackChannelLogout 400",
}

// Identity answers as its contract says, and calls the shared operation as that operation's contract
// says (ticket T21, design section 13). The walk draws every answer of the list walked from one
// instance and makes it install a minimum authority version, and each exchange is checked against
// every version of the shared contracts that the run holds: the one that go.mod requires, and under
// the target contract-test the three baselines of ADR 0057. Every other scenario's exchanges are
// checked in the same way, so an answer that the contract does not give fails the run wherever it
// appears.
func TestIdentityAnswersAsItsContractSays(t *testing.T) {
	k := startKeycloak(t)
	database := sharedPostgres.database(t)
	instance := startSignedInIdentity(t, k, database.url)
	// Add the passive signing key before the first sign-in, which populates Identity's cached key set.
	// Adding it after a sign-in makes the logout check depend on the key-set refetch interval.
	key, kid := k.passiveKey(t)
	registered.trust(t, instance)
	already := len(breaches())
	before := make([]map[string]int, len(contractVersions))
	calls := make([]int, len(contractVersions))
	for n, version := range contractVersions {
		before[n], calls[n] = version.Answers(), version.Calls()
	}
	expect := func(what string, answer *http.Response, body []byte, status int) {
		t.Helper()
		if answer.StatusCode != status {
			t.Errorf("%s answered %s, want %d", what, describeAnswer(answer, body), status)
		}
	}
	asJSON := http.Header{"Content-Type": {"application/json"}}

	answer, body := instance.register(t, newAddress("contract"))
	expect("a registration", answer, body, http.StatusAccepted)
	answer, body = instance.send(t, http.MethodPost, registrationsPath, asJSON, []byte(`{}`))
	expect("a registration without an address", answer, body, http.StatusBadRequest)

	browser := instance.signIn(t, k)
	answer, body = instance.do(t, http.MethodGet, "/api/identity/v1/session/sign-in?returnTo="+url.QueryEscape("https://elsewhere.example.test/"), nil, nil)
	expect("a sign-in that returns elsewhere", answer, body, http.StatusBadRequest)
	failed := instance.complete(t, &url.URL{Path: "/api/identity/v1/session/callback", RawQuery: "state=" + rand.Text() + "&code=" + rand.Text()}, rand.Text())
	expect("a callback without an attempt", failed.answer, failed.body, http.StatusBadRequest)

	_, answer, body = instance.authenticate(t, "")
	expect("a request without a cookie", answer, body, http.StatusUnauthorized)
	elsewhere := "https://elsewhere.example.test"
	_, answer, body = instance.call(t, edgeCall{cookie: browser.cookie, origin: &elsewhere})
	expect("a request from another origin", answer, body, http.StatusForbidden)
	// A transaction that holds the table of sessions keeps the read waiting beyond the deadline.
	locker, err := sharedPostgres.connect(context.Background(), database.name)
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Close(context.Background())
	if _, err := locker.Exec(context.Background(), "BEGIN; LOCK TABLE session IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	_, answer, body = instance.authenticate(t, browser.cookie)
	expect("a request while the sessions cannot be read", answer, body, http.StatusServiceUnavailable)
	if _, err := locker.Exec(context.Background(), "ROLLBACK"); err != nil {
		t.Fatal(err)
	}

	answer, body = instance.do(t, http.MethodGet, mePath, bearer(instance.internalToken(t, browser.cookie)), nil)
	expect("getMe", answer, body, http.StatusOK)
	answer, body = instance.do(t, http.MethodGet, mePath, nil, nil)
	expect("getMe without a token", answer, body, http.StatusUnauthorized)
	answer, body = instance.do(t, http.MethodGet, "/internal/v1/keys", nil, nil)
	expect("the key set", answer, body, http.StatusOK)

	workload := instance.workloadToken(t, "organization-access", identityName)
	answer, body = instance.requestWorkloadToken(t, "organization-access", rand.Text(), identityName)
	expect("a workload token with a wrong secret", answer, body, http.StatusUnauthorized)
	answer, body = instance.requestWorkloadToken(t, "sites", instance.inputs.secrets["sites"][0], identityName)
	expect("a workload token for an unlisted pair", answer, body, http.StatusForbidden)
	basic := http.Header{"Content-Type": {"application/json"}, "Authorization": {"Basic " +
		base64.StdEncoding.EncodeToString([]byte("sites:"+instance.inputs.secrets["sites"][0]))}}
	answer, body = instance.send(t, http.MethodPost, workloadTokensPath, basic, []byte(`{}`))
	expect("a workload token without a target", answer, body, http.StatusBadRequest)

	answer, body = instance.lookUp(t, workload, browser.principal)
	expect("a lookup", answer, body, http.StatusOK)
	answer, body = instance.lookUp(t, workload)
	expect("a lookup without identifiers", answer, body, http.StatusBadRequest)
	answer, body = instance.lookUp(t, "", browser.principal)
	expect("a lookup without a token", answer, body, http.StatusUnauthorized)
	answer, body = instance.lookUp(t, instance.forgeWorkloadToken(t, workload, "sites", "readProject"), browser.principal)
	expect("a lookup with a token that does not permit it", answer, body, http.StatusForbidden)

	answer, body = instance.logout(t, forgedLogoutToken(t))
	expect("a logout token that does not verify", answer, body, http.StatusBadRequest)
	other := instance.signIn(t, k)
	loginSessions := k.loginSessions(t, k.accountID(t, other.address))
	if len(loginSessions) != 1 {
		t.Fatalf("Keycloak holds %d login sessions of the second browser, want one", len(loginSessions))
	}
	expiry := time.Now().Add(time.Minute)
	answer, body = instance.logout(t, realmLogoutToken(t, key, kid, loginSessions[0], &expiry))
	expect("a back-channel logout", answer, body, http.StatusOK)

	answer, body = instance.send(t, http.MethodPost, signOutPath, bearer(instance.internalToken(t, browser.cookie)), nil)
	expect("a sign-out", answer, body, http.StatusNoContent)
	answer, body = instance.send(t, http.MethodPost, signOutPath, nil, nil)
	expect("a sign-out without a token", answer, body, http.StatusUnauthorized)

	third := instance.signIn(t, k)
	operation := instance.operate(t, "disable", third.principal)
	eventually(t, 2*time.Minute, func() (bool, string) {
		return succeeded(instance, operation), "the disable has not succeeded"
	})

	for _, found := range breaches()[already:] {
		t.Error(found)
	}
	for n, version := range contractVersions {
		after := version.Answers()
		var missed []string
		for _, answer := range walked {
			operation, _, _ := strings.Cut(answer, " ")
			if slices.Contains(version.Operations(), operation) && after[answer] == before[n][answer] {
				missed = append(missed, answer)
			}
		}
		if len(missed) > 0 {
			t.Errorf("%s: the walk drew no answer %v", version.Name, missed)
		}
		if version.HoldsMinimum() && version.Calls() == calls[n] {
			t.Errorf("%s: the walk made no call of the shared operation", version.Name)
		}
		t.Logf("%s: %d operations of Identity's contract, and the walk's answers and calls checked", version.Name, len(version.Operations()))
	}
	// The walk leaves out no operation of the contract that go.mod requires.
	for _, operation := range contractVersions[0].Operations() {
		if !slices.ContainsFunc(walked, func(answer string) bool { return strings.HasPrefix(answer, operation+" ") }) {
			t.Errorf("the walk draws no answer of the operation %s of Identity's contract", operation)
		}
	}
}
