//go:build scenario

package scenario

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/ancyloce/contelys-cloud-identity/test/fixture"
)

// lookupsPath is the operation lookUpPrincipals of Identity's contract.
const lookupsPath = "/internal/v1/principal-lookups"

// foundPrincipal is one principal of a lookup's answer, with the members that it carries.
type foundPrincipal struct {
	ID, State, Name, Address string
	// Members are the names of the members that the answer gives it.
	Members []string
}

// Organization Access and Notifications look up principals in one call with a workload token that
// permits it. Each identifier is answered once: an active or a disabled principal with its state, its
// name and its verified address, an erased one with its state alone, and an unknown one in the list of
// unknown identifiers. No log line of Identity's carries a name or an address (design section 08).
func TestALookupAnswersEachIdentifierOnce(t *testing.T) {
	k := startKeycloak(t)
	database := sharedPostgres.database(t)
	instance := startSignedInIdentity(t, k, database.url)
	registered.trust(t, instance)
	active, disabled, erased := instance.signIn(t, k), instance.signIn(t, k), instance.signIn(t, k)
	// The operator commands disable and erase, as an operator does (Identity ADR 0009). A disabled principal
	// is answered as disabled once its command has recorded the operation; an erased one loses its name and
	// address only when the erasure has succeeded.
	instance.operate(t, "disable", disabled.principal)
	erase := instance.operate(t, "erase", erased.principal)
	eventually(t, 3*time.Minute, func() (bool, string) { return succeeded(instance, erase), "the erasure has not succeeded" })
	unknown := "unknown-" + rand.Text()

	answer, body := instance.lookUp(t, instance.workloadToken(t, "organization-access", "identity"),
		erased.principal, unknown, active.principal, disabled.principal)
	if answer.StatusCode != http.StatusOK || answer.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("the lookup answered %d, Content-Type %q, %s; want 200 in JSON", answer.StatusCode, answer.Header.Get("Content-Type"), body)
	}
	found, unknowns := lookupResult(t, body)
	want := map[string]foundPrincipal{
		active.principal:   {ID: active.principal, State: "active", Name: "A Person", Address: active.address, Members: []string{"address", "id", "name", "state"}},
		disabled.principal: {ID: disabled.principal, State: "disabled", Name: "A Person", Address: disabled.address, Members: []string{"address", "id", "name", "state"}},
		erased.principal:   {ID: erased.principal, State: "erased", Members: []string{"id", "state"}},
	}
	if len(found) != len(want) {
		t.Errorf("the lookup found %+v, want the three principals %v", found, slices.Collect(maps.Keys(want)))
	}
	for _, principal := range found {
		if expected, ok := want[principal.ID]; !ok || fmt.Sprint(principal) != fmt.Sprint(expected) {
			t.Errorf("the lookup answers %+v, want %+v", principal, expected)
		}
	}
	if !slices.Equal(unknowns, []string{unknown}) {
		t.Errorf("the lookup's unknown identifiers are %v, want %s", unknowns, unknown)
	}

	answer, body = instance.lookUp(t, instance.workloadToken(t, "notifications", "identity"), active.principal)
	if found, unknowns := lookupResult(t, body); answer.StatusCode != http.StatusOK || len(found) != 1 || found[0].ID != active.principal || len(unknowns) != 0 {
		t.Errorf("Notifications' single lookup answered %d %s, want the one principal %s", answer.StatusCode, body, active.principal)
	}

	logs := output(instance.container)
	for _, browser := range []signedIn{active, disabled, erased} {
		if strings.Contains(logs, browser.address) {
			t.Errorf("Identity's logs carry the address %s", browser.address)
		}
	}
	if strings.Contains(logs, "A Person") {
		t.Error("Identity's logs carry a name")
	}
}

// A lookup without a workload token that permits it is refused: without a token, with a workload token
// for another deployable, and with one of Identity's own that does not list lookUpPrincipals. A lookup
// of no identifier, of more than 100, of one twice or of one that is not an identifier is answered 400
// with the one problem body (design section 08).
func TestALookupIsRefusedWithoutAWorkloadTokenThatPermitsIt(t *testing.T) {
	instance := startIdentity(t, newInputs(t, sharedPostgres.create(t)))
	instance.becomesReady(t, "before the lookups")
	permitted := instance.workloadToken(t, "organization-access", "identity")

	for _, c := range []struct {
		name, token string
		status      int
		code        string
	}{
		{"without a token", "", http.StatusUnauthorized, "token_invalid"},
		{"with a workload token for another deployable", instance.workloadToken(t, "sites", "projects"), http.StatusUnauthorized, "token_invalid"},
		{"with a workload token that does not list the lookup", instance.forgeWorkloadToken(t, permitted, "sites", "readProject"), http.StatusForbidden, "operation_not_permitted"},
	} {
		answer, body := instance.lookUp(t, c.token, "a-principal")
		if answer.StatusCode != c.status || problemCode(body) != c.code || answer.Header.Get("Content-Type") != "application/problem+json" {
			t.Errorf("the lookup %s answered %d %s, want %d %s", c.name, answer.StatusCode, body, c.status, c.code)
		}
	}

	many := make([]string, 101)
	for n := range many {
		many[n] = fmt.Sprintf("principal-%d", n)
	}
	for _, c := range []struct{ name, body string }{
		{"of no identifier", `{"principals":[]}`},
		{"of more than 100 identifiers", fmt.Sprintf(`{"principals":%s}`, mustJSON(t, many))},
		{"of one identifier twice", `{"principals":["a-principal","a-principal"]}`},
		{"of an identifier with a slash", `{"principals":["a/principal"]}`},
		{"of an identifier longer than 64 characters", fmt.Sprintf(`{"principals":[%q]}`, strings.Repeat("a", 65))},
		{"with a member that the contract does not list", `{"principals":["a-principal"],"fields":["address"]}`},
		{"without the list", `{}`},
		{"that is not JSON", `principals=a-principal`},
	} {
		answer, body := instance.send(t, http.MethodPost, lookupsPath, http.Header{
			"Content-Type": {"application/json"}, "Authorization": {"Bearer " + permitted},
		}, []byte(c.body))
		if answer.StatusCode != http.StatusBadRequest || problemCode(body) != "invalid_request" || answer.Header.Get("Content-Type") != "application/problem+json" {
			t.Errorf("the lookup %s answered %d %s, want 400 invalid_request", c.name, answer.StatusCode, body)
		}
	}
	if answer, body := instance.lookUp(t, permitted, many[:100]...); answer.StatusCode != http.StatusOK {
		t.Errorf("a lookup of 100 identifiers answered %d %s, want 200", answer.StatusCode, body)
	}
}

// lookUp looks up the principals ids with a workload token, as Organization Access and Notifications
// do through Edge's internal listener. An empty token sends none.
func (i *identity) lookUp(t *testing.T, token string, ids ...string) (*http.Response, []byte) {
	t.Helper()
	header := http.Header{"Content-Type": {"application/json"}}
	if token != "" {
		header.Set("Authorization", "Bearer "+token)
	}
	return i.send(t, http.MethodPost, lookupsPath, header, []byte(fmt.Sprintf(`{"principals":%s}`, mustJSON(t, ids))))
}

// lookupResult reads a lookup's answer: the principals found, each with the members that it carries,
// and the unknown identifiers.
func lookupResult(t *testing.T, body []byte) ([]foundPrincipal, []string) {
	t.Helper()
	var result struct {
		Principals []map[string]string
		Unknown    []string
	}
	if err := json.Unmarshal(body, &result); err != nil || result.Principals == nil || result.Unknown == nil {
		t.Fatalf("the lookup's answer %s lacks principals or unknown: %v", body, err)
	}
	var found []foundPrincipal
	for _, members := range result.Principals {
		principal := foundPrincipal{ID: members["id"], State: members["state"], Name: members["name"], Address: members["address"]}
		for member := range members {
			principal.Members = append(principal.Members, member)
		}
		slices.Sort(principal.Members)
		found = append(found, principal)
	}
	return found, result.Unknown
}

// forgeWorkloadToken signs, with the instance's own workload key, a workload token for Identity of the
// deployable caller that lists only operations. like is a workload token that the instance issued,
// whose key ID it takes.
func (i *identity) forgeWorkloadToken(t *testing.T, like, caller string, operations ...string) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: jose.JSONWebKey{
		Key: fixture.ParseSigningKey(t, i.inputs.read(t, workloadSigningKey)), KeyID: keyID(t, like),
	}}, (&jose.SignerOptions{}).WithType("workload+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: "urn:contelys:identity", Subject: "urn:contelys:" + caller, Audience: jwt.Audience{"urn:contelys:identity"},
		IssuedAt: jwt.NewNumericDate(time.Now()), Expiry: jwt.NewNumericDate(time.Now().Add(time.Minute)),
	}).Claims(map[string]any{"operations": operations}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// mustJSON is v in JSON.
func mustJSON(t *testing.T, v any) string {
	t.Helper()
	encoded, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}
