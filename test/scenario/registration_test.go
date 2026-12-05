//go:build scenario

package scenario

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// registrationsPath is the anonymous route of registration (design section 10).
const registrationsPath = "/api/identity/v1/registrations"

// Every registration request that holds one address is answered 202 with no body and Cache-Control:
// no-store, whether the address is new, has a verified account or is over its limit, so that nobody
// learns from the answer who uses Contelys. Only a body that is not one address is answered 400
// invalid_request, which says nothing about any account (design section 03).
func TestEveryRegistrationRequestIsAnsweredAlike(t *testing.T) {
	k, instance := signInEnvironment(t)
	verified, _ := k.person(t)
	repeated := newAddress("alike")

	var answers []string
	for _, address := range []string{newAddress("alike"), verified, repeated, repeated, repeated, repeated, strings.ToUpper(newAddress("alike"))} {
		answer, body := instance.register(t, address)
		answers = append(answers, describeAnswer(answer, body))
	}
	for i, answer := range answers {
		if answer != answers[0] || !strings.HasPrefix(answer, "202 no-store") {
			t.Errorf("registration request %d was answered %q, want what the first was answered, 202 no-store with no body: %q", i+1, answer, answers[0])
		}
	}

	for _, c := range []struct{ name, contentType, body string }{
		{"no address", "application/json", `{}`},
		{"a value that is not an address", "application/json", `{"address":"not an address"}`},
		{"an address with a name", "application/json", `{"address":"A Person <person@example.test>"}`},
		{"a second member", "application/json", `{"address":"person@example.test","name":"A Person"}`},
		{"two values", "application/json", `{"address":"person@example.test"} {"address":"other@example.test"}`},
		{"an address beyond 254 bytes", "application/json", `{"address":"` + strings.Repeat("a", 250) + `@example.test"}`},
		{"a form", "application/x-www-form-urlencoded", "address=person%40example.test"},
	} {
		answer, body := instance.send(t, http.MethodPost, registrationsPath, http.Header{"Content-Type": {c.contentType}}, []byte(c.body))
		if answer.StatusCode != http.StatusBadRequest || problemCode(body) != "invalid_request" || answer.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("a registration request with %s answered %d %q %s, want 400 invalid_request with no-store",
				c.name, answer.StatusCode, answer.Header.Get("Cache-Control"), body)
		}
	}
}

// A person registers with an address alone: Keycloak's link reaches them through Mailpit, its pages
// let them set a password and give their one name, and their first sign-in through Identity creates
// the principal with that name and publishes PrincipalRegistered (design section 03, stories 1 to 4).
func TestAPersonRegistersWithAnAddressAlone(t *testing.T) {
	k, instance := signInEnvironment(t)
	address, password, name := newAddress("person"), "a long password of a new person "+newAddress("p"), "Ada Lovelace"

	if answer, body := instance.register(t, address); answer.StatusCode != http.StatusAccepted {
		t.Fatalf("the registration answered %d %s", answer.StatusCode, body)
	}
	messages := mailArrives(t, address, 1)
	k.followLink(t, actionLink(t, messages[0].ID), password, name)

	browser := instance.signInAs(t, k, address, password)
	answer, body := instance.send(t, http.MethodGet, mePath, bearer(instance.internalToken(t, browser.cookie)), nil)
	var me struct{ ID, Name, Address string }
	if answer.StatusCode != http.StatusOK || json.Unmarshal(body, &me) != nil || me.Name != name || me.Address != address {
		t.Errorf("/me answered %d %s, want the principal with the name %s and the address %s", answer.StatusCode, body, name, address)
	}
	registered := ofType(eventsOf(t, browser.principal, time.Minute, func(events []published) bool {
		return len(ofType(events, principalRegistered)) >= 1
	}), principalRegistered)
	if registered[0].Revision != 1 {
		t.Errorf("the first sign-in published %+v, want PrincipalRegistered at revision 1", registered[0])
	}
}

// I01: the same address registered twice gives two answers of 202 and one Keycloak account. The
// second request finds the account unverified and without a password, so it sends a fresh link
// (story 5).
func TestTheSameAddressRegisteredTwiceGivesOneAccount(t *testing.T) {
	k, instance := signInEnvironment(t)
	address := newAddress("twice")
	for range 2 {
		if answer, body := instance.register(t, address); answer.StatusCode != http.StatusAccepted {
			t.Fatalf("the registration answered %d %s", answer.StatusCode, body)
		}
	}
	mailArrives(t, address, 2)
	if accounts := k.accounts(t, address); accounts != 1 {
		t.Errorf("two registrations of one address give %d accounts, want one", accounts)
	}
}

// I02 and the rule on 409: a request for an address whose account is verified, or whose unverified
// account holds a password, sends nothing (story 6). A fourth request in one hour for one address
// sends nothing either (story 7). The scenario waits until Identity counts the creations of the
// requests that it accepted, those that send nothing among them (design section 12), so that no link
// can still arrive.
func TestARegistrationSendsNothingForAnAccountInUseOrBeyondTheLimit(t *testing.T) {
	k, instance := signInEnvironment(t)
	verified, _ := k.person(t)
	withPassword := newAddress("password")
	k.createAccount(t, withPassword, map[string]any{
		"emailVerified": false,
		"credentials":   []map[string]any{{"type": "password", "value": "a long password of a person " + newAddress("p"), "temporary": false}},
	})
	limited := newAddress("limited")

	for _, address := range []string{verified, withPassword, limited, limited, limited, limited} {
		if answer, body := instance.register(t, address); answer.StatusCode != http.StatusAccepted {
			t.Fatalf("the registration answered %d %s", answer.StatusCode, body)
		}
	}
	mailArrives(t, limited, 3)
	instance.reports(t, "after the creations of the five requests within the limit", map[string]float64{
		registrations + `{outcome="link_sent"}`:      3,
		registrations + `{outcome="account_in_use"}`: 2,
	})
	for _, c := range []struct {
		name, address string
		want          int
	}{
		{"an address with a verified account", verified, 0},
		{"an address whose unverified account holds a password", withPassword, 0},
		{"an address with four requests in an hour", limited, 3},
	} {
		if messages := mailTo(t, c.address); len(messages) != c.want {
			t.Errorf("%s received %d messages, want %d: %s", c.name, len(messages), c.want, describeMail(messages))
		}
	}
}

// I03: when the answer to the creation of an account is lost, the job repeats the creation, Keycloak
// answers 409, and the job finds the account unverified and without a password and sends the link:
// one account exists, and the person gets their link (design section 03, Identity ADR 0003).
func TestALostAnswerToACreationGivesOneAccount(t *testing.T) {
	k := startKeycloak(t)
	proxy := startLossyProxy(t, "", false)
	in := newInputs(t, sharedPostgres.create(t))
	in.write(t, keycloakSecret, []byte(k.identitySecret))
	in.write(t, keycloakAdminSecret, []byte(k.adminSecret))
	in.write(t, configFile, []byte(strings.Replace(string(in.read(t, configFile)),
		"internal_url: https://"+keycloakName+":8443", "internal_url: https://"+lossyName+":8443", 1)))
	instance := startIdentity(t, in)
	instance.becomesReady(t, "before the registration")

	address := newAddress("lost")
	if answer, body := instance.register(t, address); answer.StatusCode != http.StatusAccepted {
		t.Fatalf("the registration answered %d %s", answer.StatusCode, body)
	}
	mailArrives(t, address, 1)
	if accounts := k.accounts(t, address); accounts != 1 {
		t.Errorf("a creation whose answer was lost gives %d accounts, want one", accounts)
	}
	if !strings.Contains(output(proxy), "dropped Keycloak's answer 201") {
		t.Errorf("the proxy dropped no answer to a creation:\n%s", output(proxy))
	}
}

// An account that was never verified is deleted after seven days, while a younger one and a verified
// one stay (design section 03, story 9). The expiry runs when an instance becomes the leader of its
// jobs, so the accounts exist before the instance starts.
func TestAnAccountThatWasNeverVerifiedIsDeletedAfterSevenDays(t *testing.T) {
	k := startKeycloak(t)
	eightDaysAgo := time.Now().Add(-8 * 24 * time.Hour)
	old, young, verified := newAddress("old"), newAddress("young"), newAddress("verified")
	k.importAccount(t, old, false, eightDaysAgo)
	k.importAccount(t, young, false, time.Now().Add(-6*24*time.Hour))
	k.importAccount(t, verified, true, eightDaysAgo)

	startSignedInIdentity(t, k, sharedPostgres.create(t))
	eventually(t, time.Minute, func() (bool, string) {
		return k.accounts(t, old) == 0, "the account never verified for eight days is still there"
	})
	for _, address := range []string{young, verified} {
		if k.accounts(t, address) != 1 {
			t.Errorf("the account %s was deleted", address)
		}
	}
}

// newAddress is a new address of the scenarios' domain that begins with prefix.
func newAddress(prefix string) string {
	return prefix + "-" + strings.ToLower(rand.Text()) + "@example.test"
}

// register sends a registration request for address, as a browser does through Edge.
func (i *identity) register(t *testing.T, address string) (*http.Response, []byte) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"address": address})
	if err != nil {
		t.Fatal(err)
	}
	return i.send(t, http.MethodPost, registrationsPath, http.Header{"Content-Type": {"application/json"}}, body)
}

// describeAnswer is what a caller can tell from an answer: its status, its Cache-Control, its content
// type and its body.
func describeAnswer(answer *http.Response, body []byte) string {
	return strings.Join([]string{answer.Status[:3], answer.Header.Get("Cache-Control"), answer.Header.Get("Content-Type"), string(body)}, " ")
}

// accounts counts the realm's accounts whose username is exactly address.
func (k *keycloak) accounts(t *testing.T, address string) int {
	t.Helper()
	var found []struct{ ID string }
	k.admin(t, "/users?exact=true&username="+url.QueryEscape(address), &found)
	return len(found)
}

// importAccount creates an account for address, verified or not, as if it had been created at created,
// through the realm's partial import, which keeps the time of creation that it is given.
func (k *keycloak) importAccount(t *testing.T, address string, verified bool, created time.Time) {
	t.Helper()
	learn("address", address)
	learn("name", "A Person")
	status, body := k.do(t, http.MethodPost, adminAPI+"/partialImport", k.adminToken(t), map[string]any{
		"ifResourceExists": "FAIL",
		"users": []map[string]any{{
			"username": address, "email": address, "enabled": true, "emailVerified": verified,
			"createdTimestamp": created.UnixMilli(), "attributes": map[string][]string{"name": {"A Person"}},
		}},
	})
	if status != http.StatusOK {
		t.Fatalf("importing the account %s answered %d %s", address, status, body)
	}
	var found []struct{ CreatedTimestamp int64 }
	k.admin(t, "/users?exact=true&username="+url.QueryEscape(address), &found)
	if len(found) != 1 || time.UnixMilli(found[0].CreatedTimestamp).Sub(created).Abs() > time.Second {
		t.Fatalf("the imported account %s reads back as %+v, want it created at %s", address, found, created)
	}
}

// followLink follows the link of Keycloak's action email in a new browser on the authentication
// hostname, through Keycloak's pages: the page that leads on, the password, the name, and the
// confirmation (design section 03).
func (k *keycloak) followLink(t *testing.T, link, password, name string) {
	t.Helper()
	learn("name", name)
	browser := k.browser(t)
	answer, page := browse(t, browser, http.MethodGet, link, nil)
	proceed := regexp.MustCompile(`<a[^>]+href="([^"]+)"[^>]*>[^<]*(?:proceed|Proceed)`)
	formTag := regexp.MustCompile(`(?s)<form[^>]*action="([^"]+)"[^>]*>(.*?)</form>`)
	input := regexp.MustCompile(`<input[^>]*>`)
	attribute := func(tag, name string) string {
		found := regexp.MustCompile(`\s` + name + `="([^"]*)"`).FindStringSubmatch(tag)
		if found == nil {
			return ""
		}
		return html.UnescapeString(found[1])
	}
	for range 6 {
		if answer.StatusCode != http.StatusOK {
			t.Fatalf("Keycloak's page answered %d:\n%s", answer.StatusCode, page)
		}
		if strings.Contains(page, "Your account has been updated") {
			return
		}
		if form := formTag.FindStringSubmatch(page); form != nil {
			values := url.Values{}
			for _, tag := range input.FindAllString(form[2], -1) {
				field := attribute(tag, "name")
				if field == "" || attribute(tag, "type") == "submit" || attribute(tag, "type") == "checkbox" {
					continue
				}
				values.Set(field, attribute(tag, "value"))
			}
			for field, value := range map[string]string{"password-new": password, "password-confirm": password, "name": name} {
				if _, asked := values[field]; asked {
					values.Set(field, value)
				}
			}
			answer, page = browse(t, browser, http.MethodPost, html.UnescapeString(form[1]), values)
			continue
		}
		if next := proceed.FindStringSubmatch(page); next != nil {
			answer, page = browse(t, browser, http.MethodGet, html.UnescapeString(next[1]), nil)
			continue
		}
		t.Fatalf("Keycloak's page has neither a form nor a link to proceed:\n%s", page)
	}
	t.Fatalf("Keycloak's pages did not end in the confirmation:\n%s", page)
}

// lossyName is the proxy's alias on the run's network, and the name of its certificate.
const lossyName = "keycloak-lossy"

// startLossyProxy starts the proxy of test/scenario/lossy/ in front of the run's Keycloak, with a
// certificate for its name from the run's certificate authority. echo is what the proxy adds to the
// Location with which it answers the creation of an echoed- address. With refuseKeys, it refuses every
// request for the realm's keys.
func startLossyProxy(t *testing.T, echo string, refuseKeys bool) testcontainers.Container {
	t.Helper()
	dir := t.TempDir()
	certificate, key, _ := ca.Issue(t, lossyName)
	for name, content := range map[string][]byte{"proxy.crt": certificate, "proxy.key": key, "ca.crt": ca.PEM} {
		if err := writeReadable(dir+"/"+name, content); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{"TARGET": "https://" + keycloakName + ":8443", "ECHO": echo}
	if refuseKeys {
		env["REFUSE_KEYS"] = "true"
	}
	c, err := testcontainers.GenericContainer(context.Background(), testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			FromDockerfile: testcontainers.FromDockerfile{Context: "lossy", Repo: "contelys/identity-scenario-lossy", Tag: "scenario", KeepImage: true},
			Networks:       []string{dockerNetwork.Name},
			NetworkAliases: map[string][]string{dockerNetwork.Name: {lossyName}},
			Env:            env,
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.Binds = append(hc.Binds, dir+":/certs:ro")
			},
			WaitingFor: wait.ForLog("passing on to"),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("start the proxy: %v", err)
	}
	return c
}
