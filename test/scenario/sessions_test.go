//go:build scenario

package scenario

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// The paths of Identity's authenticated routes and of Keycloak's back-channel logout (design section
// 10).
const (
	signOutPath           = "/api/identity/v1/session/sign-out"
	mePath                = "/api/identity/v1/me"
	backChannelLogoutPath = "/internal/v1/back-channel-logout"
)

// I10: a person signs out. Sign-out ends the session that the internal token names, clears the
// cookie, publishes SessionEnded and has a job delete Keycloak's login session, after which the next
// request gets 401. The logout token that Keycloak sends for the deleted login session changes
// nothing, and the person's other session lives on until it signs out too. Every event raises the
// principal's revision, so the two endings carry different revisions (design sections 04 and 08).
func TestASignOutEndsTheSessionAndKeycloaksLoginSession(t *testing.T) {
	k, instance := signInEnvironment(t)
	first := instance.signIn(t, k)
	second := instance.signInAs(t, k, first.address, first.password)
	account := k.accountID(t, first.address)
	if sessions := k.loginSessions(t, account); len(sessions) != 2 {
		t.Fatalf("Keycloak holds %d login sessions of the person, want two", len(sessions))
	}

	token := instance.internalToken(t, first.cookie)
	answer, body := instance.send(t, http.MethodPost, signOutPath, bearer(token), nil)
	if answer.StatusCode != http.StatusNoContent || len(body) != 0 {
		t.Fatalf("the sign-out answered %d %s, want 204", answer.StatusCode, body)
	}
	if cleared := findCookie(answer, sessionCookie); cleared == nil || cleared.MaxAge >= 0 || cleared.Value != "" {
		t.Errorf("the sign-out leaves the session cookie in place: %v", cleared)
	} else {
		expectCookie(t, cleared, http.SameSiteStrictMode)
	}
	_, refused, refusal := instance.authenticate(t, first.cookie)
	expectRefused(t, "the next request of the session that signed out", refused, refusal, http.StatusUnauthorized, "session_required")

	eventually(t, time.Minute, func() (bool, string) {
		sessions := k.loginSessions(t, account)
		return len(sessions) == 1, "Keycloak holds the login sessions " + strings.Join(sessions, ", ")
	})
	endings := eventsOf(t, first.principal, time.Minute, func(events []published) bool {
		return len(ofType(events, sessionEnded)) >= 1
	})
	ended := ofType(endings, sessionEnded)[0]
	if ended.Session != first.session || ended.Revision < 2 || ended.AuthorityVersion != 1 {
		t.Errorf("the sign-out published %+v, want the session %s at a revision above 1", ended, first.session)
	}
	expectCloudEvent(t, ended)

	// Keycloak's logout token for the login session that the job deleted reaches Identity, and a
	// repeated sign-out with the token that is still valid ends nothing more.
	if answer, body := instance.send(t, http.MethodPost, signOutPath, bearer(token), nil); answer.StatusCode != http.StatusNoContent {
		t.Errorf("a second sign-out answered %d %s, want 204", answer.StatusCode, body)
	}
	eventually(t, time.Minute, func() (bool, string) {
		return strings.Contains(output(instance.container), `"msg":"a back-channel logout was received","sessions_ended":0`),
			"Identity has logged no back-channel logout for the deleted login session"
	})
	everythingPublished(t, instance)
	endings = eventsOf(t, first.principal, time.Minute, func(events []published) bool {
		return len(ofType(events, sessionEnded)) >= 1
	})
	if endings := ofType(endings, sessionEnded); len(endings) != 1 {
		t.Errorf("one sign-out published %d SessionEnded: %+v", len(endings), endings)
	}
	_, admitted, admittedBody := instance.authenticate(t, second.cookie)
	expectAdmitted(t, "the person's other session", admitted, admittedBody)

	if answer, body := instance.send(t, http.MethodPost, signOutPath, bearer(instance.internalToken(t, second.cookie)), nil); answer.StatusCode != http.StatusNoContent {
		t.Fatalf("the other session's sign-out answered %d %s", answer.StatusCode, body)
	}
	both := ofType(eventsOf(t, first.principal, time.Minute, func(events []published) bool {
		return len(ofType(events, sessionEnded)) >= 2
	}), sessionEnded)
	if both[0].Revision == both[1].Revision || both[1].Session != second.session {
		t.Errorf("two sessions that ended gave %+v, want two SessionEnded with different revisions", both)
	}

	for _, c := range []struct {
		name   string
		header http.Header
	}{
		{"without a token", nil},
		{"with an altered token", bearer(alter(token)[1])},
		{"with a credential of the legacy issuer", bearer(legacyCredential(t))},
	} {
		answer, body := instance.send(t, http.MethodPost, signOutPath, c.header, nil)
		if answer.StatusCode != http.StatusUnauthorized || problemCode(body) != "token_invalid" {
			t.Errorf("a sign-out %s answered %d %s, want 401 token_invalid", c.name, answer.StatusCode, body)
		}
	}
}

// I11: when Keycloak signs a person out, as its Admin API does here, it sends its back-channel logout,
// which Identity verifies against the realm's keys, and every session of that login session ends with
// its SessionEnded. A browser that is signed in at Keycloak and signs in through Identity again gets a
// second session of the same login session, and both end. A logout token that does not verify is
// refused (design section 04).
func TestKeycloaksBackChannelLogoutEndsTheMatchingSessions(t *testing.T) {
	k, instance := signInEnvironment(t)
	address, password := k.person(t)
	browser := k.browser(t)
	started := instance.startSignIn(t, "/")
	answer, page := k.signInWith(t, browser, started.location, address, password)
	first := instance.complete(t, callback(t, answer, page), started.cookie.Value)
	again := instance.startSignIn(t, "/")
	// Keycloak knows the browser's login session, so it redirects at once, without its sign-in page.
	answer, page = browse(t, browser, http.MethodGet, again.location, nil)
	second := instance.complete(t, callback(t, answer, page), again.cookie.Value)
	if first.session == nil || second.session == nil {
		t.Fatalf("the two sign-ins of one login session answered %d %s and %d %s", first.answer.StatusCode, first.body, second.answer.StatusCode, second.body)
	}
	if sessions := k.loginSessions(t, k.accountID(t, address)); len(sessions) != 1 {
		t.Fatalf("Keycloak holds %d login sessions of the browser, want one", len(sessions))
	}
	firstClaims, secondClaims := instance.admitted(t, first.session.Value), instance.admitted(t, second.session.Value)
	other := instance.signIn(t, k)

	k.signOutAccount(t, k.accountID(t, address))
	for _, cookie := range []string{first.session.Value, second.session.Value} {
		eventually(t, time.Minute, func() (bool, string) {
			_, answer, body := instance.authenticate(t, cookie)
			return answer.StatusCode == http.StatusUnauthorized, "the admission answers " + answer.Status + " " + string(body)
		})
	}
	ended := ofType(eventsOf(t, firstClaims.Principal, time.Minute, func(events []published) bool {
		return len(ofType(events, sessionEnded)) >= 2
	}), sessionEnded)
	if sessions := []string{ended[0].Session, ended[1].Session}; !slices.Contains(sessions, firstClaims.Session) || !slices.Contains(sessions, secondClaims.Session) {
		t.Errorf("the back-channel logout published %+v, want the sessions %s and %s", ended, firstClaims.Session, secondClaims.Session)
	}
	_, admitted, body := instance.authenticate(t, other.cookie)
	expectAdmitted(t, "the session of another person", admitted, body)

	for _, c := range []struct{ name, token string }{
		{"a token of another key", forgedLogoutToken(t)},
		{"a credential of the legacy issuer", legacyCredential(t)},
		{"no token", ""},
	} {
		answer, body := instance.send(t, http.MethodPost, backChannelLogoutPath,
			http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(url.Values{"logout_token": {c.token}}.Encode()))
		if answer.StatusCode != http.StatusBadRequest || problemCode(body) != "invalid_logout_token" {
			t.Errorf("a back-channel logout with %s answered %d %s, want 400 invalid_logout_token", c.name, answer.StatusCode, body)
		}
	}
}

// Logout tokens that name keys that the realm does not have make Identity fetch the realm's keys at
// most once a second, even while Keycloak fails to give them (design section 05), so that a caller of
// the back-channel logout cannot make Identity call Keycloak for each token it sends.
func TestTokensOfUnknownKeysFetchTheRealmsKeysOnceASecondWhileKeycloakFails(t *testing.T) {
	proxy := startLossyProxy(t, "", true)
	in := newInputs(t, sharedPostgres.create(t))
	in.keycloak = "https://" + lossyName + ":8443"
	in.writeConfig(t)
	instance := startIdentity(t, in)
	instance.becomesReady(t, "before the logouts")

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Minute)
	const tokens = 20
	started := time.Now()
	for n := range tokens {
		token := realmLogoutToken(t, key, fmt.Sprintf("invented-%d", n), rand.Text(), &expiry)
		if answer, body := instance.logout(t, token); answer.StatusCode < 400 {
			t.Errorf("a logout token of an unknown key answered %s, want a refusal", describeAnswer(answer, body))
		}
	}
	elapsed := time.Since(started)
	fetches := strings.Count(output(proxy), "refused the realm's keys")
	if most := int(elapsed/time.Second) + 2; fetches < 1 || fetches > most {
		t.Errorf("%d logout tokens of unknown keys in %s fetched the realm's keys %d times, want 1 to %d",
			tokens, elapsed.Round(time.Millisecond), fetches, most)
	}
}

// A logout token that the realm signs is refused, and ends nothing, when it carries no expiry or one
// that has passed: section 2.6 of OpenID Connect Back-Channel Logout 1.0 validates its exp as an ID
// token's, where exp is required. The same token with a valid expiry ends the session. The scenario
// gives the realm a passive key of its own, which the realm publishes in its key set but never signs
// with, and signs the tokens with that key, so that their claims are the scenario's. The key exists
// before the sign-in, so Identity holds it when the tokens arrive.
func TestALogoutTokenWithoutAValidExpiryEndsNothing(t *testing.T) {
	k, instance := signInEnvironment(t)
	key, kid := k.passiveKey(t)
	address, password := k.person(t)
	browser := k.browser(t)
	started := instance.startSignIn(t, "/")
	answer, page := k.signInWith(t, browser, started.location, address, password)
	completed := instance.complete(t, callback(t, answer, page), started.cookie.Value)
	if completed.session == nil {
		t.Fatalf("the sign-in answered %d %s", completed.answer.StatusCode, completed.body)
	}
	loginSession := k.loginSessions(t, k.accountID(t, address))[0]

	for _, c := range []struct {
		name   string
		expiry *time.Time
	}{
		{"without an expiry", nil},
		{"whose expiry has passed", new(time.Now().Add(-2 * time.Minute))},
	} {
		answer, body := instance.logout(t, realmLogoutToken(t, key, kid, loginSession, c.expiry))
		if answer.StatusCode != http.StatusBadRequest || problemCode(body) != "invalid_logout_token" {
			t.Errorf("a logout token of the realm %s answered %d %s, want 400 invalid_logout_token", c.name, answer.StatusCode, body)
		}
		_, admitted, admittedBody := instance.authenticate(t, completed.session.Value)
		expectAdmitted(t, "the session after a logout token "+c.name, admitted, admittedBody)
	}

	if answer, body := instance.logout(t, realmLogoutToken(t, key, kid, loginSession, new(time.Now().Add(time.Minute)))); answer.StatusCode != http.StatusOK {
		t.Fatalf("a logout token of the realm with a valid expiry answered %d %s, want 200", answer.StatusCode, body)
	}
	_, refused, refusal := instance.authenticate(t, completed.session.Value)
	expectRefused(t, "the session after a valid logout token", refused, refusal, http.StatusUnauthorized, "session_required")
}

// A session that passes its idle limit is refused at once, and the periodic job then ends it and
// publishes SessionEnded (design section 04).
func TestASessionPastItsLimitEndsWithAnEvent(t *testing.T) {
	k := startKeycloak(t)
	database := sharedPostgres.database(t)
	instance := startSignedInIdentity(t, k, database.url)
	browser := instance.signIn(t, k)

	database.advance(t, 61*time.Minute)
	ended := ofType(eventsOf(t, browser.principal, 3*time.Minute, func(events []published) bool {
		return len(ofType(events, sessionEnded)) >= 1
	}), sessionEnded)
	if ended[0].Session != browser.session {
		t.Errorf("the periodic job published %+v, want the session %s", ended[0], browser.session)
	}
}

// /me answers the identifier, the name and the address of the principal that the internal token
// names, and nothing without a valid internal token (design section 10).
func TestMeAnswersThePrincipalsNameAndAddress(t *testing.T) {
	k, instance := signInEnvironment(t)
	browser := instance.signIn(t, k)

	answer, body := instance.send(t, http.MethodGet, mePath, bearer(instance.internalToken(t, browser.cookie)), nil)
	var me struct{ ID, Name, Address string }
	if answer.StatusCode != http.StatusOK || json.Unmarshal(body, &me) != nil {
		t.Fatalf("/me answered %d %s", answer.StatusCode, body)
	}
	if me.ID != browser.principal || me.Name != "A Person" || me.Address != browser.address {
		t.Errorf("/me answered %+v, want the principal %s with the name A Person and the address %s", me, browser.principal, browser.address)
	}
	for _, c := range []struct {
		name   string
		header http.Header
	}{
		{"without a token", nil},
		{"with a credential of the legacy issuer", bearer(legacyCredential(t))},
	} {
		answer, body := instance.send(t, http.MethodGet, mePath, c.header, nil)
		if answer.StatusCode != http.StatusUnauthorized || problemCode(body) != "token_invalid" {
			t.Errorf("/me %s answered %d %s, want 401 token_invalid", c.name, answer.StatusCode, body)
		}
	}
}

// always holds of every list of events, so that eventsOf returns what the topic holds now.
func always([]published) bool { return true }

// expectCloudEvent checks the CloudEvents headers of ADR 0061 that every event of the family carries.
func expectCloudEvent(t *testing.T, event published) {
	t.Helper()
	if event.ID == "" || event.SpecVersion != "1.0" || event.Source != "identity" || event.Encoding != "application/protobuf" ||
		event.Key != event.Principal {
		t.Errorf("the event %+v lacks the headers of ADR 0061 or its key", event)
	}
}

// bearer is the Authorization header of an internal token, as Edge forwards it.
func bearer(token string) http.Header {
	return http.Header{"Authorization": {"Bearer " + token}}
}

// internalToken is the internal token that admits a request of the session cookie, as Edge forwards it
// to Identity's authenticated routes.
func (i *identity) internalToken(t *testing.T, cookie string) string {
	t.Helper()
	_, answer, body := i.authenticate(t, cookie)
	token, found := strings.CutPrefix(answer.Header.Get("Authorization"), "Bearer ")
	if answer.StatusCode != http.StatusOK || !found {
		t.Fatalf("the admission answered %d %s", answer.StatusCode, body)
	}
	return token
}

// logout sends a back-channel logout with token, as Keycloak does through Edge's internal listener.
func (i *identity) logout(t *testing.T, token string) (*http.Response, []byte) {
	t.Helper()
	return i.send(t, http.MethodPost, backChannelLogoutPath,
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(url.Values{"logout_token": {token}}.Encode()))
}

// passiveKey gives the realm an RSA key of the scenario's own, passive, so that the realm publishes it
// in its key set and never signs with it, and returns the key with its key ID. The key is removed when
// the scenario ends.
func (k *keycloak) passiveKey(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var realm struct{ ID string }
	k.admin(t, "", &realm)
	name := "scenario-" + strings.ToLower(rand.Text())
	status, body := k.do(t, http.MethodPost, adminAPI+"/components", k.adminToken(t), map[string]any{
		"name": name, "providerId": "rsa", "providerType": "org.keycloak.keys.KeyProvider", "parentId": realm.ID,
		"config": map[string][]string{
			"priority": {"0"}, "enabled": {"true"}, "active": {"false"}, "algorithm": {"RS256"},
			"privateKey": {string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))},
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("adding a key to the realm answered %d %s", status, body)
	}
	var components []struct{ ID, Name string }
	k.admin(t, "/components?type=org.keycloak.keys.KeyProvider", &components)
	component := ""
	for _, c := range components {
		if c.Name == name {
			component = c.ID
		}
	}
	t.Cleanup(func() { k.do(t, http.MethodDelete, adminAPI+"/components/"+component, k.adminToken(t), nil) })
	var keys struct {
		Keys []struct{ Kid, ProviderID, Status string }
	}
	k.admin(t, "/keys", &keys)
	for _, found := range keys.Keys {
		if found.ProviderID == component {
			if found.Status != "PASSIVE" {
				t.Fatalf("the realm holds the scenario's key as %s, want PASSIVE", found.Status)
			}
			return key, found.Kid
		}
	}
	t.Fatalf("the realm lists no key of the component %s: %+v", component, keys.Keys)
	return nil, ""
}

// realmLogoutToken is a logout token for loginSession as Keycloak's back-channel logout carries one,
// signed with key under kid, with expiry as its exp, or no exp when expiry is nil.
func realmLogoutToken(t *testing.T, key *rsa.PrivateKey, kid, loginSession string, expiry *time.Time) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: kid}},
		(&jose.SignerOptions{}).WithType("logout+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	claims := jwt.Claims{
		Issuer: "https://" + authenticationHostname + "/realms/" + realmName, Audience: jwt.Audience{identityClientID},
		IssuedAt: jwt.NewNumericDate(time.Now()), ID: rand.Text(),
	}
	if expiry != nil {
		claims.Expiry = jwt.NewNumericDate(*expiry)
	}
	token, err := jwt.Signed(signer).Claims(claims).Claims(map[string]any{
		"sid":    loginSession,
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// forgedLogoutToken is a logout token that names a login session and the realm's issuer, signed by a
// key that is not the realm's.
func forgedLogoutToken(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "forged"}},
		(&jose.SignerOptions{}).WithType("logout+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: "https://" + authenticationHostname + "/realms/" + realmName, Audience: jwt.Audience{identityClientID},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Minute)), ID: rand.Text(),
	}).Claims(map[string]any{
		"sid":    rand.Text(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// accountID is the identifier of the realm's account for address.
func (k *keycloak) accountID(t *testing.T, address string) string {
	t.Helper()
	var found []struct{ ID string }
	k.admin(t, "/users?exact=true&username="+url.QueryEscape(address), &found)
	if len(found) != 1 {
		t.Fatalf("the realm has %d accounts %s", len(found), address)
	}
	return found[0].ID
}

// loginSessions lists the identifiers of the account's login sessions at Keycloak, sorted.
func (k *keycloak) loginSessions(t *testing.T, account string) []string {
	t.Helper()
	var sessions []struct{ ID string }
	k.admin(t, "/users/"+account+"/sessions", &sessions)
	var ids []string
	for _, s := range sessions {
		ids = append(ids, s.ID)
	}
	slices.Sort(ids)
	return ids
}

// signOutAccount signs every login session of the account out through the Admin API, which makes
// Keycloak send its back-channel logout.
func (k *keycloak) signOutAccount(t *testing.T, account string) {
	t.Helper()
	if status, body := k.do(t, http.MethodPost, adminAPI+"/users/"+account+"/logout", k.adminToken(t), nil); status != http.StatusNoContent {
		t.Fatalf("signing the account out answered %d %s", status, body)
	}
}
