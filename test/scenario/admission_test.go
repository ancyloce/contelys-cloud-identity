//go:build scenario

package scenario

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/testcontainers/testcontainers-go"
)

// I06: a request without a session cookie, or with a cookie that is no session's value, gets 401 with
// WWW-Authenticate: Session, which Edge returns to the browser (design section 05).
func TestARequestWithoutASessionGets401(t *testing.T) {
	instance := startIdentity(t, newInputs(t, sharedPostgres.create(t)))
	instance.becomesReady(t, "before Edge's calls")

	for _, c := range []struct{ name, cookie string }{
		{"without a cookie", ""},
		{"with a cookie that is no session's", rand.Text() + rand.Text()},
	} {
		_, answer, body := instance.authenticate(t, c.cookie)
		expectRefused(t, c.name, answer, body, http.StatusUnauthorized, "session_required")
	}
}

// I07: Identity refuses a request whose Origin is not the application origin, and a request with an
// unsafe method that carries no Origin, before it looks at the session (design sections 04 and 05,
// ADR 0051). A WebSocket handshake is a GET that always carries an Origin, so one from another origin
// is refused too, and so is a request that repeats Origin, which carries no one origin that is the
// application origin. A request from the application origin, and a safe one without an Origin, are
// admitted, also with a repeated trace context, which Identity ignores (design section 05).
func TestARequestFromAnotherOriginIsRefused(t *testing.T) {
	k, instance := signInEnvironment(t)
	browser := instance.signIn(t, k)
	elsewhere, empty, null := "https://elsewhere.example.test", "", "null"
	application := applicationOrigin
	parent := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

	for _, c := range []struct {
		name   string
		call   edgeCall
		status int
		code   string
	}{
		{"an unsafe method from another origin", edgeCall{cookie: browser.cookie, method: http.MethodPost, origin: &elsewhere}, http.StatusForbidden, "cross_site_request"},
		{"an unsafe method without Origin", edgeCall{cookie: browser.cookie, method: http.MethodDelete}, http.StatusForbidden, "cross_site_request"},
		{"a WebSocket handshake from another origin", edgeCall{cookie: browser.cookie, method: http.MethodGet, origin: &elsewhere, websocket: true}, http.StatusForbidden, "cross_site_request"},
		{"a WebSocket handshake whose Origin is null", edgeCall{cookie: browser.cookie, method: http.MethodGet, origin: &null, websocket: true}, http.StatusForbidden, "cross_site_request"},
		{"an empty Origin", edgeCall{cookie: browser.cookie, method: http.MethodGet, origin: &empty}, http.StatusForbidden, "cross_site_request"},
		{"an unsafe method from another origin without a cookie", edgeCall{method: http.MethodPut, origin: &elsewhere}, http.StatusForbidden, "cross_site_request"},
		{"an unsafe method from the application origin", edgeCall{cookie: browser.cookie, method: http.MethodPost, origin: &application}, http.StatusOK, ""},
		{"a WebSocket handshake from the application origin", edgeCall{cookie: browser.cookie, method: http.MethodGet, origin: &application, websocket: true}, http.StatusOK, ""},
		{"a safe method without Origin", edgeCall{cookie: browser.cookie, method: http.MethodHead}, http.StatusOK, ""},
		{"a repeated Origin", edgeCall{cookie: browser.cookie, method: http.MethodGet, header: http.Header{"Origin": {application, application}}}, http.StatusForbidden, "cross_site_request"},
		{"a repeated traceparent", edgeCall{cookie: browser.cookie, header: http.Header{"Traceparent": {parent, parent}}}, http.StatusOK, ""},
		{"a repeated tracestate", edgeCall{cookie: browser.cookie, header: http.Header{"Traceparent": {parent}, "Tracestate": {"a=1", "b=2"}}}, http.StatusOK, ""},
	} {
		_, answer, body := instance.call(t, c.call)
		if c.status == http.StatusOK {
			expectAdmitted(t, c.name, answer, body)
			continue
		}
		expectRefused(t, c.name, answer, body, c.status, c.code)
	}
}

// A session whose principal is not active is refused with 403, even before its sessions end. The
// operator commands end every session of the principal in the same transaction (design section 07),
// so their own scenarios see 401. Only the database can leave such a session live for this one: it is a
// state that no seam can cause, which a scenario may write (Identity ADR 0009).
func TestAPrincipalThatIsNotActiveIsRefused(t *testing.T) {
	k := startKeycloak(t)
	database := sharedPostgres.database(t)
	instance := startSignedInIdentity(t, k, database.url)
	browser := instance.signIn(t, k)

	database.exec(t, "UPDATE principal SET state = 'disabled' WHERE id = $1", browser.principal)
	_, answer, body := instance.authenticate(t, browser.cookie)
	expectRefused(t, "a disabled principal", answer, body, http.StatusForbidden, "principal_not_active")
}

// I08: when Identity cannot read its database, or its deadline of 250 ms passes, it answers 503 and
// admits nothing, and an answer that comes after the deadline is never a 200 (design section 05).
func TestAdmissionAnswers503WhenItCannotReadItsDatabaseInTime(t *testing.T) {
	k := startKeycloak(t)
	ctx := context.Background()
	const alias = "postgres-of-admission"
	own, err := startPostgres(ctx, alias)
	if err != nil {
		t.Fatal(err)
	}
	testcontainers.CleanupContainer(t, own.container)
	database := own.database(t)
	instance := startSignedInIdentity(t, k, database.url)
	browser := instance.signIn(t, k)

	// A transaction that holds the table of sessions keeps every read of it waiting.
	locker, err := own.connect(ctx, database.name)
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Close(ctx)
	lock, err := locker.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lock.Exec(ctx, "LOCK TABLE session IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, answer, body := instance.authenticate(t, browser.cookie)
	took := time.Since(started)
	expectRefused(t, "while the sessions are locked", answer, body, http.StatusServiceUnavailable, "unavailable")
	if took < 250*time.Millisecond || took > 2*time.Second {
		t.Errorf("the refusal came after %s, want it soon after the deadline of 250 ms", took)
	}
	if err := lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	_, answer, body = instance.authenticate(t, browser.cookie)
	expectAdmitted(t, "once the lock is released", answer, body)

	if err := own.container.Stop(ctx, nil); err != nil {
		t.Fatal(err)
	}
	_, answer, body = instance.authenticate(t, browser.cookie)
	expectRefused(t, "while the database is stopped", answer, body, http.StatusServiceUnavailable, "unavailable")
}

// A session ends after one hour without a request, and after twelve hours in any case, and the next
// request gets 401 (design section 04). Identity writes the time it last saw a session at most once
// in five minutes: a request four minutes after the last write records nothing, so 61 minutes after
// that write the session has passed its idle limit, while a request six minutes after it records the
// time again.
func TestASessionEndsAtItsIdleLimitAndItsAbsoluteLimit(t *testing.T) {
	k := startKeycloak(t)
	database := sharedPostgres.database(t)
	instance := startSignedInIdentity(t, k, database.url)

	// Each step lets time pass for every session of the database and then sends a request.
	type step struct {
		after    time.Duration
		admitted bool
	}
	for _, c := range []struct {
		name  string
		steps []step
	}{
		{"idle for an hour", []step{{59 * time.Minute, true}, {61 * time.Minute, false}}},
		{"seen four minutes after the last write", []step{{4 * time.Minute, true}, {57 * time.Minute, false}}},
		{"seen six minutes after the last write", []step{{6 * time.Minute, true}, {57 * time.Minute, true}, {61 * time.Minute, false}}},
	} {
		browser := instance.signIn(t, k)
		for i, s := range c.steps {
			database.advance(t, s.after)
			_, answer, body := instance.authenticate(t, browser.cookie)
			if s.admitted {
				expectAdmitted(t, c.name+", step "+string(rune('1'+i)), answer, body)
			} else {
				expectRefused(t, c.name+", step "+string(rune('1'+i)), answer, body, http.StatusUnauthorized, "session_required")
			}
		}
		// The steps of each case move every session's clock, so each case's session ends before the next.
		database.advance(t, 13*time.Hour)
	}

	browser := instance.signIn(t, k)
	for elapsed := 50 * time.Minute; elapsed < 12*time.Hour; elapsed += 50 * time.Minute {
		database.advance(t, 50*time.Minute)
		_, answer, body := instance.authenticate(t, browser.cookie)
		expectAdmitted(t, "a session in use for "+elapsed.String(), answer, body)
	}
	database.advance(t, 19*time.Minute)
	_, answer, body := instance.authenticate(t, browser.cookie)
	expectAdmitted(t, "a session in use for 11 h 59 min", answer, body)
	database.advance(t, 2*time.Minute)
	_, answer, body = instance.authenticate(t, browser.cookie)
	expectRefused(t, "a session in use for 12 h 1 min", answer, body, http.StatusUnauthorized, "session_required")
}

// Every internal token stays within 1,024 bytes and every limit key within 64, the sizes that Edge's
// limits on the headers of an answer rely on (design section 05). The longest request ID that the
// contract allows gives the longest token. A request ID beyond it is outside the form that Edge always
// sends, so Identity answers 503, as it does for a scheme that is not https.
func TestTheTokenAndTheLimitKeyStayWithinTheirSizes(t *testing.T) {
	k, instance := signInEnvironment(t)
	browser := instance.signIn(t, k)

	longest := strings.Repeat("r", 128)
	_, answer, body := instance.call(t, edgeCall{cookie: browser.cookie, requestID: longest})
	expectAdmitted(t, "with the longest request ID", answer, body)
	token, _ := strings.CutPrefix(answer.Header.Get("Authorization"), "Bearer ")
	if len(token) > 1024 {
		t.Errorf("the internal token has %d bytes, more than 1,024", len(token))
	}
	if key := answer.Header.Get("X-Contelys-Limit-Key"); len(key) == 0 || len(key) > 64 {
		t.Errorf("the limit key %q has %d bytes, want 1 to 64", key, len(key))
	}

	for _, c := range []struct {
		name string
		call edgeCall
	}{
		{"a request ID of 129 characters", edgeCall{cookie: browser.cookie, requestID: longest + "r"}},
		{"a scheme that is not https", edgeCall{cookie: browser.cookie, proto: "http"}},
	} {
		_, answer, body := instance.call(t, c.call)
		expectRefused(t, c.name, answer, body, http.StatusServiceUnavailable, "unavailable")
	}
}

// I16: a credential of the legacy issuer admits nothing (ADR 0049). Whether it arrives as the session
// cookie or as a bearer token beside no cookie, it is no session.
func TestACredentialOfTheLegacyIssuerAdmitsNothing(t *testing.T) {
	instance := startIdentity(t, newInputs(t, sharedPostgres.create(t)))
	instance.becomesReady(t, "before Edge's calls")
	legacy := legacyCredential(t)

	_, answer, body := instance.authenticate(t, legacy)
	expectRefused(t, "as the session cookie", answer, body, http.StatusUnauthorized, "session_required")
	_, answer, body = instance.call(t, edgeCall{header: http.Header{"Authorization": {"Bearer " + legacy}}})
	expectRefused(t, "as a bearer token", answer, body, http.StatusUnauthorized, "session_required")
}

// legacyCredential is a token of the kind that the legacy Spring Authorization Server issued: a JWT
// signed with RS256 by a key of its own, for a subject, under the legacy issuer.
func legacyCredential(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: "https://auth.legacy.example.test", Subject: "legacy-account", Audience: jwt.Audience{"contelys"},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Hour)),
	}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// expectAdmitted checks that the authentication endpoint admitted a request: 200 with the internal
// token and the limit key, and no cookie and no body.
func expectAdmitted(t *testing.T, name string, answer *http.Response, body []byte) {
	t.Helper()
	if answer.StatusCode != http.StatusOK || !strings.HasPrefix(answer.Header.Get("Authorization"), "Bearer ") ||
		answer.Header.Get("X-Contelys-Limit-Key") == "" || answer.Header.Get("Set-Cookie") != "" || len(body) != 0 {
		t.Errorf("%s: %d %v %s, want 200 with the internal token and the limit key", name, answer.StatusCode, answer.Header, body)
	}
}

// expectRefused checks that the authentication endpoint refused a request with status and the
// problem body's code, without an internal token, and that a 401 asks for a session.
func expectRefused(t *testing.T, name string, answer *http.Response, body []byte, status int, code string) {
	t.Helper()
	if answer.StatusCode != status || problemCode(body) != code {
		t.Errorf("%s: %d %s, want %d %s", name, answer.StatusCode, body, status, code)
	}
	if answer.Header.Get("Authorization") != "" || answer.Header.Get("X-Contelys-Limit-Key") != "" {
		t.Errorf("%s: the refusal carries an internal token or a limit key", name)
	}
	if challenge := answer.Header.Get("WWW-Authenticate"); (status == http.StatusUnauthorized) != (challenge == "Session") {
		t.Errorf("%s: %d with WWW-Authenticate %q", name, answer.StatusCode, challenge)
	}
}
