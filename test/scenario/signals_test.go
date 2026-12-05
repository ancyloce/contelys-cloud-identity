//go:build scenario

package scenario

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.yaml.in/yaml/v3"
)

// The names of the series that Prometheus reads from an instance (design section 12). The latency of
// the authentication endpoint and its answers by status are the histogram of OpenTelemetry's
// conventions for an HTTP server (ADR 0026), with the route and the status as labels: requestCount
// counts the answers, and requestBucket the answers within each bound.
const (
	requestCount           = "http_server_request_duration_seconds_count"
	requestBucket          = "http_server_request_duration_seconds_bucket"
	signIns                = "identity_sign_ins_total"
	registrations          = "identity_registrations_total"
	sessions               = "identity_sessions"
	oldestOperation        = "identity_operation_oldest_age_seconds"
	missingAcknowledgement = "identity_operation_acknowledgements_missing"
	repeatedCommands       = "identity_keycloak_commands_repeated_total"
	failedKeycloakCalls    = "identity_keycloak_calls_failed_total"
	oldestDueJob           = "identity_jobs_oldest_due_age_seconds"
	outboxLag              = "outbox_lag_seconds"
)

// authenticationRoute is the label of the authentication endpoint's series.
const authenticationRoute = `http_route="` + authenticationPath + `"`

// Identity reports the signals of design section 12 (ticket T20): the answers of the authentication
// endpoint by status, with their latency, the sign-ins and their failures, the sessions that have not
// ended, the age of the oldest operation in progress, the acknowledgements still missing, by the
// registered domain service that owes them, the calls to Keycloak that failed, none while Keycloak
// answers, how long the oldest due job has waited, and the lag of the outbox. Every alert rule reads a
// series that the instance reports.
func TestIdentityReportsItsSignals(t *testing.T) {
	k := startKeycloak(t)
	instance := startSignedInIdentity(t, k, sharedPostgres.create(t))
	registered.trust(t, instance)

	browser := instance.signIn(t, k)
	if _, answer, body := instance.authenticate(t, ""); answer.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a request without a cookie answered %s, want 401", describeAnswer(answer, body))
	}
	failed := instance.complete(t, &url.URL{Path: "/api/identity/v1/session/callback", RawQuery: "state=" + rand.Text() + "&code=" + rand.Text()}, rand.Text())
	if failed.answer.StatusCode != http.StatusBadRequest {
		t.Fatalf("a callback without an attempt answered %s, want 400", describeAnswer(failed.answer, failed.body))
	}

	instance.reports(t, "after a sign-in, a failed sign-in and two requests", map[string]float64{
		requestCount + "{" + authenticationRoute + `,http_response_status_code="200"}`: 1,
		requestCount + "{" + authenticationRoute + `,http_response_status_code="401"}`: 1,
		signIns + `{outcome="completed"}`:                                              1,
		signIns + `{outcome="failed"}`:                                                 1,
		sessions:                                                                       1,
		oldestOperation:                                                                0,
		missingAcknowledgement + `{deployable="` + registeredSlug + `"}`:               0,
		failedKeycloakCalls:                                                            0,
		outboxLag:                                                                      0,
		registrations + `{outcome="link_sent"}`:                                        0,
		registrations + `{outcome="account_in_use"}`:                                   0,
		registrations + `{outcome="refused"}`:                                          0,
	})
	if _, found := series(instance.scrape(t), oldestDueJob); !found {
		t.Errorf("the instance does not report %s", oldestDueJob)
	}

	registered.stop(t)
	operation := instance.operate(t, "disable", browser.principal)
	eventually(t, time.Minute, func() (bool, string) {
		text := instance.scrape(t)
		age, _ := series(text, oldestOperation)
		missing, _ := series(text, missingAcknowledgement, `deployable="`+registeredSlug+`"`)
		sessionCount, _ := series(text, sessions)
		return age > 0 && missing == 1 && sessionCount == 0,
			"the instance reports the oldest operation's age " + strconv.FormatFloat(age, 'f', 1, 64) + ", " +
				strconv.FormatFloat(missing, 'f', 0, 64) + " missing acknowledgements and " + strconv.FormatFloat(sessionCount, 'f', 0, 64) + " sessions"
	})

	// Every series that an alert rule reads is one that the instance reports, and the histogram has
	// buckets at 100 ms, where the rule on the latency warns, and at the endpoint's deadline of 250 ms.
	text := instance.scrape(t)
	for _, bound := range []string{"0.1", "0.25"} {
		if _, found := series(text, requestBucket, authenticationRoute, `le="`+bound+`"`); !found {
			t.Errorf("the latency of the authentication endpoint has no bucket at %s s", bound)
		}
	}
	for _, name := range alertSeries(t) {
		if _, found := series(text, name); !found {
			t.Errorf("an alert rule reads the series %s, which the instance does not report", name)
		}
	}
	if succeeded(instance, operation) {
		t.Error("the operation succeeded while the registered domain service could not be reached")
	}
}

// A command to Keycloak that fails is repeated, and Identity counts each repetition (design sections
// 07 and 12, Identity ADR 0003). The instance holds a secret that the realm does not know, so the
// creation of an account fails and its job runs again. Identity logs the failed run inside the job's
// span, so the line carries a trace identifier, by which the run's trace is found. Keycloak answers
// the refusal, so no call to it counts as failed.
func TestIdentityCountsTheCommandsToKeycloakThatItRepeats(t *testing.T) {
	startKeycloak(t)
	instance := startIdentity(t, newInputs(t, sharedPostgres.create(t)))
	instance.becomesReady(t, "before the registration")
	instance.reports(t, "before any command", map[string]float64{
		repeatedCommands + `{job_kind="create_account"}`:      0,
		repeatedCommands + `{job_kind="keycloak_comparison"}`: 0,
	})

	if answer, body := instance.register(t, newAddress("repeated")); answer.StatusCode != http.StatusAccepted {
		t.Fatalf("the registration answered %s", describeAnswer(answer, body))
	}
	eventually(t, time.Minute, func() (bool, string) {
		repeated, _ := series(instance.scrape(t), repeatedCommands, `job_kind="create_account"`)
		return repeated >= 1, "no repeated command is counted"
	})
	if !logged(instance.container, `"msg":"a job's run failed"`, `"job_kind":"create_account"`, `"trace_id":"`) {
		t.Error("the failed run of the job is not logged with its trace identifier")
	}
	instance.reports(t, "after the refused commands", map[string]float64{failedKeycloakCalls: 0})
}

// Identity reports a Keycloak that does not answer, and jobs that wait (design section 12). The
// instance's Keycloak takes every call and never answers it, so each call fails at its timeout of 5 s.
// The creations of accounts of three times as many registrations as an instance has workers, ten, hold
// every worker meanwhile, so the registrations after them wait, and the age of the oldest job whose
// time has come grows.
func TestIdentityReportsAKeycloakThatDoesNotAnswerAndJobsThatWait(t *testing.T) {
	in := newInputs(t, sharedPostgres.create(t))
	in.keycloak = startFakeKeycloak(t).url()
	in.writeConfig(t)
	instance := startIdentity(t, in)
	instance.becomesReady(t, "before the registrations")

	for range 30 {
		if answer, body := instance.register(t, newAddress("waits")); answer.StatusCode != http.StatusAccepted {
			t.Fatalf("a registration: %s", describeAnswer(answer, body))
		}
	}
	eventually(t, time.Minute, func() (bool, string) {
		text := instance.scrape(t)
		failed, _ := series(text, failedKeycloakCalls)
		age, _ := series(text, oldestDueJob)
		return failed >= 1 && age >= 1,
			fmt.Sprintf("the instance reports %.0f failed calls to Keycloak and an oldest due job of %.1f s", failed, age)
	})
}

// Identity counts a call to Keycloak that got an answer of 5xx as failed, and not one that its caller
// gave up (design section 12). Keycloak refuses every call but the exchange of a sign-in's code with
// 401, which counts nothing, so the comparison that the instance runs at its start adds nothing. A
// browser leaves its callback while Keycloak keeps the exchange of its code unanswered, and Identity
// gives the exchange up with it. Then Keycloak answers the exchange of a second sign-in 503, and the
// instance counts that one call.
func TestIdentityCountsAFailedCallToKeycloakAndNotOneThatItsCallerGaveUp(t *testing.T) {
	k := startFakeKeycloak(t)
	k.others.Store(http.StatusUnauthorized)
	in := newInputs(t, sharedPostgres.create(t))
	in.keycloak = k.url()
	in.writeConfig(t)
	instance := startIdentity(t, in)
	instance.becomesReady(t, "before the sign-ins")

	leaving := instance.startSignIn(t, "/")
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, instance.url(t, callbackOf(t, leaving).String()), nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Cookie", signInCookie+"="+leaving.cookie.Value)
	left := make(chan struct{})
	go func() {
		defer close(left)
		if answer, err := instance.client(nil).Do(request); err == nil {
			_ = answer.Body.Close()
		}
	}()
	eventually(t, 30*time.Second, func() (bool, string) {
		return k.exchanges.Load() == 1, "the exchange of the leaving browser's code has not reached Keycloak"
	})
	leave()
	<-left
	eventually(t, 30*time.Second, func() (bool, string) {
		return k.abandoned.Load() == 1, "Identity has not given up the exchange of the browser that left"
	})

	k.exchange.Store(http.StatusServiceUnavailable)
	waiting := instance.startSignIn(t, "/")
	completed := instance.complete(t, callbackOf(t, waiting), waiting.cookie.Value)
	if completed.answer.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("the callback answered %s while Keycloak answered its exchange 503, want 503",
			describeAnswer(completed.answer, completed.body))
	}
	instance.reports(t, "after Keycloak answered an exchange 503", map[string]float64{failedKeycloakCalls: 1})
	if failed, _ := series(instance.scrape(t), failedKeycloakCalls); failed != 1 {
		t.Errorf("the instance counts %.0f failed calls to Keycloak, want 1: the exchange that the browser gave up counts none", failed)
	}
}

// callbackOf is the callback with which Keycloak returns the browser of the sign-in started, with a
// code of its own.
func callbackOf(t *testing.T, started signInStart) *url.URL {
	t.Helper()
	location, err := url.Parse(started.location)
	if err != nil {
		t.Fatal(err)
	}
	query := url.Values{"state": {location.Query().Get("state")}, "code": {rand.Text()}}
	return &url.URL{Path: "/api/identity/v1/session/callback", RawQuery: query.Encode()}
}

// fakeKeycloak stands in for an instance's Keycloak at its internal address, over https with a
// certificate of the run's authority, which an instance reaches through the host gateway. It answers
// the exchange of a sign-in's code with the status exchange, and every other call with others. A
// status of 0 answers nothing, as a Keycloak does that hangs, until Identity gives the call up. It
// counts the exchanges that arrived and those that Identity gave up.
type fakeKeycloak struct {
	port                 int
	exchange, others     atomic.Int32
	exchanges, abandoned atomic.Int32
}

// startFakeKeycloak starts a fake Keycloak that answers no call until a scenario sets its statuses.
func startFakeKeycloak(t *testing.T) *fakeKeycloak {
	t.Helper()
	_, _, certificate, err := ca.IssueCertificate(hostGateway)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	k := &fakeKeycloak{port: listener.Addr().(*net.TCPAddr).Port}
	server := &http.Server{Handler: k, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = server.Serve(tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{certificate}}))
	}()
	t.Cleanup(func() { _ = server.Close() })
	return k
}

// url is the internal address of Keycloak that an instance's configuration names.
func (k *fakeKeycloak) url() string {
	return fmt.Sprintf("https://%s:%d", hostGateway, k.port)
}

func (k *fakeKeycloak) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	status := &k.others
	exchange := strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/token") && r.PostFormValue("grant_type") == "authorization_code"
	if exchange {
		status = &k.exchange
		k.exchanges.Add(1)
	}
	if answer := status.Load(); answer != 0 {
		w.WriteHeader(int(answer))
		return
	}
	<-r.Context().Done()
	if exchange {
		k.abandoned.Add(1)
	}
}

// A log line redacts what an error from outside carries (design section 12, risk R12 of the plan).
// Something between Identity and Keycloak answers the creation of an account with a Location that
// names no account and holds the address, a token, a cookie, an address in another script, an address
// that a URL encoded twice, an address whose local part holds ' / and =, and a path with a query. The
// job's error quotes that Location, and neither River's line about the failed job nor Identity's own
// holds any of them.
func TestALogLineRedactsWhatAnErrorFromOutsideCarries(t *testing.T) {
	k := startKeycloak(t)
	// A token of the scenario's own, in the compact form of a JSON Web Signature. It is put together
	// here, because lint's scan takes a written one for a secret.
	part := func(content string) string { return base64.RawURLEncoding.EncodeToString([]byte(content)) }
	token := part(`{"alg":"EdDSA"}`) + "." + part(`{"sub":"`+rand.Text()+`"}`) + "." + rand.Text()
	cookie := rand.Text() + rand.Text()
	international := "jörg-" + strings.ToLower(rand.Text()) + "@exämple.test"
	twice := "twice-" + strings.ToLower(rand.Text())
	special := strings.ToLower(rand.Text())
	state := rand.Text()
	learn("token", token, state)
	learn("cookie", cookie)
	learn("address", international, twice, special)
	startLossyProxy(t, "Bearer "+token+" "+sessionCookie+"="+cookie+" "+international+" "+twice+"%2540example.test"+
		" o'"+special+"/x=y@example.test"+
		" /api/identity/v1/session/callback?state="+state+"&code="+rand.Text(), false)
	in := newInputs(t, sharedPostgres.create(t))
	in.write(t, keycloakSecret, []byte(k.identitySecret))
	in.write(t, keycloakAdminSecret, []byte(k.adminSecret))
	in.write(t, configFile, []byte(strings.Replace(string(in.read(t, configFile)),
		"internal_url: https://"+keycloakName+":8443", "internal_url: https://"+lossyName+":8443", 1)))
	instance := startIdentity(t, in)
	instance.becomesReady(t, "before the registration")

	address := newAddress("echoed")
	if answer, body := instance.register(t, address); answer.StatusCode != http.StatusAccepted {
		t.Fatalf("the registration answered %s", describeAnswer(answer, body))
	}
	const quoted = "named no account"
	eventually(t, time.Minute, func() (bool, string) {
		return logged(instance.container, quoted), "the failed job is not logged"
	})
	lines := 0
	for _, line := range strings.Split(output(instance.container), "\n") {
		if !strings.Contains(line, quoted) {
			continue
		}
		if !strings.Contains(line, "[redacted]") {
			t.Errorf("the line redacts nothing: %s", line)
		}
		lines++
		for kind, value := range map[string]string{"the address": address, "the token": token, "the cookie": cookie,
			"the address in another script": international, "the address encoded twice": twice,
			"the local part that holds ' / and =": special, "the state of the query": state} {
			if strings.Contains(line, value) {
				t.Errorf("the line holds %s: %s", kind, line)
			}
		}
	}
	if lines < 2 {
		t.Errorf("%d lines quote the Location, want River's and Identity's own", lines)
	}
}

// A log line of a request carries the trace identifier of the request, so that it can be found from
// its trace (issue 11 of the phase 1 platform), and the request's span reaches the Collector under
// the same identifier.
func TestALogLineOfARequestCarriesItsTraceIdentifier(t *testing.T) {
	instance := startIdentity(t, newInputs(t, sharedPostgres.create(t)))
	instance.becomesReady(t, "before the request")
	trace := make([]byte, 16)
	_, _ = rand.Read(trace)
	id := hex.EncodeToString(trace)

	header := http.Header{"Content-Type": {"application/json"}, "Traceparent": {"00-" + id + "-0123456789abcdef-01"}}
	header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("sites:"+rand.Text())))
	if answer, body := instance.send(t, http.MethodPost, workloadTokensPath, header, []byte(`{"target":"projects"}`)); answer.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a request with a wrong secret answered %s, want 401", describeAnswer(answer, body))
	}
	eventually(t, 30*time.Second, func() (bool, string) {
		return logged(instance.container, `"msg":"a workload token was refused"`, `"trace_id":"`+id+`"`),
			"the refusal is not logged with the request's trace identifier"
	})
	// protojson writes a trace identifier, which is bytes, in base64.
	want := `"traceId":"` + base64.StdEncoding.EncodeToString(trace) + `"`
	eventually(t, 30*time.Second, func() (bool, string) {
		return sampleHolds(spansOfRun, want), "no span of the request reached the Collector, which has received " +
			strconv.Itoa(traces.received()) + " spans"
	})
}

// sampleHolds reports whether a piece of the sample whose source begins with source holds text, the
// spaces aside, which protojson places as it likes.
func sampleHolds(source, text string) bool {
	sample.Lock()
	defer sample.Unlock()
	for _, piece := range sample.pieces {
		if strings.HasPrefix(piece.source, source) && strings.Contains(strings.ReplaceAll(piece.text, " ", ""), text) {
			return true
		}
	}
	return false
}

// scrape reads the instance's metrics as Prometheus does.
func (i *identity) scrape(t *testing.T) string {
	t.Helper()
	text, err := i.metricsText()
	if err != nil {
		t.Fatalf("scrape the instance: %v", err)
	}
	return text
}

// reports waits until the instance reports every series of want with at least its value, or exactly 0
// for a value of 0. A key is a series' name, with its labels in braces when it has any.
func (i *identity) reports(t *testing.T, when string, want map[string]float64) {
	t.Helper()
	eventually(t, 30*time.Second, func() (bool, string) {
		text := i.scrape(t)
		for key, least := range want {
			name, labels, _ := strings.Cut(strings.TrimSuffix(key, "}"), "{")
			value, found := series(text, name, strings.Split(labels, ",")...)
			if !found || value < least || (least == 0 && value != 0) {
				return false, when + ": the series " + key + " is " + strconv.FormatFloat(value, 'f', -1, 64) +
					" (reported: " + strconv.FormatBool(found) + "), want " + strconv.FormatFloat(least, 'f', -1, 64)
			}
		}
		return true, ""
	})
}

// series adds up the samples of the series name, in Prometheus's text format, whose labels hold every
// one of labels, and reports whether there is any.
func series(text, name string, labels ...string) (float64, bool) {
	total, found := 0.0, false
	for _, line := range strings.Split(text, "\n") {
		rest, ok := strings.CutPrefix(line, name)
		if !ok || rest == "" || (rest[0] != '{' && rest[0] != ' ') {
			continue
		}
		if !contains(rest, labels...) {
			continue
		}
		fields := strings.Fields(rest[strings.LastIndex(rest, "}")+1:])
		if len(fields) == 0 {
			continue
		}
		value, err := strconv.ParseFloat(fields[0], 64)
		if err != nil {
			continue
		}
		total, found = total+value, true
	}
	return total, found
}

// alertsDir is the directory of Identity's alert rules, in the project (Identity ADR 0009).
const alertsDir = "../../alerts"

// alertRules is the file of the rules, and alertTests the file of their tests.
const (
	alertRules = "identity.rules.yaml"
	alertTests = "identity.rules.test.yaml"
)

// wordOfPromQL is a word of an expression: a series, a function, a label or an operator.
var wordOfPromQL = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)

// selectorOrGrouping is what holds labels and never a series: a selector in braces, a grouping, a
// range and a text.
var selectorOrGrouping = regexp.MustCompile(`\{[^}]*\}|\b(?:by|without|on|ignoring)\s*\([^)]*\)|\[[^\]]*\]|"[^"]*"`)

// notSeries are the words of the rules' expressions that are PromQL's own.
var notSeries = []string{"sum", "max", "min", "rate", "increase", "histogram_quantile", "and", "or", "unless", "bool", "by", "without"}

// alertSeries returns the series that the alert rules read.
func alertSeries(t *testing.T) []string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(alertsDir, alertRules))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Groups []struct {
			Rules []struct {
				Alert string `yaml:"alert"`
				Expr  string `yaml:"expr"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(content, &file); err != nil {
		t.Fatalf("%s: %v", alertRules, err)
	}
	var names []string
	for _, group := range file.Groups {
		for _, rule := range group.Rules {
			if rule.Alert == "" || rule.Expr == "" {
				t.Errorf("%s holds a rule without an alert or an expression", alertRules)
			}
			for _, word := range wordOfPromQL.FindAllString(selectorOrGrouping.ReplaceAllString(rule.Expr, " "), -1) {
				if !slices.Contains(notSeries, word) && !slices.Contains(names, word) {
					names = append(names, word)
				}
			}
		}
	}
	if len(names) == 0 {
		t.Fatalf("%s reads no series", alertRules)
	}
	return names
}

// promtoolImage is the Prometheus whose promtool tests the alert rules, pinned by its index digest. It
// is a test tool under the Apache-2.0 licence, and nothing of it is shipped.
const promtoolImage = "prom/prometheus:v3.7.3@sha256:49214755b6153f90a597adcbff0252cc61069f8ab69ce8411285cd4a560e8038"

// The alert rules fire on what they name (ticket T20): an operation in progress beyond its threshold,
// repeated commands to Keycloak, the rate of 503 answers and the latency of the authentication
// endpoint. promtool runs the tests that ship beside the rules, which give each rule series on which it
// must fire and series on which it must not.
func TestTheAlertRulesFireOnWhatTheyName(t *testing.T) {
	directory, err := filepath.Abs(alertsDir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:      promtoolImage,
			Entrypoint: []string{"promtool"},
			Cmd:        []string{"test", "rules", "/alerts/" + alertTests},
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.Binds = append(hc.Binds, directory+":/alerts:ro")
			},
			WaitingFor: wait.ForExit().WithExitTimeout(time.Minute),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("run promtool: %v", err)
	}
	state, err := c.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.ExitCode != 0 || !strings.Contains(output(c), "SUCCESS") {
		t.Errorf("promtool test rules exited %d:\n%s", state.ExitCode, output(c))
	}
}
