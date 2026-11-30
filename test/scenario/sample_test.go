//go:build scenario

package scenario

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	collector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// The sample of design section 12 (ticket T20): everything that the instances of one run let out
// beside their answers to a caller who may see them. It holds each instance's log lines, the metrics
// that each instance exposes, the spans that the instances send, and every error body. At the end of
// the run nothing in it may hold what the run knows to be personal data or a credential: an address,
// a name, a principal's identifier, a cookie or a token.

// personal is what the run knows to be personal data or a credential, each value with its kind. The
// harness learns the values from the exchanges themselves: what a caller sent to Identity, and what
// Identity answered to a caller who may see it.
var personal = struct {
	sync.Mutex
	kinds map[string]string
}{kinds: map[string]string{}}

// shortest is the shortest value that the sample is searched for: a shorter one would be found by
// chance.
const shortest = 8

// learn records values of kind as personal data or credentials of the run.
func learn(kind string, values ...string) {
	personal.Lock()
	defer personal.Unlock()
	for _, value := range values {
		if len(value) >= shortest {
			personal.kinds[value] = kind
		}
	}
}

// sampled is one piece of the sample: where it comes from, and its text.
type sampled struct {
	source, text string
}

// sample is the run's sample, and logLines the log lines in it by their source.
var sample struct {
	sync.Mutex
	pieces []sampled
}

// keep adds text from source to the sample.
func keep(source, text string) {
	if text == "" {
		return
	}
	sample.Lock()
	defer sample.Unlock()
	sample.pieces = append(sample.pieces, sampled{source: source, text: text})
}

// The sources of the sample: an instance's log, its metrics, a scrape that failed, and the spans.
const (
	logOf      = "the log of the instance of "
	metricsOf  = "the metrics of the instance of "
	unscraped  = "the scrape of the instance of "
	spansOfRun = "the spans that the instances sent"
)

// sampleInstance adds the log of the instance and the metrics that it exposes to the sample, at the end
// of the scenario that started it. An instance that the scenario stopped exposes none. A scrape of a
// running instance that fails is kept too, because a sample without it would say nothing of its metrics.
func sampleInstance(t *testing.T, i *identity) {
	keep(logOf+t.Name(), output(i.container))
	text, err := i.metricsText()
	switch {
	case err == nil:
		keep(metricsOf+t.Name(), text)
	case !i.stopped:
		keep(unscraped+t.Name(), err.Error())
	}
}

// metricsPath is where an instance exposes its metrics for Prometheus to scrape (design section 12).
const metricsPath = "/metrics"

// metricsText scrapes the instance as Prometheus does, without a client certificate.
func (i *identity) metricsText() (string, error) {
	endpoint, err := i.container.PortEndpoint(context.Background(), listener, "https")
	if err != nil {
		return "", err
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: trust(identityName)}, Timeout: 5 * time.Second}
	answer, err := client.Get(endpoint + metricsPath)
	if err != nil {
		return "", err
	}
	defer answer.Body.Close()
	body, err := io.ReadAll(answer.Body)
	if err != nil {
		return "", err
	}
	if answer.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s answered %d", metricsPath, answer.StatusCode)
	}
	return string(body), nil
}

// traces is the run's stand-in for the OpenTelemetry Collector: a Go TLS server in this process that
// receives the spans of every instance over OTLP, as the registered domain service receives their
// calls. Every instance's configuration names it.
var traces *traceReceiver

type traceReceiver struct {
	port int
	sync.Mutex
	spans int
}

// collectorName is the name of the receiver's certificate, the name at which the instances reach it.
const collectorName = hostGateway

func startTraceReceiver() (*traceReceiver, error) {
	_, _, certificate, err := ca.IssueCertificate(collectorName)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		return nil, err
	}
	r := &traceReceiver{port: listener.Addr().(*net.TCPAddr).Port}
	routes := http.NewServeMux()
	routes.HandleFunc("POST /v1/traces", r.receive)
	server := &http.Server{Handler: routes, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = server.Serve(tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{certificate}}))
	}()
	return r, nil
}

// url is the address that an instance's configuration names as the Collector.
func (r *traceReceiver) url() string {
	return fmt.Sprintf("https://%s:%d", collectorName, r.port)
}

// receive keeps the spans of one export for the sample, as JSON, in which every attribute is text.
func (r *traceReceiver) receive(w http.ResponseWriter, request *http.Request) {
	body, err := io.ReadAll(request.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var export collector.ExportTraceServiceRequest
	if err := proto.Unmarshal(body, &export); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	count := 0
	for _, resource := range export.ResourceSpans {
		for _, scope := range resource.ScopeSpans {
			count += len(scope.Spans)
		}
	}
	r.Lock()
	r.spans += count
	r.Unlock()
	keep(spansOfRun, protojson.Format(&export))
	answer, _ := proto.Marshal(&collector.ExportTraceServiceResponse{})
	w.Header().Set("Content-Type", "application/x-protobuf")
	_, _ = w.Write(answer)
}

// received is how many spans the receiver has got.
func (r *traceReceiver) received() int {
	r.Lock()
	defer r.Unlock()
	return r.spans
}

// outsideAnyTrace are the messages of the log lines that an instance writes outside any request and
// any job: at its start, at its stop, and from what runs beside them. Every other line that Identity's
// own code writes belongs to a request or a job and carries its trace identifier (ticket T20). A new
// message without a context joins this list only when no request and no job is behind it. River's own
// lines are no part of the list: they carry the component river, and a line about a job carries the
// job's identifier, which the job's span carries as messaging.message.id.
var outsideAnyTrace = []string{
	"serving",
	"the migrations are applied",
	"the migrations could not be applied, and are tried again",
	"Identity's own topic is read",
	"Identity's own topic could not be read, and is read again",
	"a changed configuration waits for the next restart",
	"a changed configuration was refused",
	"the configuration was refused",
	"the certificate authority was refused",
	"the TLS files were refused",
	"the database settings were refused",
	"the access files were refused",
	"the spans cannot be sent",
	"the server stopped",
	"the server did not stop in time",
	"the jobs did not stop in time",
	"the jobs could not start",
	"the jobs could not be set up",
	"the relay could not be set up",
	"the signals could not be set up",
	"the listen address was refused",
}

// riverMigration begins the messages of River's migrations, which run at an instance's start.
const riverMigration = "rivermigrate."

// The forms that no piece of the sample may hold, whether the harness learned the value or not, as a
// token that Keycloak gave Identity is one that the harness never sees: a token in the compact form of
// a JSON Web Signature, an address of the scenarios' domain, and the value of a cookie of Identity's.
var (
	tokenForm   = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)
	addressForm = regexp.MustCompile(`[A-Za-z0-9._%+-]+(?:@|%40)example\.test`)
	cookieForm  = regexp.MustCompile(`__Host-[A-Za-z-]+(?:=|%3[Dd])([^\s";&\\]+)`)
)

// forms says which forbidden form a line of the sample holds, or nothing.
func forms(line string) string {
	switch {
	case tokenForm.MatchString(line):
		return "a token in the form of a JSON Web Signature"
	case addressForm.MatchString(line):
		return "an address of the scenarios' domain"
	}
	for _, cookie := range cookieForm.FindAllStringSubmatch(line, -1) {
		if cookie[1] != "[redacted]" {
			return "the value of a cookie"
		}
	}
	return ""
}

// violations checks the sample at the end of the run, and returns what it holds that it must not:
// a value that the run knows to be personal data or a credential, in any piece, as it is or as a URL
// carries it, a forbidden form, and a log line of a request or a job without its trace identifier. It
// also returns what the sample lacks: the metrics of an instance that ran, and the spans of a run in
// which a line carries a trace identifier. A sample that lacks them would pass by holding nothing.
func violations() []string {
	personal.Lock()
	values := make(map[string]string, len(personal.kinds))
	for value, kind := range personal.kinds {
		values[value] = kind
	}
	personal.Unlock()
	sample.Lock()
	pieces := slices.Clone(sample.pieces)
	sample.Unlock()

	var found []string
	logs, scrapes, spans, traced := 0, 0, 0, false
	for _, piece := range pieces {
		isLog := strings.HasPrefix(piece.source, logOf)
		switch {
		case isLog:
			logs++
		case strings.HasPrefix(piece.source, metricsOf):
			scrapes++
		case piece.source == spansOfRun:
			spans++
		case strings.HasPrefix(piece.source, unscraped):
			found = append(found, fmt.Sprintf("%s failed, so its metrics are not in the sample: %s", piece.source, piece.text))
			continue
		}
		for _, line := range strings.Split(piece.text, "\n") {
			for value, kind := range values {
				if strings.Contains(line, value) || strings.Contains(line, url.QueryEscape(value)) || strings.Contains(line, url.PathEscape(value)) {
					found = append(found, fmt.Sprintf("%s holds %s %q…: %s", piece.source, article(kind), value[:shortest], shorten(line)))
				}
			}
			if form := forms(line); form != "" {
				found = append(found, fmt.Sprintf("%s holds %s: %s", piece.source, form, shorten(line)))
			}
			if isLog {
				traced = traced || strings.Contains(line, `"trace_id":"`)
				if reason := untraced(line); reason != "" {
					found = append(found, fmt.Sprintf("%s: %s: %s", piece.source, reason, shorten(line)))
				}
			}
		}
	}
	if logs > 0 && scrapes == 0 {
		found = append(found, fmt.Sprintf("the sample holds the logs of %d instances and the metrics of none", logs))
	}
	if traced && spans == 0 {
		found = append(found, "the sample holds log lines with a trace identifier and no span")
	}
	return found
}

// untraced says why a log line breaks the rule on trace identifiers, or nothing when it keeps it.
func untraced(line string) string {
	// The container's log stream may put bytes of its framing before a line.
	start := strings.IndexByte(line, '{')
	if start < 0 {
		if strings.TrimSpace(line) == "" {
			return ""
		}
		return "a log line that is not JSON"
	}
	var record struct {
		Message   string `json:"msg"`
		TraceID   string `json:"trace_id"`
		Component string `json:"component"`
	}
	if err := json.Unmarshal([]byte(line[start:]), &record); err != nil {
		return "a log line that is not JSON"
	}
	if record.TraceID != "" || record.Component == "river" || strings.HasPrefix(record.Message, riverMigration) ||
		slices.Contains(outsideAnyTrace, record.Message) {
		return ""
	}
	return "a log line of a request or a job without its trace identifier"
}

func article(kind string) string {
	if strings.HasPrefix(kind, "a") {
		return "an " + kind
	}
	return "a " + kind
}

// shorten cuts a line of the sample for a report.
func shorten(line string) string {
	const most = 400
	if len(line) > most {
		return line[:most] + "…"
	}
	return line
}
