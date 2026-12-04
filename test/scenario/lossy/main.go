//go:build scenario

// Command lossy stands between Identity and Keycloak in scenario I03 (design section 13). It passes
// every request on to Keycloak and every answer back, except the first creation of an account for each
// address that begins with lost- or with echoed-. Such a creation reaches Keycloak, which creates the
// account. The answer to a lost- address never reaches Identity, whose connection is closed instead,
// as when the network drops the answer. The answer to an echoed- address is 201 with a Location that
// names no account and holds the address and the text of ECHO, as a broken proxy might answer, for the
// scenario of redaction (design section 12). When REFUSE_KEYS is set, it answers every request for the
// realm's keys 503 and logs it, as a Keycloak that fails to give them would. It serves TLS for the
// name in its certificate and trusts the run's certificate authority for Keycloak's.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
)

// lost finds an address of the scenarios in the body of a creation.
var lost = regexp.MustCompile(`"((?:lost|echoed)-[^"]+)"`)

func main() {
	authority, err := os.ReadFile("/certs/ca.crt")
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(authority)
	target, err := url.Parse(os.Getenv("TARGET"))
	if err != nil {
		log.Fatal(err)
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = target.Host
		},
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}},
	}
	var mu sync.Mutex
	seen := map[string]bool{}
	refuseKeys := os.Getenv("REFUSE_KEYS") != ""
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuseKeys && strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/certs") {
			log.Print("refused the realm's keys")
			http.Error(w, "the realm's keys are unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/users") {
			proxy.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		address := ""
		if found := lost.FindStringSubmatch(string(body)); found != nil {
			address = found[1]
		}
		mu.Lock()
		drop := address != "" && !seen[address]
		seen[address] = true
		mu.Unlock()
		if !drop {
			proxy.ServeHTTP(w, r)
			return
		}
		// The creation reaches Keycloak, and its answer is dropped.
		recorder := &discard{header: http.Header{}}
		proxy.ServeHTTP(recorder, r)
		if strings.HasPrefix(address, "echoed-") {
			w.Header().Set("Location", r.URL.Path+"/#"+address+" "+os.Getenv("ECHO"))
			w.WriteHeader(http.StatusCreated)
			return
		}
		log.Printf("dropped Keycloak's answer %d to the creation of %s", recorder.status, address)
		connection, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			_ = connection.Close()
		}
	})
	server := &http.Server{
		Addr:    ":8443",
		Handler: handler,
		// HTTP/1.1 alone, so that a connection can be closed in the middle of an answer.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	log.Print("passing on to ", target)
	log.Fatal(server.ListenAndServeTLS("/certs/proxy.crt", "/certs/proxy.key"))
}

// discard receives an answer that never reaches the client.
type discard struct {
	header http.Header
	status int
}

func (d *discard) Header() http.Header         { return d.header }
func (d *discard) Write(b []byte) (int, error) { return len(b), nil }
func (d *discard) WriteHeader(status int)      { d.status = status }
