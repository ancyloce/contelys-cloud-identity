//go:build scenario

// Command lossy stands between Identity and Keycloak in scenario I03 (design section 13). It passes
// every request on to Keycloak and every answer back, except the first creation of an account for each
// address that begins with lost-: that creation reaches Keycloak, which creates the account, but its
// answer never reaches Identity, whose connection is closed instead, as when the network drops the
// answer. It serves TLS for the name in its certificate and trusts the run's certificate authority
// for Keycloak's.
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

// lost finds an address of the scenario in the body of a creation.
var lost = regexp.MustCompile(`"lost-[^"]+"`)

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
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		address := lost.FindString(string(body))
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
