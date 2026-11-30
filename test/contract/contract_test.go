//go:build contract

package contract

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The check refuses an answer that Identity's contract does not give its operation, and a call that
// the shared operation does not take (ticket T21): a status that the operation does not have, a body
// that lacks a required member, a path outside the operation's form, a body that the operation does
// not take and a call without a workload token. It accepts the answer and the call that the contracts
// describe, and checks nothing for a path outside Identity's contract. The contracts are those in
// contracts/.
func TestTheCheckRefusesWhatTheContractsDoNotAllow(t *testing.T) {
	version, err := Load("the contracts as they are in contracts/", os.DirFS(filepath.Join(parent, "contracts")))
	if err != nil {
		t.Fatal(err)
	}
	keys := httptest.NewRequest(http.MethodGet, "https://identity:8443/internal/v1/keys", nil)
	json := http.Header{"Content-Type": {"application/json"}}
	for _, c := range []struct {
		name      string
		request   *http.Request
		status    int
		header    http.Header
		body      string
		operation string
		allowed   bool
	}{
		{"the key set", keys, http.StatusOK, json, `{"keys":[]}`, "getKeys", true},
		{"a key set without its keys", keys, http.StatusOK, json, `{}`, "getKeys", false},
		{"a status that the operation does not have", keys, http.StatusTeapot, json, `{}`, "getKeys", false},
		{"a path outside the contract", httptest.NewRequest(http.MethodGet, "https://identity:8443/readyz", nil), http.StatusOK, json, `{}`, "", true},
	} {
		operation, err := version.CheckAnswer(c.request, c.status, c.header, []byte(c.body))
		if operation != c.operation || (err == nil) != c.allowed {
			t.Errorf("%s: checked as %q with %v, want %q and allowed %t", c.name, operation, err, c.operation, c.allowed)
		}
	}

	const path = "https://edge:9444/internal/v1/minimum-authority-versions/"
	for _, c := range []struct {
		name, target, body, authorization string
		allowed                           bool
	}{
		{"an installation for a principal", path + "principal/0F3C", `{"minimumAuthorityVersion":3}`, "Bearer a.b.c", true},
		{"an unknown kind", path + "group/0F3C", `{"minimumAuthorityVersion":3}`, "Bearer a.b.c", false},
		{"a minimum of 0", path + "principal/0F3C", `{"minimumAuthorityVersion":0}`, "Bearer a.b.c", false},
		{"a member that the operation does not take", path + "principal/0F3C", `{"minimumAuthorityVersion":3,"reason":"x"}`, "Bearer a.b.c", false},
		{"no workload token", path + "principal/0F3C", `{"minimumAuthorityVersion":3}`, "", false},
		{"another path", "https://edge:9444/internal/v1/else", `{}`, "Bearer a.b.c", false},
	} {
		request := httptest.NewRequest(http.MethodPut, c.target, strings.NewReader(c.body))
		request.Header.Set("Content-Type", "application/json")
		if c.authorization != "" {
			request.Header.Set("Authorization", c.authorization)
		}
		if err := version.CheckCall(request); (err == nil) != c.allowed {
			t.Errorf("%s: checked with %v, want allowed %t", c.name, err, c.allowed)
		}
	}
}

// The baseline of the latest product version is the version of the contracts that the product
// version's manifest names (ADR 0057), with or without the v of its tag, and none while the manifest
// names none. The parent repository has no product version yet, so the manifests here are written out,
// beside the one of the checkout.
func TestAVersionManifestNamesTheContractsOfItsProductVersion(t *testing.T) {
	for manifest, want := range map[string]string{
		"productVersion: 2027.3.0\ncontracts: v0.2.0\ndeployables: {}\n": "v0.2.0",
		"productVersion: 2027.3.0\ncontracts: 0.2.0\ndeployables: {}\n":  "v0.2.0",
		"productVersion: 0.0.0\ncontracts: null\ndeployables: {}\n":      "",
	} {
		if got, err := contractsOf([]byte(manifest)); err != nil || got != want {
			t.Errorf("the manifest %q names %q with %v, want %q", manifest, got, err, want)
		}
	}
	current, err := os.ReadFile(filepath.Join(parent, "version-manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := contractsOf(current); err != nil {
		t.Errorf("the version manifest of the checkout: %v", err)
	}
}
