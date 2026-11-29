//go:build scenario

package scenario

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/ancyloce/contelys-cloud-libs-service/tokens"

	"github.com/ancyloce/contelys-cloud-identity/test/fixture"
)

// workloadTokensPath is the operation issueWorkloadToken of Identity's contract.
const workloadTokensPath = "/internal/v1/workload-tokens"

// A deployable that presents its slug and its secret gets a workload token for one target, which lives
// five minutes and whose operations are those that the target's access file permits it. The target
// verifies it with the shared library against Identity's key set, and it is signed with the workload
// key, which the key set publishes beside the internal key. A deployable that uses the shared
// library's holder gets its token the same way and presents it (design section 06).
func TestADeployableGetsAWorkloadTokenForOneTarget(t *testing.T) {
	in := newInputs(t, sharedPostgres.create(t))
	instance := startIdentity(t, in)
	instance.becomesReady(t, "before the request")

	requested := time.Now()
	answer, body := instance.requestWorkloadToken(t, "organization-access", in.secrets["organization-access"][0], "projects")
	if answer.StatusCode != http.StatusOK {
		t.Fatalf("the request answered %d %s, want 200", answer.StatusCode, body)
	}
	if answer.Header.Get("Cache-Control") != "no-store" || answer.Header.Get("Content-Type") != "application/json" {
		t.Errorf("the token's answer has Cache-Control %q and Content-Type %q, want no-store and application/json",
			answer.Header.Get("Cache-Control"), answer.Header.Get("Content-Type"))
	}
	var issued struct {
		Token     string
		ExpiresAt time.Time
	}
	if err := json.Unmarshal(body, &issued); err != nil || issued.Token == "" {
		t.Fatalf("the answer %s holds no workload token: %v", body, err)
	}
	if want := requested.Add(5 * time.Minute); issued.ExpiresAt.Before(want.Add(-2*time.Second)) || issued.ExpiresAt.After(want.Add(2*time.Second)) {
		t.Errorf("the token expires at %s, want five minutes after the request, about %s", issued.ExpiresAt, want)
	}

	var header struct{ Typ, Alg string }
	var claims workloadClaims
	decodeToken(t, issued.Token, &header, &claims)
	if header.Typ != "workload+jwt" || header.Alg != "EdDSA" {
		t.Errorf("the token's header is %+v, want typ workload+jwt and alg EdDSA", header)
	}
	if claims.Iss != "urn:contelys:identity" || claims.Sub != "urn:contelys:organization-access" || claims.Aud != "urn:contelys:projects" {
		t.Errorf("the token's iss, sub and aud are %q, %q and %q", claims.Iss, claims.Sub, claims.Aud)
	}
	if claims.Exp != issued.ExpiresAt.Unix() {
		t.Errorf("the token's exp %d is not expiresAt %s", claims.Exp, issued.ExpiresAt)
	}
	if !slices.Equal(slices.Sorted(slices.Values(claims.Operations)), []string{"installMinimumAuthorityVersion", "readProject"}) {
		t.Errorf("the token's operations are %v, want installMinimumAuthorityVersion and readProject", claims.Operations)
	}

	projects := instance.recipientAt(t, "projects")
	for _, operation := range []string{"installMinimumAuthorityVersion", "readProject"} {
		caller, err := projects.Workload(context.Background(), issued.Token, operation)
		if err != nil || caller.Caller != "organization-access" {
			t.Errorf("the target refuses the token for %s: %+v, %v", operation, caller, err)
		}
	}
	if _, err := projects.Workload(context.Background(), issued.Token, "lookUpPrincipals"); !errors.Is(err, tokens.ErrNotPermitted) {
		t.Errorf("the target takes the token for an operation that it does not permit: %v", err)
	}
	if _, err := instance.recipientAt(t, "notifications").Workload(context.Background(), issued.Token, "readProject"); !errors.Is(err, tokens.ErrInvalid) {
		t.Errorf("another deployable takes the token for projects: %v", err)
	}
	for _, altered := range alter(issued.Token) {
		if _, err := projects.Workload(context.Background(), altered, "readProject"); !errors.Is(err, tokens.ErrInvalid) {
			t.Errorf("the target takes an altered token: %v", err)
		}
	}

	if !verifies(issued.Token, publicHalf(t, in.read(t, workloadSigningKey))) {
		t.Error("the workload key does not verify the token")
	}
	if verifies(issued.Token, publicHalf(t, in.read(t, internalSigningKey))) {
		t.Error("the token is signed with the internal key")
	}
	if set := instance.keySet(t); len(set) != 2 || !slices.Contains(set, keyID(t, issued.Token)) {
		t.Errorf("the key set holds %v, want the internal key and the workload key %s", set, keyID(t, issued.Token))
	}

	served := httptest.NewServer(projects.RequireWorkload("readProject", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	t.Cleanup(served.Close)
	holder := instance.holder(t, "sites", in.secrets["sites"][0])
	call, err := (&http.Client{Transport: holder.Transport("projects", nil), Timeout: 10 * time.Second}).Get(served.URL)
	if err != nil {
		t.Fatalf("the holder's call to the target: %v", err)
	}
	call.Body.Close()
	if call.StatusCode != http.StatusNoContent {
		t.Errorf("the target answered the holder's call %d, want 204", call.StatusCode)
	}
}

// I14: a request for a workload token with a wrong secret, an unknown slug or no credentials at all is
// answered 401, and so is one as Identity, whose tokens only its own process mints, even when the
// configuration holds a digest for it. A request for a pair that no access file lists, such as a target
// that a deployable may not call or one that does not exist, is answered 403, and a body outside the
// contract 400. No answer may be cached, and none carries the secret (design section 06).
func TestAWorkloadTokenIsRefusedForAWrongSecretOrAnUnlistedPair(t *testing.T) {
	in := newInputs(t, sharedPostgres.create(t))
	in.secrets["identity"] = []string{rand.Text()}
	in.writeConfig(t)
	instance := startIdentity(t, in)
	instance.becomesReady(t, "before the requests")
	secret := in.secrets["notifications"][0]

	for _, c := range []struct {
		name, slug, secret, target string
		status                     int
		code                       string
	}{
		{"with the secret of another deployable", "notifications", in.secrets["sites"][0], "identity", http.StatusUnauthorized, "credentials_invalid"},
		{"with an unknown slug", "projects", secret, "identity", http.StatusUnauthorized, "credentials_invalid"},
		{"with an empty secret", "notifications", "", "identity", http.StatusUnauthorized, "credentials_invalid"},
		{"as Identity", "identity", in.secrets["identity"][0], "projects", http.StatusUnauthorized, "credentials_invalid"},
		{"for a target that the deployable may not call", "notifications", secret, "projects", http.StatusForbidden, "target_not_permitted"},
		{"for a target that no access file names", "notifications", secret, "billing", http.StatusForbidden, "target_not_permitted"},
		{"for a target that is no slug", "notifications", secret, "Projects/../identity", http.StatusBadRequest, "invalid_request"},
	} {
		answer, body := instance.requestWorkloadToken(t, c.slug, c.secret, c.target)
		expectTokenRefused(t, c.name, answer, body, c.status, c.code, secret)
	}

	if answer, body := instance.requestWorkloadToken(t, "notifications", secret, "identity"); answer.StatusCode != http.StatusOK {
		t.Errorf("the request with the right secret for a listed pair answered %d %s, want 200", answer.StatusCode, body)
	}

	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("notifications:"+secret))
	for _, c := range []struct {
		name   string
		header http.Header
		body   string
		status int
		code   string
	}{
		{"without credentials", http.Header{"Content-Type": {"application/json"}}, `{"target":"identity"}`, http.StatusUnauthorized, "credentials_invalid"},
		{"with a bearer token", http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + secret}}, `{"target":"identity"}`, http.StatusUnauthorized, "credentials_invalid"},
		{"with a body that is not JSON", http.Header{"Content-Type": {"text/plain"}, "Authorization": {basic}}, `target=identity`, http.StatusBadRequest, "invalid_request"},
		{"with a member that the contract does not list", http.Header{"Content-Type": {"application/json"}, "Authorization": {basic}}, `{"target":"identity","operations":["lookUpPrincipals"]}`, http.StatusBadRequest, "invalid_request"},
		{"without a target", http.Header{"Content-Type": {"application/json"}, "Authorization": {basic}}, `{}`, http.StatusBadRequest, "invalid_request"},
		{"with two bodies", http.Header{"Content-Type": {"application/json"}, "Authorization": {basic}}, `{"target":"identity"}{"target":"projects"}`, http.StatusBadRequest, "invalid_request"},
	} {
		answer, body := instance.send(t, http.MethodPost, workloadTokensPath, c.header, []byte(c.body))
		expectTokenRefused(t, c.name, answer, body, c.status, c.code, secret)
		if c.status == http.StatusUnauthorized && !strings.HasPrefix(answer.Header.Get("WWW-Authenticate"), "Basic") {
			t.Errorf("the request %s answered 401 with WWW-Authenticate %q, want Basic", c.name, answer.Header.Get("WWW-Authenticate"))
		}
	}
}

// I09 for workload tokens: a workload token presented as an internal token is refused, at Identity's
// own authenticated route and by any recipient, and an internal token presented as a workload token is
// refused, although Identity signed both (design sections 05 and 06, ADR 0052).
func TestAWorkloadTokenIsNoInternalTokenAndTheReverse(t *testing.T) {
	k, instance := signInEnvironment(t)
	browser := instance.signIn(t, k)
	internal := instance.internalToken(t, browser.cookie)
	workload := instance.workloadToken(t, "organization-access", "identity")

	answer, body := instance.send(t, http.MethodGet, mePath, bearer(workload), nil)
	if answer.StatusCode != http.StatusUnauthorized || problemCode(body) != "token_invalid" {
		t.Errorf("/me with a workload token answered %d %s, want 401 token_invalid", answer.StatusCode, body)
	}
	if _, err := instance.recipient(t).Internal(context.Background(), workload); !errors.Is(err, tokens.ErrInvalid) {
		t.Errorf("a recipient takes a workload token as an internal token: %v", err)
	}
	for _, operation := range []string{"lookUpPrincipals", "readProject"} {
		if _, err := instance.recipientAt(t, "identity").Workload(context.Background(), internal, operation); !errors.Is(err, tokens.ErrInvalid) {
			t.Errorf("a recipient takes an internal token as a workload token for %s: %v", operation, err)
		}
	}
	answer, body = instance.lookUp(t, internal, browser.principal)
	if answer.StatusCode != http.StatusUnauthorized || problemCode(body) != "token_invalid" {
		t.Errorf("a lookup with an internal token answered %d %s, want 401 token_invalid", answer.StatusCode, body)
	}
}

// expectTokenRefused checks that a request for a workload token was refused with status and the
// problem body of code, which may not be cached and does not carry secret.
func expectTokenRefused(t *testing.T, name string, answer *http.Response, body []byte, status int, code, secret string) {
	t.Helper()
	if answer.StatusCode != status || problemCode(body) != code {
		t.Errorf("the request %s answered %d %s, want %d %s", name, answer.StatusCode, body, status, code)
	}
	if answer.Header.Get("Content-Type") != "application/problem+json" || answer.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("the request %s answered with Content-Type %q and Cache-Control %q, want application/problem+json and no-store",
			name, answer.Header.Get("Content-Type"), answer.Header.Get("Cache-Control"))
	}
	if strings.Contains(string(body), secret) {
		t.Errorf("the answer to the request %s carries the secret: %s", name, body)
	}
}

// requestWorkloadToken asks Identity for a workload token for target as the deployable slug with
// secret, as a deployable does through Edge's internal listener.
func (i *identity) requestWorkloadToken(t *testing.T, slug, secret, target string) (*http.Response, []byte) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"target": target})
	if err != nil {
		t.Fatal(err)
	}
	header := http.Header{
		"Content-Type":  {"application/json"},
		"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(slug+":"+secret))},
	}
	return i.send(t, http.MethodPost, workloadTokensPath, header, body)
}

// workloadToken is a workload token for target that the deployable slug requested with its secret.
func (i *identity) workloadToken(t *testing.T, slug, target string) string {
	t.Helper()
	answer, body := i.requestWorkloadToken(t, slug, i.inputs.secrets[slug][0], target)
	var issued struct{ Token string }
	if answer.StatusCode != http.StatusOK || json.Unmarshal(body, &issued) != nil {
		t.Fatalf("the request of %s for a workload token for %s answered %d %s", slug, target, answer.StatusCode, body)
	}
	return issued.Token
}

// recipientAt is the deployable slug, which verifies the workload tokens for it with the shared
// library against Identity's key set.
func (i *identity) recipientAt(t *testing.T, slug string) *tokens.Verifier {
	t.Helper()
	return tokens.New(tokens.Options{
		KeySet:     i.url(t, "/internal/v1/keys"),
		Client:     &http.Client{Transport: &http.Transport{TLSClientConfig: trust(identityName)}, Timeout: 10 * time.Second},
		Deployable: slug,
	})
}

// holder is the shared library's holder of the deployable slug, which requests its workload tokens
// from the instance with secret, read from a file as a deployment gives it.
func (i *identity) holder(t *testing.T, slug, secret string) *tokens.Holder {
	t.Helper()
	file := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(file, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	holder, err := tokens.NewHolder(tokens.HolderOptions{
		WorkloadTokens: i.url(t, workloadTokensPath),
		Client:         &http.Client{Transport: &http.Transport{TLSClientConfig: trust(identityName)}, Timeout: 10 * time.Second},
		Deployable:     slug,
		SecretFile:     file,
	})
	if err != nil {
		t.Fatal(err)
	}
	return holder
}

// workloadClaims are the claims of a workload token that Identity's contract lists, with aud the one
// target.
type workloadClaims struct {
	Iss, Sub, Aud string
	Exp           int64
	Operations    []string
}

// decodeToken decodes a token's header and claims into header and claims, without verifying it.
func decodeToken(t *testing.T, token string, header, claims any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("%q is not a JWS in compact form", token)
	}
	for n, into := range []any{header, claims} {
		decoded, err := base64.RawURLEncoding.DecodeString(parts[n])
		if err != nil {
			t.Fatalf("part %d of the token: %v", n, err)
		}
		if err := json.Unmarshal(decoded, into); err != nil {
			t.Fatalf("part %d of the token, %s: %v", n, decoded, err)
		}
	}
}

// publicHalf is the public half of a signing key in PKCS #8 PEM, as the inputs hold it.
func publicHalf(t *testing.T, privatePEM []byte) ed25519.PublicKey {
	t.Helper()
	return fixture.ParseSigningKey(t, privatePEM).Public().(ed25519.PublicKey)
}

// verifies reports whether key verifies token's signature.
func verifies(token string, key ed25519.PublicKey) bool {
	signed, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		return false
	}
	_, err = signed.Verify(key)
	return err == nil
}
