//go:build scenario

package scenario

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ancyloce/contelys-cloud-libs-service/tokens"

	"github.com/ancyloce/contelys-cloud-identity/test/fixture"
)

// An operator rotates both signing keys in two configuration revisions, each applied to two instances
// in a rolling restart: the first publishes the new keys, and the second signs with them while it still
// publishes the old ones. Throughout, every token of either kind that a running instance issues
// verifies at a recipient that cached the key set before the rotation and at one that reads it afresh
// from each instance, and the last tokens that the old keys signed still verify once every instance
// signs with the new ones, because the old keys stay in the key set (design section 12, ADR 0052).
func TestASigningKeyRotatesInTwoRevisionsWithoutAFailedVerification(t *testing.T) {
	k := startKeycloak(t)
	in := newInputs(t, sharedPostgres.create(t))
	in.write(t, keycloakSecret, []byte(k.identitySecret))
	in.write(t, keycloakAdminSecret, []byte(k.adminSecret))
	edge := newBalancer(t)
	instances := edge.start(t, in, 2)
	browser := instances[0].signIn(t, k)
	r := &rotation{browser: browser, internal: edge.recipient(""), workload: edge.recipient("projects")}
	r.verifyAll(t, instances, "before the rotation")
	oldInternal, oldWorkload := publicHalf(t, in.read(t, internalSigningKey)), publicHalf(t, in.read(t, workloadSigningKey))

	// Revision 1 publishes the new keys beside the old ones, which still sign.
	in.write(t, "secrets/internal-signing-key-2.pem", fixture.SigningKey(t))
	in.write(t, "secrets/workload-signing-key-2.pem", fixture.SigningKey(t))
	newInternal, newWorkload := publicHalf(t, in.read(t, "secrets/internal-signing-key-2.pem")), publicHalf(t, in.read(t, "secrets/workload-signing-key-2.pem"))
	in.write(t, "keys/internal-2.pem", fixture.PublicKey(t, in.read(t, "secrets/internal-signing-key-2.pem")))
	in.write(t, "keys/workload-2.pem", fixture.PublicKey(t, in.read(t, "secrets/workload-signing-key-2.pem")))
	in.write(t, "keys/internal-1.pem", fixture.PublicKey(t, in.read(t, internalSigningKey)))
	in.write(t, "keys/workload-1.pem", fixture.PublicKey(t, in.read(t, workloadSigningKey)))
	in.keys.publishedInternal, in.keys.publishedWorkload = []string{"keys/internal-2.pem"}, []string{"keys/workload-2.pem"}
	in.revision = "1111111111111111111111111111111111111111"
	in.writeConfig(t)
	instances = edge.rollingRestart(t, in, instances, func(running []*identity) { r.verifyAll(t, running, "while revision 1 rolls out") })
	r.expectSigners(t, instances[1], "revision 1", oldInternal, oldWorkload)
	expectPublished(t, instances[1], "revision 1", []ed25519.PublicKey{oldInternal, newInternal}, []ed25519.PublicKey{oldWorkload, newWorkload})

	// Revision 2 signs with the new keys and still publishes the old ones. Before the last instance
	// restarts, it issues the last tokens that the old keys sign.
	in.keys = keyFiles{
		internal: "secrets/internal-signing-key-2.pem", workload: "secrets/workload-signing-key-2.pem",
		publishedInternal: []string{"keys/internal-1.pem"}, publishedWorkload: []string{"keys/workload-1.pem"},
	}
	in.revision = "2222222222222222222222222222222222222222"
	in.writeConfig(t)
	// An operator applies revision 2 long after revision 1. The scenario's restarts can take less than
	// a second each, so it waits until the recipients that cached the key set before the rotation may
	// read it again when they meet the new keys: ADR 0052 bounds how often they read it.
	edge.awaitKeySetRefresh(t)
	var lastInternal, lastWorkload string
	instances = edge.rollingRestart(t, in, instances, func(running []*identity) {
		r.verifyAll(t, running, "while revision 2 rolls out")
		if running[1].applied(t) != in.revision {
			lastInternal = running[1].internalToken(t, browser.cookie)
			lastWorkload = running[1].workloadToken(t, "organization-access", "projects")
		}
	})
	r.expectSigners(t, instances[1], "revision 2", newInternal, newWorkload)
	expectPublished(t, instances[1], "revision 2", []ed25519.PublicKey{oldInternal, newInternal}, []ed25519.PublicKey{oldWorkload, newWorkload})
	if !verifies(lastInternal, oldInternal) || !verifies(lastWorkload, oldWorkload) {
		t.Fatal("the last tokens of revision 1 are not signed with the old keys")
	}
	for _, instance := range instances {
		if _, err := instance.recipient(t).Internal(context.Background(), lastInternal); err != nil {
			t.Errorf("once revision 2 is applied, a recipient refuses the last internal token of the old key: %v", err)
		}
		if _, err := instance.recipientAt(t, "projects").Workload(context.Background(), lastWorkload, "readProject"); err != nil {
			t.Errorf("once revision 2 is applied, a recipient refuses the last workload token of the old key: %v", err)
		}
	}
}

// An operator rotates a deployable's secret in three configuration revisions, applied to two instances
// in rolling restarts: the first adds the digest of the new secret, the second gives the deployable its
// new secret, so that its instances present either while they restart, and the third removes the old
// digest. Throughout, the deployable gets a workload token from each instance with whichever secret it
// presents, and once the third revision is applied the old secret is refused (design section 06, Q14
// of the plan).
func TestADeployablesSecretRotatesInThreeRevisionsWithoutAFailedRequest(t *testing.T) {
	in := newInputs(t, sharedPostgres.create(t))
	edge := newBalancer(t)
	instances := edge.start(t, in, 2)
	old, renewed := in.secrets["notifications"][0], rand.Text()
	issuesWith := func(secrets ...string) func([]*identity) {
		return func(running []*identity) {
			for _, instance := range running {
				for _, secret := range secrets {
					if answer, body := instance.requestWorkloadToken(t, "notifications", secret, "identity"); answer.StatusCode != http.StatusOK {
						t.Errorf("revision %s: a request with the secret %s… answered %d %s, want 200",
							instance.applied(t)[:4], secret[:4], answer.StatusCode, body)
					}
				}
			}
		}
	}
	issuesWith(old)(instances)

	// Revision 1 adds the new digest.
	in.secrets["notifications"] = []string{old, renewed}
	in.revision = "1111111111111111111111111111111111111111"
	in.writeConfig(t)
	instances = edge.rollingRestart(t, in, instances, issuesWith(old))

	// Revision 2 gives the deployable its new secret, and leaves Identity's configuration alone. While the
	// deployable's instances restart one by one, some present the old secret and some the new.
	issuesWith(old, renewed)(instances)

	// Revision 3 removes the old digest.
	in.secrets["notifications"] = []string{renewed}
	in.revision = "3333333333333333333333333333333333333333"
	in.writeConfig(t)
	instances = edge.rollingRestart(t, in, instances, issuesWith(renewed))
	for _, instance := range instances {
		if answer, body := instance.requestWorkloadToken(t, "notifications", old, "identity"); answer.StatusCode != http.StatusUnauthorized || problemCode(body) != "credentials_invalid" {
			t.Errorf("once revision 3 is applied, the old secret got %d %s, want 401 credentials_invalid", answer.StatusCode, body)
		}
	}
}

// rotation is what the key rotation verifies at each step: the tokens of a signed-in browser and of a
// deployable, at recipients that cached the key set before the rotation.
type rotation struct {
	browser            signedIn
	internal, workload *tokens.Verifier
}

// verifyAll has every running instance issue an internal token and a workload token, and verifies each
// at the recipients that cached the key set and at recipients that read it afresh from each instance.
func (r *rotation) verifyAll(t *testing.T, running []*identity, when string) {
	t.Helper()
	for n, issuer := range running {
		internal := issuer.internalToken(t, r.browser.cookie)
		workload := issuer.workloadToken(t, "organization-access", "projects")
		internalRecipients := []*tokens.Verifier{r.internal}
		workloadRecipients := []*tokens.Verifier{r.workload}
		for _, instance := range running {
			internalRecipients = append(internalRecipients, instance.recipient(t))
			workloadRecipients = append(workloadRecipients, instance.recipientAt(t, "projects"))
		}
		for _, recipient := range internalRecipients {
			if _, err := recipient.Internal(context.Background(), internal); err != nil {
				t.Errorf("%s: a recipient refuses the internal token of instance %d, signed with %s: %v", when, n, keyID(t, internal), err)
			}
		}
		for _, recipient := range workloadRecipients {
			if _, err := recipient.Workload(context.Background(), workload, "readProject"); err != nil {
				t.Errorf("%s: a recipient refuses the workload token of instance %d, signed with %s: %v", when, n, keyID(t, workload), err)
			}
		}
	}
}

// expectSigners checks that instance signs internal tokens with the key internal and workload tokens
// with the key workload.
func (r *rotation) expectSigners(t *testing.T, instance *identity, when string, internal, workload ed25519.PublicKey) {
	t.Helper()
	if !verifies(instance.internalToken(t, r.browser.cookie), internal) {
		t.Errorf("%s does not sign internal tokens with the key it should", when)
	}
	if !verifies(instance.workloadToken(t, "organization-access", "projects"), workload) {
		t.Errorf("%s does not sign workload tokens with the key it should", when)
	}
}

// expectPublished checks that the key set of instance holds the keys internal for internal tokens and
// workload for workload tokens, and no other key, by their values x of RFC 8037 and their token_type.
func expectPublished(t *testing.T, instance *identity, when string, internal, workload []ed25519.PublicKey) {
	t.Helper()
	var want []string
	for _, kind := range []struct {
		typ  string
		keys []ed25519.PublicKey
	}{{"internal+jwt", internal}, {"workload+jwt", workload}} {
		for _, key := range kind.keys {
			want = append(want, base64.RawURLEncoding.EncodeToString(key)+" "+kind.typ)
		}
	}
	if published := instance.publishedKeys(t); !slices.Equal(slices.Sorted(slices.Values(published)), slices.Sorted(slices.Values(want))) {
		t.Errorf("the key set of %s holds %v, want %v", when, published, want)
	}
}

// publishedKeys are the public keys of the instance's key set, by their values x of RFC 8037, each
// followed by its token_type.
func (i *identity) publishedKeys(t *testing.T) []string {
	t.Helper()
	answer, body := i.do(t, http.MethodGet, keySetPath, nil, nil)
	var set struct {
		Keys []struct {
			X         string
			TokenType string `json:"token_type"`
		}
	}
	if answer.StatusCode != http.StatusOK || json.Unmarshal(body, &set) != nil {
		t.Fatalf("the key set answered %d %s", answer.StatusCode, body)
	}
	var keys []string
	for _, key := range set.Keys {
		keys = append(keys, key.X+" "+key.TokenType)
	}
	return keys
}

// applied is the configuration revision that the instance applied, as GET /revision reports it.
func (i *identity) applied(t *testing.T) string {
	t.Helper()
	answer, body := i.do(t, http.MethodGet, "/revision", nil, nil)
	var applied struct{ Revision string }
	if answer.StatusCode != http.StatusOK || json.Unmarshal(body, &applied) != nil {
		t.Fatalf("GET /revision answered %d %s", answer.StatusCode, body)
	}
	return applied.Revision
}

// balancer stands for Edge's internal listener in front of Identity's running instances: one address
// that forwards each request to the next running instance in turn, as a recipient reaches the key set.
type balancer struct {
	server *httptest.Server

	mu        sync.Mutex
	instances []string
	next      int
	// lastAnswer is when the balancer last answered a recipient's read of the key set.
	lastAnswer time.Time
}

// newBalancer starts a balancer in front of no instance yet.
func newBalancer(t *testing.T) *balancer {
	t.Helper()
	b := &balancer{}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: trust(identityName)}, Timeout: 10 * time.Second}
	b.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			b.mu.Lock()
			b.lastAnswer = time.Now()
			b.mu.Unlock()
		}()
		b.mu.Lock()
		if len(b.instances) == 0 {
			b.mu.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		base := b.instances[b.next%len(b.instances)]
		b.next++
		b.mu.Unlock()
		answer, err := client.Get(base + r.URL.Path)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer answer.Body.Close()
		w.Header().Set("Content-Type", answer.Header.Get("Content-Type"))
		w.WriteHeader(answer.StatusCode)
		_, _ = io.Copy(w, answer.Body)
	}))
	t.Cleanup(b.server.Close)
	return b
}

// keySetRefreshBound is how long after a recipient's last read of the key set a key that it does not
// know makes it read the set again. Until then it refuses that key (ADR 0052). It is refreshInterval
// in package tokens of the shared service library, which does not export it.
const keySetRefreshBound = time.Second

// awaitKeySetRefresh waits until the recipients that read the key set through the balancer may read
// it again for a key that they do not know: keySetRefreshBound after the balancer last answered them.
func (b *balancer) awaitKeySetRefresh(t *testing.T) {
	t.Helper()
	eventually(t, 10*time.Second, func() (bool, string) {
		b.mu.Lock()
		defer b.mu.Unlock()
		return time.Since(b.lastAnswer) > keySetRefreshBound, "the recipients read the key set too recently to read it again"
	})
}

// route makes the balancer forward to running.
func (b *balancer) route(t *testing.T, running []*identity) {
	t.Helper()
	bases := make([]string, len(running))
	for n, instance := range running {
		bases[n] = instance.url(t, "")
	}
	b.mu.Lock()
	b.instances = bases
	b.mu.Unlock()
}

// start starts n instances that mount in, waits until each is ready, and routes to them.
func (b *balancer) start(t *testing.T, in *inputs, n int) []*identity {
	t.Helper()
	running := make([]*identity, n)
	for i := range running {
		running[i] = startIdentity(t, in)
		running[i].becomesReady(t, fmt.Sprintf("instance %d at the start", i))
	}
	b.route(t, running)
	return running
}

// rollingRestart restarts the instances one at a time on the configuration that in holds now, as a
// rolling restart applies a revision: it routes around the instance that it stops, starts its
// replacement, waits until it is ready and has applied the revision, routes to it, and then calls
// between with the instances that run.
func (b *balancer) rollingRestart(t *testing.T, in *inputs, instances []*identity, between func([]*identity)) []*identity {
	t.Helper()
	running := slices.Clone(instances)
	for n := range running {
		b.route(t, slices.Delete(slices.Clone(running), n, n+1))
		running[n].stop(t)
		running[n] = startIdentity(t, in)
		running[n].becomesReady(t, fmt.Sprintf("instance %d after its restart on revision %s", n, in.revision))
		if applied := running[n].applied(t); applied != in.revision {
			t.Fatalf("instance %d applied revision %s, want %s", n, applied, in.revision)
		}
		b.route(t, running)
		between(running)
	}
	return running
}

// recipient is a deployable that verifies tokens with the shared library against the key set that it
// reaches through the balancer: internal tokens when slug is empty, and else the workload tokens for
// slug.
func (b *balancer) recipient(slug string) *tokens.Verifier {
	return tokens.New(tokens.Options{
		KeySet:     b.server.URL + keySetPath,
		Client:     &http.Client{Timeout: 10 * time.Second},
		Deployable: slug,
	})
}
