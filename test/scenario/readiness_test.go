//go:build scenario

package scenario

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"

	"github.com/ancyloce/contelys-cloud-identity/test/fixture"
)

// An instance with its database and its signing keys reports ready, to a caller that presents no
// client certificate, as Edge's health checks do (design section 12).
func TestAnInstanceWithItsDatabaseAndKeysIsReady(t *testing.T) {
	instance := startIdentity(t, newInputs(t, sharedPostgres.create(t)))

	instance.becomesReady(t, "with its database and keys")
}

// In the VM profile an instance reaches Kafka over TLS, and verifies each broker's certificate against
// the installation's certificate authority, for the broker's name (design section 12). An instance
// whose broker presents a certificate of another authority cannot read its own topic, so it never
// reports ready.
func TestAnInstanceReachesKafkaOverTLSWithTheInstallationsAuthority(t *testing.T) {
	trusted := newInputs(t, sharedPostgres.create(t))
	trusted.kafka = kafkaOverTLS(kafkaTLSPort)
	trusted.writeConfig(t)
	instance := startIdentity(t, trusted)
	instance.becomesReady(t, "with a broker that the installation's authority certified")
	eventually(t, 30*time.Second, func() (bool, string) {
		status, r := instance.readiness(t)
		for _, check := range r.Checks {
			if check.Name == "relay" {
				return check.OK, "the relay cannot publish over TLS: " + describe(status, r)
			}
		}
		return false, "no check of the relay: " + describe(status, r)
	})

	// An instance that has just started is not ready before its first reading either, so the foreign
	// half waits for the reading that the broker's certificate refused.
	foreign := newInputs(t, sharedPostgres.create(t))
	foreign.kafka = kafkaOverTLS(kafkaForeignPort)
	foreign.writeConfig(t)
	refused := startIdentity(t, foreign)
	eventually(t, 60*time.Second, func() (bool, string) {
		logged := output(refused.container)
		return strings.Contains(logged, "Identity's own topic could not be read") &&
				strings.Contains(logged, "certificate signed by unknown authority"),
			"no reading refused for the broker's certificate: " + lastLines(refused.container, 5)
	})
	refused.becomesNotReady(t, "with a broker that another authority certified", "own-topic")
}

// Without its database an instance still starts and reports not ready, because it cannot decide
// admission. It applies its migrations once the database answers and becomes ready, and it reports
// not ready again while the database cannot be read (design section 12).
func TestAnInstanceWithoutItsDatabaseIsNotReady(t *testing.T) {
	const alias = "postgres-of-its-own"
	instance := startIdentity(t, newInputs(t, databaseURL(alias, "identity_late")))

	// Without its database it cannot read its own topic either, which it does after its migrations.
	instance.becomesNotReady(t, "before the database exists", "database", "own-topic")

	ctx := context.Background()
	own, err := startPostgres(ctx, alias)
	if err != nil {
		t.Fatal(err)
	}
	testcontainers.CleanupContainer(t, own.container)
	if err := own.exec(ctx, "CREATE DATABASE identity_late OWNER identity"); err != nil {
		t.Fatal(err)
	}
	if err := own.seedPositions(ctx, "identity_late"); err != nil {
		t.Fatal(err)
	}
	instance.becomesReady(t, "once the database answers")

	if err := own.container.Stop(ctx, nil); err != nil {
		t.Fatal(err)
	}
	instance.becomesNotReady(t, "while the database is stopped", "database")

	if err := own.container.Start(ctx); err != nil {
		t.Fatal(err)
	}
	instance.becomesReady(t, "once the database answers again")
}

// Without its two signing keys an instance cannot issue an internal token, so it reports not ready.
// A file that holds no Ed25519 key counts as no key, and so does one key for both kinds, as a signing
// key or as a published one, because each kind has keys of its own (ADR 0052). Once both keys are in
// place, the instance is ready without a restart (design section 12).
func TestAnInstanceWithoutItsSigningKeysIsNotReady(t *testing.T) {
	in := newInputs(t, sharedPostgres.create(t))
	const published = "keys/published-internal.pem"
	in.write(t, published, fixture.PublicKey(t, fixture.SigningKey(t)))
	in.keys.publishedInternal = []string{published}
	in.writeConfig(t)
	in.remove(t, internalSigningKey)
	in.remove(t, workloadSigningKey)
	instance := startIdentity(t, in)

	instance.becomesNotReady(t, "without the key files", "signing-keys")

	_, notEd25519, _ := ca.Issue(t, "not-a-signing-key")
	in.write(t, internalSigningKey, notEd25519)
	in.write(t, workloadSigningKey, fixture.SigningKey(t))
	instance.becomesNotReady(t, "with an internal signing key that is not Ed25519", "signing-keys")

	in.write(t, internalSigningKey, in.read(t, workloadSigningKey))
	instance.becomesNotReady(t, "with one key for both kinds", "signing-keys")

	in.write(t, internalSigningKey, fixture.SigningKey(t))
	in.write(t, published, fixture.PublicKey(t, in.read(t, workloadSigningKey)))
	instance.becomesNotReady(t, "with the workload key published as an internal key", "signing-keys")

	in.write(t, published, fixture.PublicKey(t, fixture.SigningKey(t)))
	instance.becomesReady(t, "with both keys")
}

// Only sign-in needs the secret of the client identity, so an instance without it still starts and is
// ready, because it can decide admission (design section 12).
func TestAnInstanceWithoutKeycloaksSecretIsReady(t *testing.T) {
	in := newInputs(t, sharedPostgres.create(t))
	in.remove(t, keycloakSecret)
	instance := startIdentity(t, in)

	instance.becomesReady(t, "without the secret of the client identity")
}
