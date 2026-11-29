// Package fixture holds what Identity's tests share: a throwaway certificate authority and signing
// keys. Keys exist only in memory and in temporary directories outside the repository, so that no key
// is ever tracked by Git and gitleaks finds none in the project directory (Identity ADR 0009).
package fixture

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"testing"
	"time"
)

// Authority is a throwaway certificate authority, which stands for an installation's (ADR 0039).
type Authority struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
	// PEM is the authority's certificate, which a trust store holds.
	PEM []byte
}

// NewAuthority generates a certificate authority that lives for one day.
func NewAuthority() (*Authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "Throwaway authority of the Identity tests"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Authority{
		certificate: certificate,
		key:         key,
		PEM:         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}, nil
}

// Issue returns a certificate for one name, as every deployable's certificate carries one name
// derived from its slug (ADR 0039), as PEM and as a tls.Certificate. It serves both ends of a
// connection, because Edge presents its certificate as a client to Identity's authentication
// endpoint.
func (a *Authority) Issue(t testing.TB, name string) (certificatePEM, keyPEM []byte, pair tls.Certificate) {
	t.Helper()
	certificatePEM, keyPEM, pair, err := a.IssueCertificate(name)
	if err != nil {
		t.Fatal(err)
	}
	return certificatePEM, keyPEM, pair
}

// IssueCertificate is Issue for code that runs outside a test, such as the environment that a run
// shares.
func (a *Authority) IssueCertificate(name string) (certificatePEM, keyPEM []byte, pair tls.Certificate, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.certificate, &key.PublicKey, a.key)
	if err != nil {
		return nil, nil, tls.Certificate{}, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, tls.Certificate{}, err
	}
	certificatePEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	pair, err = tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		return nil, nil, tls.Certificate{}, err
	}
	return certificatePEM, keyPEM, pair, nil
}

// Pool is a certificate pool that trusts only this authority.
func (a *Authority) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(a.certificate)
	return pool
}

// SigningKey returns a new Ed25519 signing key as PKCS #8 PEM, the form of Identity's two signing
// keys (ADR 0052).
func SigningKey(t testing.TB) []byte {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
}

// ParseSigningKey reads a signing key in PKCS #8 PEM, as SigningKey writes it.
func ParseSigningKey(t testing.TB, privatePEM []byte) ed25519.PrivateKey {
	t.Helper()
	block, _ := pem.Decode(privatePEM)
	if block == nil {
		t.Fatal("no PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ed, ok := key.(ed25519.PrivateKey)
	if !ok {
		t.Fatalf("a %T, not an Ed25519 key", key)
	}
	return ed
}

// PublicKey returns the public half of a signing key in PKCS #8 PEM as PKIX PEM, the form of a key
// that Identity publishes while a key rotates (design section 12).
func PublicKey(t testing.TB, privatePEM []byte) []byte {
	t.Helper()
	public, err := x509.MarshalPKIXPublicKey(ParseSigningKey(t, privatePEM).Public())
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		panic(fmt.Sprintf("serial number: %v", err))
	}
	return n
}
