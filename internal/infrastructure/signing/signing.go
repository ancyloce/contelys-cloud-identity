// Package signing holds Identity's two signing keys, one for internal tokens and one for workload
// tokens, each an Ed25519 key that reaches Identity as a file (ADR 0020, ADR 0052), signs tokens with
// them as JSON Web Tokens, and publishes their keys with the further public keys of a rotation.
package signing

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"slices"
	"sync/atomic"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/ancyloce/contelys-cloud-identity/internal/application/tokens"
)

// The issuer of every token and the audience of every internal token, fixed in Identity's contract
// (design sections 05 and 06), the types that tell the two kinds apart, and the prefix of a
// deployable's slug in a workload token's sub and aud.
const (
	issuer           = "urn:contelys:identity"
	internalAudience = "urn:contelys:domain-services"
	internalType     = "internal+jwt"
	workloadType     = "workload+jwt"
	deployableURN    = "urn:contelys:"
)

// KeyFiles names the keys of one kind of token: the private key that signs, in PKCS #8 PEM, and the
// public keys, in PKIX PEM, that the key set publishes beside it while a key rotates. The first
// revision of a rotation publishes the new key, and the second signs with it and publishes the old
// one, which a later revision removes once the tokens that it signed have expired (design section 12).
type KeyFiles struct {
	Signing   string
	Published []string
}

// Files names the key files of both kinds, each of which has keys of its own (ADR 0052).
type Files struct {
	Internal, Workload KeyFiles
}

// Keys are the signing keys and the published keys, loaded from their files on first use.
type Keys struct {
	files   Files
	current atomic.Pointer[loaded]
}

// loaded is the keys as loaded: the signer of each kind, and the key set.
type loaded struct {
	internalSigner, workloadSigner jose.Signer
	published                      []tokens.PublicKey
}

var _ tokens.Signer = (*Keys)(nil)

// NewKeys returns the keys in files, which are loaded by the first use that finds them all.
func NewKeys(files Files) *Keys {
	return &Keys{files: files}
}

// Check is the readiness signal of the signing keys: they and the published keys are loaded. Until
// they are, each call reads the files again, so that keys that arrive after the start make the instance
// ready without a restart.
func (k *Keys) Check(context.Context) error {
	_, err := k.load()
	return err
}

// SignInternal signs an internal token, with typ internal+jwt and the kid of the internal key.
func (k *Keys) SignInternal(token tokens.Internal) (string, error) {
	keys, err := k.load()
	if err != nil {
		return "", err
	}
	standard := jwt.Claims{
		Issuer:   issuer,
		Audience: jwt.Audience{internalAudience},
		Subject:  token.Principal,
		ID:       token.RequestID,
		IssuedAt: jwt.NewNumericDate(token.IssuedAt),
		Expiry:   jwt.NewNumericDate(token.Expiry),
	}
	private := struct {
		Session          string `json:"sid"`
		AuthorityVersion int64  `json:"authority_version"`
	}{token.Session, token.AuthorityVersion}
	return jwt.Signed(keys.internalSigner).Claims(standard).Claims(private).Serialize()
}

// SignWorkload signs a workload token, with typ workload+jwt and the kid of the workload key.
func (k *Keys) SignWorkload(token tokens.Workload) (string, error) {
	keys, err := k.load()
	if err != nil {
		return "", err
	}
	standard := jwt.Claims{
		Issuer:   issuer,
		Subject:  deployableURN + token.Caller,
		Audience: jwt.Audience{deployableURN + token.Target},
		IssuedAt: jwt.NewNumericDate(token.IssuedAt),
		Expiry:   jwt.NewNumericDate(token.Expiry),
	}
	private := struct {
		Operations []string `json:"operations"`
	}{token.Operations}
	return jwt.Signed(keys.workloadSigner).Claims(standard).Claims(private).Serialize()
}

// PublicKeys are the keys of the key set: the key that verifies internal tokens and the key that
// verifies workload tokens, with the published keys of each kind, each key once.
func (k *Keys) PublicKeys() ([]tokens.PublicKey, error) {
	keys, err := k.load()
	if err != nil {
		return nil, err
	}
	return keys.published, nil
}

// load returns the loaded keys, and loads them when they are not loaded yet.
func (k *Keys) load() (*loaded, error) {
	if keys := k.current.Load(); keys != nil {
		return keys, nil
	}
	keys := &loaded{}
	if _, err := keys.add(k.files.Internal, internalType, &keys.internalSigner); err != nil {
		return nil, fmt.Errorf("the internal keys: %w", err)
	}
	if _, err := keys.add(k.files.Workload, workloadType, &keys.workloadSigner); err != nil {
		return nil, fmt.Errorf("the workload keys: %w", err)
	}
	k.current.CompareAndSwap(nil, keys)
	return k.current.Load(), nil
}

// add reads the keys of one kind from files, publishes them, and sets signer to sign tokens of the
// type typ with the signing key, whose ID it returns.
func (l *loaded) add(files KeyFiles, typ jose.ContentType, signer *jose.Signer) (string, error) {
	private, err := readPrivate(files.Signing)
	if err != nil {
		return "", fmt.Errorf("the signing key: %w", err)
	}
	id, err := l.publish(private.Public().(ed25519.PublicKey), string(typ))
	if err != nil {
		return "", err
	}
	if *signer, err = jose.NewSigner(
		jose.SigningKey{Algorithm: jose.EdDSA, Key: jose.JSONWebKey{Key: private, KeyID: id}},
		(&jose.SignerOptions{}).WithType(typ)); err != nil {
		return "", err
	}
	for _, file := range files.Published {
		public, err := readPublic(file)
		if err != nil {
			return "", fmt.Errorf("a published key: %w", err)
		}
		if _, err := l.publish(public, string(typ)); err != nil {
			return "", err
		}
	}
	return id, nil
}

// publish adds key to the key set for tokens of the type typ, unless it is there already, and returns
// its ID. Each kind has keys of its own, so that a token of one kind cannot pass as the other, and a
// recipient accepts a key for the kind that the key set names alone (ADR 0052): a key that the set
// holds for the other type is refused.
func (l *loaded) publish(key ed25519.PublicKey, typ string) (string, error) {
	id, err := keyID(key)
	if err != nil {
		return "", err
	}
	switch index := slices.IndexFunc(l.published, func(k tokens.PublicKey) bool { return k.ID == id }); {
	case index < 0:
		l.published = append(l.published, tokens.PublicKey{ID: id, Key: key, TokenType: typ})
	case l.published[index].TokenType != typ:
		return "", fmt.Errorf("the key %s is a key of both kinds of token", id)
	}
	return id, nil
}

// keyID names a public key by its thumbprint of RFC 7638, so that the same key keeps its ID on every
// instance without a setting.
func keyID(public ed25519.PublicKey) (string, error) {
	thumbprint, err := (&jose.JSONWebKey{Key: public}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(thumbprint), nil
}

// readPrivate reads an Ed25519 private key in PKCS #8 PEM.
func readPrivate(path string) (ed25519.PrivateKey, error) {
	der, err := readPEM(path, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	ed, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("a %T, not an Ed25519 key", key)
	}
	return ed, nil
}

// readPublic reads an Ed25519 public key in PKIX PEM.
func readPublic(path string) (ed25519.PublicKey, error) {
	der, err := readPEM(path, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	ed, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("a %T, not an Ed25519 key", key)
	}
	return ed, nil
}

// readPEM reads the first PEM block of the file at path, which must be of the type kind.
func readPEM(path, kind string) ([]byte, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(content)
	if block == nil || block.Type != kind {
		return nil, fmt.Errorf("no %s in PEM", kind)
	}
	return block.Bytes, nil
}
