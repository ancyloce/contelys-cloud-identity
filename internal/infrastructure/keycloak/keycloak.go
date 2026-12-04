// Package keycloak is the only code that talks to Keycloak (design section 02). It signs browsers in as
// the realm's confidential client with PKCE (S256), with the endpoints configured statically and no
// discovery (ADR 0064): the authorization endpoint and the issuer on the authentication hostname, the
// token and keys endpoints on Keycloak's internal address. It keeps none of Keycloak's tokens. It
// verifies Keycloak's back-channel logout tokens, and its Admin client sends Identity's commands
// through the Admin API, each of which can be repeated (Identity ADR 0003).
package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"

	"github.com/ancyloce/contelys-cloud-identity/internal/application/signin"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/principals"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/sessions"
)

// algorithm is the one algorithm that Identity accepts on an ID token, the realm's RS256.
const algorithm = oidc.RS256

// Settings say where Keycloak is and which client Identity is.
type Settings struct {
	// PublicURL is the authentication hostname, and InternalURL Keycloak's internal address.
	PublicURL, InternalURL string
	Realm                  string
	// ClientID is the client identity, ClientSecretFile holds its secret, and RedirectURL is its one
	// callback.
	ClientID, ClientSecretFile, RedirectURL string
	// Client calls Keycloak's internal address, trusting the installation's certificate authority.
	Client *http.Client
}

// Keycloak is the realm's authorization server.
type Keycloak struct {
	oauth      oauth2.Config
	secretFile string
	verifier   *oidc.IDTokenVerifier
	keys       *keySet
	issuer     string
	client     *http.Client
	now        func() time.Time
}

var _ signin.Keycloak = (*Keycloak)(nil)

// New returns the realm of settings. It reads the client's secret for each code exchange, so that an
// instance without it still starts and decides admission, and fetches the realm's keys when it first
// verifies an ID token.
func New(settings Settings) *Keycloak {
	realm := "/realms/" + url.PathEscape(settings.Realm)
	issuer := strings.TrimSuffix(settings.PublicURL, "/") + realm
	internal := strings.TrimSuffix(settings.InternalURL, "/") + realm + "/protocol/openid-connect"
	keys := &keySet{url: internal + "/certs", client: settings.Client}
	return &Keycloak{
		oauth: oauth2.Config{
			ClientID: settings.ClientID,
			Endpoint: oauth2.Endpoint{
				AuthURL:   issuer + "/protocol/openid-connect/auth",
				TokenURL:  internal + "/token",
				AuthStyle: oauth2.AuthStyleInHeader,
			},
			RedirectURL: settings.RedirectURL,
			Scopes:      []string{oidc.ScopeOpenID},
		},
		secretFile: settings.ClientSecretFile,
		verifier:   oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: settings.ClientID, SupportedSigningAlgs: []string{algorithm}}),
		keys:       keys,
		issuer:     issuer,
		client:     settings.Client,
		now:        time.Now,
	}
}

// Issuer is the realm's public issuer, which every subject that Identity links comes from.
func (k *Keycloak) Issuer() string {
	return k.issuer
}

// AuthorizationURL is where a browser signs in for attempt: Keycloak's authorization endpoint with the
// attempt's state, nonce and PKCE challenge.
func (k *Keycloak) AuthorizationURL(attempt sessions.Attempt) string {
	return k.oauth.AuthCodeURL(attempt.State, oauth2.S256ChallengeOption(attempt.Verifier), oidc.Nonce(attempt.Nonce))
}

// Exchange exchanges code at Keycloak's token endpoint with the attempt's verifier, and verifies the
// ID token: its signature against the realm's keys with RS256 alone, its issuer, audience and expiry,
// the attempt's nonce, a verified address and Keycloak's login-session identifier. It returns
// signin.ErrFailed when Keycloak refuses the code or the ID token does not hold, and any other error
// when Keycloak, its keys or the client's secret cannot be reached.
func (k *Keycloak) Exchange(ctx context.Context, code string, attempt sessions.Attempt) (signin.Assertion, error) {
	secret, err := os.ReadFile(k.secretFile)
	if err != nil {
		return signin.Assertion{}, fmt.Errorf("the secret of the client: %w", err)
	}
	config := k.oauth
	config.ClientSecret = strings.TrimRight(string(secret), "\r\n")
	ctx = context.WithValue(ctx, oauth2.HTTPClient, k.client)
	token, err := config.Exchange(ctx, code, oauth2.VerifierOption(attempt.Verifier))
	if err != nil {
		var refused *oauth2.RetrieveError
		if errors.As(err, &refused) && refused.Response != nil && refused.Response.StatusCode < http.StatusInternalServerError {
			return signin.Assertion{}, fmt.Errorf("%w: Keycloak refused the code: %s", signin.ErrFailed, refused.ErrorCode)
		}
		return signin.Assertion{}, fmt.Errorf("the code exchange: %w", err)
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return signin.Assertion{}, fmt.Errorf("%w: Keycloak's answer holds no ID token", signin.ErrFailed)
	}
	var unreachable error
	verified, err := k.verifier.Verify(withKeyFailure(ctx, &unreachable), raw)
	if unreachable != nil {
		return signin.Assertion{}, fmt.Errorf("the realm's keys: %w", unreachable)
	}
	if err != nil {
		return signin.Assertion{}, fmt.Errorf("%w: the ID token: %v", signin.ErrFailed, err)
	}
	if verified.Nonce != attempt.Nonce {
		return signin.Assertion{}, fmt.Errorf("%w: the ID token's nonce is not the attempt's", signin.ErrFailed)
	}
	var claims struct {
		Address      string `json:"email"`
		Verified     bool   `json:"email_verified"`
		Name         string `json:"name"`
		LoginSession string `json:"sid"`
	}
	if err := verified.Claims(&claims); err != nil {
		return signin.Assertion{}, fmt.Errorf("%w: the ID token's claims: %v", signin.ErrFailed, err)
	}
	if claims.Address == "" || !claims.Verified {
		return signin.Assertion{}, fmt.Errorf("%w: the ID token holds no verified address", signin.ErrFailed)
	}
	if claims.LoginSession == "" {
		return signin.Assertion{}, fmt.Errorf("%w: the ID token names no login session", signin.ErrFailed)
	}
	return signin.Assertion{
		Subject:      principals.Subject{Issuer: verified.Issuer, Subject: verified.Subject},
		Address:      claims.Address,
		Name:         claims.Name,
		LoginSession: claims.LoginSession,
	}, nil
}

// backChannelLogout is the event that a logout token of OpenID Connect Back-Channel Logout 1.0
// carries.
const backChannelLogout = "http://schemas.openid.net/event/backchannel-logout"

// clockSkew is the difference between Identity's clock and Keycloak's that a logout token's times may
// show.
const clockSkew = 30 * time.Second

// VerifyLogout verifies a logout token of Keycloak's back-channel logout, as section 2.6 of OpenID
// Connect Back-Channel Logout 1.0 asks: its signature against the realm's keys with RS256 alone, its
// issuer, its audience, the client identity, its time of issue and its expiry, which it must carry as
// an ID token must, its event, and no nonce. It returns the login-session identifier of the token's
// sid, which the client identity requires. It returns signin.ErrInvalidLogoutToken when the token
// does not hold, and any other error when the realm's keys cannot be reached.
func (k *Keycloak) VerifyLogout(ctx context.Context, token string) (string, error) {
	var unreachable error
	payload, err := k.keys.VerifySignature(withKeyFailure(ctx, &unreachable), token)
	if unreachable != nil {
		return "", fmt.Errorf("the realm's keys: %w", unreachable)
	}
	if err != nil {
		return "", fmt.Errorf("%w: %v", signin.ErrInvalidLogoutToken, err)
	}
	var claims struct {
		jwt.Claims
		LoginSession string                     `json:"sid"`
		Events       map[string]json.RawMessage `json:"events"`
		Nonce        *string                    `json:"nonce"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("%w: its claims: %v", signin.ErrInvalidLogoutToken, err)
	}
	expected := jwt.Expected{Issuer: k.issuer, AnyAudience: jwt.Audience{k.oauth.ClientID}, Time: k.now()}
	if err := claims.ValidateWithLeeway(expected, clockSkew); err != nil {
		return "", fmt.Errorf("%w: %v", signin.ErrInvalidLogoutToken, err)
	}
	// ValidateWithLeeway checks the times that a token carries, so their presence is checked here.
	if claims.IssuedAt == nil || claims.Expiry == nil {
		return "", fmt.Errorf("%w: it lacks its time of issue or its expiry", signin.ErrInvalidLogoutToken)
	}
	if _, ok := claims.Events[backChannelLogout]; !ok || claims.Nonce != nil || claims.LoginSession == "" {
		return "", fmt.Errorf("%w: not a logout token for a login session", signin.ErrInvalidLogoutToken)
	}
	return claims.LoginSession, nil
}

// keySet holds the realm's keys, which it fetches from Keycloak's keys endpoint on first use and again
// for a key that it does not hold, and verifies an ID token's signature against them. go-oidc reports
// every failure of a key set alike, so a fetch that fails is also recorded in the request's context,
// where Exchange tells a Keycloak that cannot be reached from a token that does not verify.
type keySet struct {
	url    string
	client *http.Client

	// mu guards the keys, the fetch in flight and the outcome of the last one.
	mu   sync.Mutex
	keys jose.JSONWebKeySet
	// fetching is closed when the fetch in flight ends, and is nil while none runs.
	fetching chan struct{}
	// ended is when the last fetch ended, and failed its error, nil when it succeeded. A token that
	// names a key that the set does not hold fetches them at most once in refetchInterval after the
	// last fetch ended, whether it failed or not, so that tokens of unknown keys, which any caller of
	// the back-channel logout can send, do not make Identity call Keycloak for each, even while
	// Keycloak fails.
	ended  time.Time
	failed error
}

// refetchInterval is the shortest time between two fetches of the realm's keys.
const refetchInterval = time.Second

// VerifySignature verifies raw's signature with RS256 and returns its payload.
func (s *keySet) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	signed, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return nil, err
	}
	if len(signed.Signatures) != 1 {
		return nil, errors.New("the token has more than one signature")
	}
	key, err := s.key(ctx, signed.Signatures[0].Header.KeyID)
	if err != nil {
		return nil, err
	}
	return signed.Verify(key)
}

// key returns the key that kid names, and fetches the keys again when it does not hold that one. One
// fetch at a time runs, detached from the caller that started it and bounded by the client's
// transport, and each caller waits for it no longer than its own context allows. A caller that finds
// no key because the last fetch failed records that failure in its context.
func (s *keySet) key(ctx context.Context, kid string) (*jose.JSONWebKey, error) {
	s.mu.Lock()
	if found := s.keys.Key(kid); len(found) > 0 {
		s.mu.Unlock()
		return &found[0], nil
	}
	fetching := s.fetching
	if fetching == nil {
		if time.Since(s.ended) < refetchInterval {
			failed := s.failed
			s.mu.Unlock()
			return nil, noKey(ctx, kid, failed)
		}
		fetching = make(chan struct{})
		s.fetching = fetching
		go s.refresh(context.WithoutCancel(ctx), fetching)
	}
	s.mu.Unlock()

	select {
	case <-fetching:
	case <-ctx.Done():
		err := fmt.Errorf("the realm's keys: %w", ctx.Err())
		recordKeyFailure(ctx, err)
		return nil, err
	}
	s.mu.Lock()
	found, failed := s.keys.Key(kid), s.failed
	s.mu.Unlock()
	if len(found) > 0 {
		return &found[0], nil
	}
	return nil, noKey(ctx, kid, failed)
}

// refresh fetches the keys, records the outcome and closes done.
func (s *keySet) refresh(ctx context.Context, done chan struct{}) {
	keys, err := s.fetch(ctx)
	s.mu.Lock()
	if err == nil {
		s.keys = keys
	}
	s.ended, s.failed, s.fetching = time.Now(), err, nil
	s.mu.Unlock()
	close(done)
}

// noKey is the error of a token whose key kid the set does not hold. When the last fetch failed, it
// is that failure, which it records in ctx.
func noKey(ctx context.Context, kid string, failed error) error {
	if failed != nil {
		recordKeyFailure(ctx, failed)
		return failed
	}
	return fmt.Errorf("the realm has no key %q", kid)
}

func (s *keySet) fetch(ctx context.Context) (jose.JSONWebKeySet, error) {
	var keys jose.JSONWebKeySet
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return keys, err
	}
	answer, err := s.client.Do(request)
	if err != nil {
		return keys, err
	}
	defer answer.Body.Close()
	if answer.StatusCode != http.StatusOK {
		return keys, fmt.Errorf("the keys endpoint answered %s", answer.Status)
	}
	return keys, json.NewDecoder(answer.Body).Decode(&keys)
}

// keyFailure is the context key under which Exchange receives the failure of a key fetch.
type keyFailure struct{}

func withKeyFailure(ctx context.Context, failure *error) context.Context {
	return context.WithValue(ctx, keyFailure{}, failure)
}

func recordKeyFailure(ctx context.Context, err error) {
	if failure, ok := ctx.Value(keyFailure{}).(*error); ok {
		*failure = err
	}
}
