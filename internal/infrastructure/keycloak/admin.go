package keycloak

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/ancyloce/contelys-cloud-identity/internal/application/registration"
	"github.com/ancyloce/contelys-cloud-identity/internal/application/revocation"
	"github.com/ancyloce/contelys-cloud-identity/internal/application/signin"
)

// The required actions of Keycloak's action email at a registration: the link verifies the address,
// and the person sets a password. Keycloak adds the page for the name through its own required action
// that verifies a profile, because the realm's user profile requires it (design section 03).
var registrationActions = []string{"VERIFY_EMAIL", "UPDATE_PASSWORD"}

// AdminSettings say where Keycloak's Admin API is and which service account calls it.
type AdminSettings struct {
	// InternalURL is Keycloak's internal address, and Realm the application realm.
	InternalURL, Realm string
	// ClientID is the client whose service account calls the Admin API, and ClientSecretFile holds
	// its secret.
	ClientID, ClientSecretFile string
	// Client calls Keycloak's internal address, trusting the installation's certificate authority.
	Client *http.Client
}

// Admin sends Identity's commands to Keycloak's Admin API, as the service account of the realm's
// client identity-admin (design section 09). Every command can be repeated.
type Admin struct {
	settings AdminSettings
	base     string
	tokenURL string
	mu       sync.Mutex
	token    *oauth2.Token
}

var (
	_ signin.Admin          = (*Admin)(nil)
	_ registration.Accounts = (*Admin)(nil)
	_ revocation.Accounts   = (*Admin)(nil)
)

// NewAdmin returns the Admin API of settings. It reads the service account's secret only when it asks
// for a token, so that an instance without it still starts and decides admission.
func NewAdmin(settings AdminSettings) *Admin {
	internal := strings.TrimSuffix(settings.InternalURL, "/")
	realm := url.PathEscape(settings.Realm)
	return &Admin{
		settings: settings,
		base:     internal + "/admin/realms/" + realm,
		tokenURL: internal + "/realms/" + realm + "/protocol/openid-connect/token",
	}
}

// DeleteLoginSession deletes one of Keycloak's login sessions, which also makes Keycloak send its
// back-channel logout for it. A login session that is gone already counts as deleted.
func (a *Admin) DeleteLoginSession(ctx context.Context, loginSession string) error {
	status, _, err := a.call(ctx, http.MethodDelete, "/sessions/"+url.PathEscape(loginSession), nil, nil)
	if err != nil {
		return err
	}
	return expect(status, "delete a login session", http.StatusNoContent, http.StatusNotFound)
}

// CreateAccount creates an enabled account with address as its username and address, unverified.
func (a *Admin) CreateAccount(ctx context.Context, address string) (string, bool, error) {
	status, header, err := a.call(ctx, http.MethodPost, "/users", map[string]any{
		"username": address, "email": address, "enabled": true, "emailVerified": false,
	}, nil)
	switch {
	case err != nil:
		return "", false, err
	case status == http.StatusConflict:
		return "", false, nil
	case status == http.StatusBadRequest:
		return "", false, registration.ErrRefused
	case status != http.StatusCreated:
		return "", false, fmt.Errorf("Keycloak answered the creation of an account with %d", status)
	}
	location, err := url.Parse(header.Get("Location"))
	if err != nil || path.Base(location.Path) == "" || path.Base(location.Path) == "users" {
		return "", false, fmt.Errorf("Keycloak's creation of an account named no account: %q", header.Get("Location"))
	}
	return path.Base(location.Path), true, nil
}

// account is an account as the Admin API represents it.
type account struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	Enabled       bool   `json:"enabled"`
	EmailVerified bool   `json:"emailVerified"`
	// CreatedTimestamp is in milliseconds since the epoch.
	CreatedTimestamp int64 `json:"createdTimestamp"`
}

func (r account) registration() registration.Account {
	return registration.Account{ID: r.ID, Verified: r.EmailVerified, Created: time.UnixMilli(r.CreatedTimestamp)}
}

// FindAccount returns the account whose username is exactly address.
func (a *Admin) FindAccount(ctx context.Context, address string) (registration.Account, bool, error) {
	var found []account
	query := url.Values{"username": {address}, "exact": {"true"}}
	status, _, err := a.call(ctx, http.MethodGet, "/users?"+query.Encode(), nil, &found)
	if err != nil {
		return registration.Account{}, false, err
	}
	if err := expect(status, "find an account", http.StatusOK); err != nil {
		return registration.Account{}, false, err
	}
	for _, f := range found {
		if strings.EqualFold(f.Username, address) {
			return f.registration(), true, nil
		}
	}
	return registration.Account{}, false, nil
}

// HasPassword reports whether the account holds a credential of type password.
func (a *Admin) HasPassword(ctx context.Context, id string) (bool, error) {
	var credentials []struct {
		Type string `json:"type"`
	}
	status, _, err := a.call(ctx, http.MethodGet, "/users/"+url.PathEscape(id)+"/credentials", nil, &credentials)
	if err != nil {
		return false, err
	}
	if err := expect(status, "read an account's credentials", http.StatusOK); err != nil {
		return false, err
	}
	for _, c := range credentials {
		if c.Type == "password" {
			return true, nil
		}
	}
	return false, nil
}

// SendLink asks Keycloak to send its action email for the account, with the link that lives for the
// realm's lifetime of an action token, 12 hours by Keycloak's default.
func (a *Admin) SendLink(ctx context.Context, id string) error {
	status, _, err := a.call(ctx, http.MethodPut, "/users/"+url.PathEscape(id)+"/execute-actions-email", registrationActions, nil)
	if err != nil {
		return err
	}
	return expect(status, "send the action email", http.StatusNoContent)
}

// pageSize is how many accounts one call of the Admin API lists.
const pageSize = 100

// UnverifiedAccounts returns the accounts whose address was never verified and that were created
// before createdBefore, page by page.
func (a *Admin) UnverifiedAccounts(ctx context.Context, createdBefore time.Time) ([]registration.Account, error) {
	var old []registration.Account
	err := a.pages(ctx, url.Values{"emailVerified": {"false"}}, "list the unverified accounts", func(page []account) error {
		for _, p := range page {
			if r := p.registration(); !r.Verified && r.Created.Before(createdBefore) {
				old = append(old, r)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return old, nil
}

// pages calls each with the realm's accounts that filter selects, in their brief representation, page
// by page, until each returns an error or the realm has no more. action names the listing for an
// answer that is not 200.
func (a *Admin) pages(ctx context.Context, filter url.Values, action string, each func([]account) error) error {
	query := url.Values{"briefRepresentation": {"true"}, "max": {fmt.Sprint(pageSize)}}
	for name, values := range filter {
		query[name] = values
	}
	for first := 0; ; first += pageSize {
		var page []account
		query.Set("first", fmt.Sprint(first))
		status, _, err := a.call(ctx, http.MethodGet, "/users?"+query.Encode(), nil, &page)
		if err != nil {
			return err
		}
		if err := expect(status, action, http.StatusOK); err != nil {
			return err
		}
		if err := each(page); err != nil {
			return err
		}
		if len(page) < pageSize {
			return nil
		}
	}
}

// DeleteAccount deletes an account. An account that is gone already counts as deleted.
func (a *Admin) DeleteAccount(ctx context.Context, id string) error {
	status, _, err := a.call(ctx, http.MethodDelete, "/users/"+url.PathEscape(id), nil, nil)
	if err != nil {
		return err
	}
	return expect(status, "delete an account", http.StatusNoContent, http.StatusNotFound)
}

// Account returns whether the account that id names is enabled, and false when there is none.
func (a *Admin) Account(ctx context.Context, id string) (revocation.Account, bool, error) {
	var found account
	status, _, err := a.call(ctx, http.MethodGet, "/users/"+url.PathEscape(id), nil, &found)
	switch {
	case err != nil:
		return revocation.Account{}, false, err
	case status == http.StatusNotFound:
		return revocation.Account{}, false, nil
	}
	if err := expect(status, "read an account", http.StatusOK); err != nil {
		return revocation.Account{}, false, err
	}
	return revocation.Account{ID: found.ID, Enabled: found.Enabled}, true, nil
}

// SetEnabled enables or disables the account. It reads the account's whole representation and writes
// it back with enabled changed, so that the update keeps every attribute of the account.
func (a *Admin) SetEnabled(ctx context.Context, id string, enabled bool) error {
	var representation map[string]any
	status, _, err := a.call(ctx, http.MethodGet, "/users/"+url.PathEscape(id), nil, &representation)
	if err != nil {
		return err
	}
	if err := expect(status, "read an account", http.StatusOK); err != nil {
		return err
	}
	representation["enabled"] = enabled
	status, _, err = a.call(ctx, http.MethodPut, "/users/"+url.PathEscape(id), representation, nil)
	if err != nil {
		return err
	}
	return expect(status, "change whether an account is enabled", http.StatusNoContent)
}

// SignOut signs every login session of the account out, which also makes Keycloak send its
// back-channel logout for each.
func (a *Admin) SignOut(ctx context.Context, id string) error {
	status, _, err := a.call(ctx, http.MethodPost, "/users/"+url.PathEscape(id)+"/logout", nil, nil)
	if err != nil {
		return err
	}
	return expect(status, "sign an account out", http.StatusNoContent)
}

// LoginSessions returns how many login sessions the account has.
func (a *Admin) LoginSessions(ctx context.Context, id string) (int, error) {
	var sessions []json.RawMessage
	status, _, err := a.call(ctx, http.MethodGet, "/users/"+url.PathEscape(id)+"/sessions", nil, &sessions)
	if err != nil {
		return 0, err
	}
	if err := expect(status, "list an account's login sessions", http.StatusOK); err != nil {
		return 0, err
	}
	return len(sessions), nil
}

// Accounts calls each with the realm's accounts, page by page, until each returns an error or the
// realm has no more.
func (a *Admin) Accounts(ctx context.Context, each func([]revocation.Account) error) error {
	return a.pages(ctx, nil, "list the accounts", func(page []account) error {
		accounts := make([]revocation.Account, 0, len(page))
		for _, p := range page {
			accounts = append(accounts, revocation.Account{ID: p.ID, Enabled: p.Enabled})
		}
		return each(accounts)
	})
}

// call sends one request to the Admin API with the service account's token, with body as JSON when
// it is not nil, and decodes a successful answer's body into into when it is not nil. It returns the
// answer's status and headers. An answer 401 drops the token, so that the next call asks for a new one.
func (a *Admin) call(ctx context.Context, method, path string, body, into any) (int, http.Header, error) {
	token, err := a.accessToken(ctx)
	if err != nil {
		return 0, nil, err
	}
	var content io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		content = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, a.base+path, content)
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	answer, err := a.settings.Client.Do(request)
	if err != nil {
		// The cause alone, because the address names an account or a login session.
		var failed *url.Error
		if errors.As(err, &failed) {
			err = failed.Err
		}
		return 0, nil, fmt.Errorf("the Admin API: %w", err)
	}
	defer answer.Body.Close()
	if answer.StatusCode == http.StatusUnauthorized {
		a.dropToken()
	}
	if into != nil && answer.StatusCode == http.StatusOK {
		if err := json.NewDecoder(answer.Body).Decode(into); err != nil {
			return 0, nil, fmt.Errorf("the Admin API's answer: %w", err)
		}
	}
	_, _ = io.Copy(io.Discard, answer.Body)
	return answer.StatusCode, answer.Header, nil
}

// accessToken returns the service account's token, and asks the realm's token endpoint for a new one
// when it holds none that is still valid.
func (a *Admin) accessToken(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token.Valid() {
		return a.token.AccessToken, nil
	}
	secret, err := os.ReadFile(a.settings.ClientSecretFile)
	if err != nil {
		return "", fmt.Errorf("the secret of the Admin API's client: %w", err)
	}
	config := clientcredentials.Config{
		ClientID:     a.settings.ClientID,
		ClientSecret: strings.TrimRight(string(secret), "\r\n"),
		TokenURL:     a.tokenURL,
		AuthStyle:    oauth2.AuthStyleInHeader,
	}
	token, err := config.Token(context.WithValue(ctx, oauth2.HTTPClient, a.settings.Client))
	if err != nil {
		return "", fmt.Errorf("a token of the Admin API's client: %w", err)
	}
	a.token = token
	return token.AccessToken, nil
}

func (a *Admin) dropToken() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.token = nil
}

// expect returns nil when status is one of want, and an error that names what was attempted otherwise.
func expect(status int, attempt string, want ...int) error {
	for _, w := range want {
		if status == w {
			return nil
		}
	}
	return errors.New("Keycloak answered " + fmt.Sprint(status) + " to " + attempt)
}
