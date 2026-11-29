package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"

	openapi_types "github.com/oapi-codegen/runtime/types"

	libtokens "github.com/ancyloce/contelys-cloud-libs-service/tokens"

	"github.com/ancyloce/contelys-cloud-identity/internal/application/admission"
	"github.com/ancyloce/contelys-cloud-identity/internal/application/principals"
	"github.com/ancyloce/contelys-cloud-identity/internal/application/registration"
	"github.com/ancyloce/contelys-cloud-identity/internal/application/signin"
	"github.com/ancyloce/contelys-cloud-identity/internal/application/tokens"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/registrations"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/sessions"
	"github.com/ancyloce/contelys-cloud-identity/internal/interfaces/httpapi/gen"
)

// UseCases are what the operations of the contract call.
type UseCases struct {
	SignIn       signin.Service
	Admission    admission.Service
	Registration registration.Service
	Principals   principals.Service
	KeySet       tokens.KeySet
	// Logger records why an operation could not be completed, which its answer never says.
	Logger *slog.Logger
}

// limitKeyHeader is the header of an admitted answer that carries the limit key (design section 05).
const limitKeyHeader = "X-Contelys-Limit-Key"

// The cookies of a browser at Identity (design section 04).
const (
	signInCookie  = "__Host-sign-in"
	sessionCookie = "__Host-session"
)

// cookie is a cookie of the prefix __Host-, which binds it to the application origin: Secure, Path=/
// and no Domain, and HttpOnly besides. A maxAge of 0 makes it last for the browser's session, and a
// negative one clears it.
func cookie(name, value string, maxAge int, sameSite http.SameSite) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: sameSite}
}

// operations serves the operations of Identity's contract. An operation that its ticket has not
// built yet answers 503 unavailable, which every operation of the contract may answer, with
// Cache-Control no-store, which those of registration and sign-in require.
type operations struct {
	UseCases
}

var _ gen.ServerInterface = operations{}

// registrationLimit is the largest body that a registration request may have.
const registrationLimit = 4 << 10

// Register accepts an address and answers 202 with no body, whatever the address, so that nobody
// learns from the answer whether it has an account (design section 03). Only a body that is not one
// address is answered 400 invalid_request, which says nothing about any account.
func (o operations) Register(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	address, ok := registrationBody(w, r)
	if !ok {
		writeProblem(w, r, http.StatusBadRequest, gen.IdentityErrorCodeInvalidRequest, invalidRequestTitle)
		return
	}
	switch err := o.Registration.Register(r.Context(), address); {
	case errors.Is(err, registrations.ErrInvalidAddress):
		writeProblem(w, r, http.StatusBadRequest, gen.IdentityErrorCodeInvalidRequest, invalidRequestTitle)
	case err != nil:
		o.failed(w, r, "register", err)
	default:
		w.WriteHeader(http.StatusAccepted)
	}
}

// registrationBody reads the body of a registration request, a JSON object with the one member
// address and nothing else, and returns the address.
func registrationBody(w http.ResponseWriter, r *http.Request) (string, bool) {
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/json" {
		return "", false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, registrationLimit))
	decoder.DisallowUnknownFields()
	var body struct {
		Address *string `json:"address"`
	}
	if err := decoder.Decode(&body); err != nil || body.Address == nil {
		return "", false
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return "", false
	}
	return *body.Address, true
}

// StartSignIn records an attempt, binds it to the browser with the cookie __Host-sign-in, which is
// SameSite=Lax because the callback arrives through a redirect from Keycloak's host, and redirects the
// browser to Keycloak.
func (o operations) StartSignIn(w http.ResponseWriter, r *http.Request, params gen.StartSignInParams) {
	w.Header().Set("Cache-Control", "no-store")
	started, err := o.SignIn.Start(r.Context(), optional(params.ReturnTo))
	switch {
	case errors.Is(err, sessions.ErrInvalidReturnPath):
		writeProblem(w, r, http.StatusBadRequest, gen.IdentityErrorCodeInvalidReturnPath, invalidReturnPathTitle)
	case err != nil:
		o.failed(w, r, "startSignIn", err)
	default:
		http.SetCookie(w, cookie(signInCookie, started.Cookie, int(sessions.AttemptLifetime.Seconds()), http.SameSiteLaxMode))
		w.Header().Set("Location", started.Location)
		w.WriteHeader(http.StatusFound)
	}
}

// CompleteSignIn completes the attempt of the browser's cookie with Keycloak's code, clears the
// attempt's cookie, sets the session cookie, which is SameSite=Strict, and returns the browser to the
// attempt's path. A callback that fails leaves the browser's cookie alone, so that a forged callback
// cannot end a sign-in that the browser has under way.
func (o operations) CompleteSignIn(w http.ResponseWriter, r *http.Request, params gen.CompleteSignInParams) {
	w.Header().Set("Cache-Control", "no-store")
	completed, err := o.SignIn.Complete(r.Context(), signin.Callback{
		Cookie: optional(params.UnderscoreUnderscoreHostSignIn),
		State:  optional(params.State),
		Code:   optional(params.Code),
		Error:  optional(params.Error),
	})
	switch {
	case errors.Is(err, signin.ErrFailed):
		o.Logger.InfoContext(r.Context(), "a sign-in failed", "error", err)
		writeProblem(w, r, http.StatusBadRequest, gen.IdentityErrorCodeSignInFailed, signInFailedTitle)
	case errors.Is(err, signin.ErrNotActive):
		writeProblem(w, r, http.StatusForbidden, gen.IdentityErrorCodePrincipalNotActive, notActiveTitle)
	case err != nil:
		o.failed(w, r, "completeSignIn", err)
	default:
		http.SetCookie(w, cookie(signInCookie, "", -1, http.SameSiteLaxMode))
		http.SetCookie(w, cookie(sessionCookie, completed.Cookie, 0, http.SameSiteStrictMode))
		w.Header().Set("Location", completed.ReturnPath)
		w.WriteHeader(http.StatusFound)
	}
}

// SignOut ends the session that the sid of the internal token names, clears the session cookie and
// answers 204 (design section 04). Edge forwards no cookie on this authenticated route, so the token,
// which the router verified, names the session.
func (o operations) SignOut(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	caller, _ := libtokens.InternalFrom(r.Context())
	if err := o.SignIn.SignOut(r.Context(), caller.Session); err != nil {
		o.failed(w, r, "signOut", err)
		return
	}
	http.SetCookie(w, cookie(sessionCookie, "", -1, http.SameSiteStrictMode))
	w.WriteHeader(http.StatusNoContent)
}

// GetMe answers the identifier, the name and the address of the principal that the internal token,
// which the router verified, names. A principal that is unknown or not active is answered like an
// invalid token.
func (o operations) GetMe(w http.ResponseWriter, r *http.Request) {
	caller, _ := libtokens.InternalFrom(r.Context())
	principal, err := o.Principals.Me(r.Context(), caller.Principal)
	switch {
	case errors.Is(err, principals.ErrUnknown):
		writeProblem(w, r, http.StatusUnauthorized, gen.IdentityErrorCodeTokenInvalid, tokenInvalidTitle)
	case err != nil:
		o.failed(w, r, "getMe", err)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(gen.Me{Id: principal.ID, Name: principal.Name, Address: openapi_types.Email(principal.Address)})
	}
}

// Authenticate decides admission for Edge (design section 05). An admitted request gets the internal
// token and the limit key, and no body and no cookie. A request that breaks the cross-site rule or
// whose principal is not active gets 403, and a request without a live session 401 with
// WWW-Authenticate: Session. A call whose forwarded headers are outside the form that Edge always
// sends is Edge's defect, and gets 503 like any call that Identity cannot decide.
func (o operations) Authenticate(w http.ResponseWriter, r *http.Request, params gen.AuthenticateParams) {
	if !edgeForm(params) {
		o.failed(w, r, "authenticate", errors.New("a forwarded header is outside the form that Edge sends"))
		return
	}
	admitted, err := o.Admission.Admit(r.Context(), admission.Request{
		Cookie:    optional(params.UnderscoreUnderscoreHostSession),
		Origin:    params.Origin,
		Method:    params.XForwardedMethod,
		RequestID: params.XRequestId,
	})
	switch {
	case errors.Is(err, admission.ErrCrossSite):
		writeProblem(w, r, http.StatusForbidden, gen.IdentityErrorCodeCrossSiteRequest, crossSiteTitle)
	case errors.Is(err, admission.ErrNoSession):
		w.Header().Set("WWW-Authenticate", "Session")
		writeProblem(w, r, http.StatusUnauthorized, gen.IdentityErrorCodeSessionRequired, sessionRequiredTitle)
	case errors.Is(err, admission.ErrNotActive):
		writeProblem(w, r, http.StatusForbidden, gen.IdentityErrorCodePrincipalNotActive, notActiveTitle)
	case err != nil:
		o.failed(w, r, "authenticate", err)
	default:
		w.Header().Set("Authorization", "Bearer "+admitted.Token)
		w.Header().Set(limitKeyHeader, admitted.LimitKey)
		w.WriteHeader(http.StatusOK)
	}
}

// The longest values of the headers that Edge always sends, as Identity's contract gives them.
const (
	forwardedMethodMax = 16
	forwardedHostMax   = 253
	requestIDMax       = 128
)

// edgeForm reports whether the headers that Edge always sends have the form that the contract gives
// them: an https scheme, and a method, a host and a request ID within their lengths. The generated
// stubs check only that they are present.
func edgeForm(params gen.AuthenticateParams) bool {
	return params.XForwardedProto == gen.Https && len(params.XForwardedMethod) <= forwardedMethodMax &&
		len(params.XForwardedHost) <= forwardedHostMax && len(params.XRequestId) <= requestIDMax
}

// GetKeys publishes the keys that verify Identity's tokens, as Ed25519 keys of RFC 8037.
func (o operations) GetKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := o.KeySet.Keys()
	if err != nil {
		o.failed(w, r, "getKeys", err)
		return
	}
	set := gen.JsonWebKeySet{Keys: []gen.Ed25519Key{}}
	for _, key := range keys {
		set.Keys = append(set.Keys, gen.Ed25519Key{
			Kty: gen.OKP, Crv: gen.Ed25519, Alg: gen.EdDSA, Use: gen.Sig,
			Kid: key.ID, X: base64.RawURLEncoding.EncodeToString(key.Key),
		})
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(set)
}

func (operations) IssueWorkloadToken(w http.ResponseWriter, r *http.Request) { unavailable(w, r) }

func (operations) LookUpPrincipals(w http.ResponseWriter, r *http.Request) { unavailable(w, r) }

// logoutTokenLimit is the longest logout token that the contract accepts, and logoutBodyLimit the
// largest body of a back-channel logout.
const (
	logoutTokenLimit = 8192
	logoutBodyLimit  = 16 << 10
)

// ReceiveBackChannelLogout ends the sessions of the login session that Keycloak's logout token names
// (design section 04), and answers 200. A token that does not verify is answered 400
// invalid_logout_token.
func (o operations) ReceiveBackChannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, logoutBodyLimit)
	token := ""
	if err := r.ParseForm(); err == nil {
		token = r.PostForm.Get("logout_token")
	}
	if token == "" || len(token) > logoutTokenLimit {
		writeProblem(w, r, http.StatusBadRequest, gen.IdentityErrorCodeInvalidLogoutToken, invalidLogoutTokenTitle)
		return
	}
	ended, err := o.SignIn.BackChannelLogout(r.Context(), token)
	switch {
	case errors.Is(err, signin.ErrInvalidLogoutToken):
		o.Logger.InfoContext(r.Context(), "a logout token was refused", "error", err)
		writeProblem(w, r, http.StatusBadRequest, gen.IdentityErrorCodeInvalidLogoutToken, invalidLogoutTokenTitle)
	case err != nil:
		o.failed(w, r, "receiveBackChannelLogout", err)
	default:
		o.Logger.InfoContext(r.Context(), "a back-channel logout was received", "sessions_ended", ended)
		w.WriteHeader(http.StatusOK)
	}
}

// optional is the value of an optional parameter, or "" without one.
func optional(parameter *string) string {
	if parameter == nil {
		return ""
	}
	return *parameter
}

// failed answers 503 for an operation that could not be completed, and records why.
func (o operations) failed(w http.ResponseWriter, r *http.Request, operation string, err error) {
	o.Logger.WarnContext(r.Context(), "an operation could not be completed", "operation", operation, "error", err)
	unavailable(w, r)
}

func unavailable(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeProblem(w, r, http.StatusServiceUnavailable, gen.IdentityErrorCodeUnavailable, unavailableTitle)
}

// invalidParameter answers a request whose parameters do not match the contract. On the
// authentication endpoint it answers 503: a call that lacks or misforms a header that Edge always
// sends is Edge's defect (design section 05). The headers there that the client controls, the cookie,
// Origin and the trace context, are refused for nothing, so admission must decide on them by the
// cross-site and session rules instead, not reach this answer. Every other operation answers 400
// invalid_request, which says nothing about any account.
func invalidParameter(w http.ResponseWriter, r *http.Request, _ error) {
	if r.Pattern == authenticationPattern {
		unavailable(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeProblem(w, r, http.StatusBadRequest, gen.IdentityErrorCodeInvalidRequest, invalidRequestTitle)
}
