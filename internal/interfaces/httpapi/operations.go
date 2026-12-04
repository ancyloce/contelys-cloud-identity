package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"regexp"
	"slices"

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
	Workloads    tokens.Workloads
	// SignedIn counts a sign-in that reached the callback, with its outcome, one of SignInOutcomes
	// (design section 12).
	SignedIn func(ctx context.Context, outcome string)
	// Logger records why an operation could not be completed, which its answer never says.
	Logger *slog.Logger
}

// The outcomes of a sign-in that reached the callback: a session, a callback that Keycloak or the
// attempt does not bear out, a principal that is not active, and a sign-in that could not be completed.
const (
	SignInCompleted   = "completed"
	SignInFailed      = "failed"
	SignInNotActive   = "not_active"
	SignInUnavailable = "unavailable"
)

// SignInOutcomes lists the outcomes of a sign-in.
var SignInOutcomes = []string{SignInCompleted, SignInFailed, SignInNotActive, SignInUnavailable}

// limitKeyHeader is the header of an admitted answer that carries the limit key (design section 05).
const limitKeyHeader = "X-Contelys-Limit-Key"

// originHeader is the Origin header, as the generated stubs name its parameter.
const originHeader = "Origin"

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

// operations serves the operations of Identity's contract. An operation that cannot be completed
// answers 503 unavailable, which every operation of the contract may answer, with Cache-Control
// no-store, which those of registration and sign-in require.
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
	var body struct {
		Address *string `json:"address"`
	}
	if !decodeJSON(w, r, registrationLimit, &body) || body.Address == nil {
		return "", false
	}
	return *body.Address, true
}

// decodeJSON reads the body of r, of at most limit bytes, into body, and reports whether it is one
// JSON value of the media type application/json with no member that body lacks.
func decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, body any) bool {
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/json" {
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(body); err != nil {
		return false
	}
	_, err := decoder.Token()
	return errors.Is(err, io.EOF)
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
		o.SignedIn(r.Context(), SignInFailed)
		o.Logger.InfoContext(r.Context(), "a sign-in failed", "error", err)
		writeProblem(w, r, http.StatusBadRequest, gen.IdentityErrorCodeSignInFailed, signInFailedTitle)
	case errors.Is(err, signin.ErrNotActive):
		o.SignedIn(r.Context(), SignInNotActive)
		writeProblem(w, r, http.StatusForbidden, gen.IdentityErrorCodePrincipalNotActive, notActiveTitle)
	case err != nil:
		o.SignedIn(r.Context(), SignInUnavailable)
		o.failed(w, r, "completeSignIn", err)
	default:
		o.SignedIn(r.Context(), SignInCompleted)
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
// whose principal is not active gets 403, and a request without a session that admits it 401 with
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

// GetKeys publishes the keys that verify Identity's tokens, as Ed25519 keys of RFC 8037, each with the
// typ of the tokens that it verifies in token_type, for which alone a recipient accepts it (ADR 0052).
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
			TokenType: gen.Ed25519KeyTokenType(key.TokenType),
		})
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(set)
}

// workloadTokenBodyLimit is the largest body that a request for a workload token may have.
const workloadTokenBodyLimit = 1 << 10

// IssueWorkloadToken issues a deployable that authenticates with HTTP Basic, made of its slug and its
// secret, a workload token for the one target that the body names (design section 06). An unknown slug
// or a wrong secret is answered 401 credentials_invalid, and a pair that no access file lists 403
// target_not_permitted. No answer and no log line carries the secret or the token.
func (o operations) IssueWorkloadToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	caller, secret, ok := r.BasicAuth()
	if !ok {
		credentialsInvalid(w, r)
		return
	}
	target, ok := workloadTokenBody(w, r)
	if !ok {
		writeProblem(w, r, http.StatusBadRequest, gen.IdentityErrorCodeInvalidRequest, invalidRequestTitle)
		return
	}
	issued, err := o.Workloads.Issue(caller, secret, target)
	switch {
	case errors.Is(err, tokens.ErrCredentialsInvalid):
		// The slug is the caller's own text, so it is recorded only in the form of a slug.
		if !tokens.IsSlug(caller) {
			caller = ""
		}
		o.Logger.InfoContext(r.Context(), "a workload token was refused", "code", gen.IdentityErrorCodeCredentialsInvalid, "caller", caller)
		credentialsInvalid(w, r)
	case errors.Is(err, tokens.ErrTargetNotPermitted):
		o.Logger.InfoContext(r.Context(), "a workload token was refused", "code", gen.IdentityErrorCodeTargetNotPermitted, "caller", caller, "target", target)
		writeProblem(w, r, http.StatusForbidden, gen.IdentityErrorCodeTargetNotPermitted, targetNotPermittedTitle)
	case err != nil:
		o.failed(w, r, "issueWorkloadToken", err)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(gen.WorkloadToken{Token: issued.Token, ExpiresAt: issued.ExpiresAt.UTC()})
	}
}

// credentialsInvalid answers a request for a workload token whose slug or secret is wrong, and asks
// for HTTP Basic, as a 401 answer must name a scheme.
func credentialsInvalid(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", `Basic realm="identity"`)
	writeProblem(w, r, http.StatusUnauthorized, gen.IdentityErrorCodeCredentialsInvalid, credentialsInvalidTitle)
}

// workloadTokenBody reads the body of a request for a workload token, a JSON object with the one member
// target, a deployable's slug, and returns the target.
func workloadTokenBody(w http.ResponseWriter, r *http.Request) (string, bool) {
	var body struct {
		Target *string `json:"target"`
	}
	if !decodeJSON(w, r, workloadTokenBodyLimit, &body) || body.Target == nil || !tokens.IsSlug(*body.Target) {
		return "", false
	}
	return *body.Target, true
}

// lookupMaxPrincipals is the most identifiers that a lookup may hold in Identity's contract, and
// lookupBodyLimit the largest body that it may have.
const (
	lookupMaxPrincipals = 100
	lookupBodyLimit     = 16 << 10
)

// principalID is the form of a principal's identifier in Identity's contract.
var principalID = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// LookUpPrincipals answers 1 to 100 distinct identifiers of principals for a deployable whose workload
// token, which the router verified, permits the lookup (design section 08). Each identifier is
// answered once: with its principal's state, and its name and address unless it is erased or was
// recorded without them after a restore, or among the unknown ones. No error answer and no log line
// carries a name or an address.
func (o operations) LookUpPrincipals(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ids, ok := lookupBody(w, r)
	if !ok {
		writeProblem(w, r, http.StatusBadRequest, gen.IdentityErrorCodeInvalidRequest, invalidRequestTitle)
		return
	}
	lookup, err := o.Principals.LookUp(r.Context(), ids)
	if err != nil {
		o.failed(w, r, "lookUpPrincipals", err)
		return
	}
	result := gen.PrincipalLookupResult{Principals: []gen.FoundPrincipal{}, Unknown: lookup.Unknown}
	for _, principal := range lookup.Found {
		found := gen.FoundPrincipal{Id: principal.ID, State: gen.PrincipalState(principal.State)}
		// An erased principal has no name and no address any more, and one that the reading at start
		// recorded after a restore never had them at Identity (design section 08).
		if principal.Described() {
			address := openapi_types.Email(principal.Address)
			found.Name, found.Address = &principal.Name, &address
		}
		result.Principals = append(result.Principals, found)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(result)
}

// lookupBody reads the body of a lookup, a JSON object with the one member principals, which lists 1 to
// 100 distinct identifiers of principals, and returns them.
func lookupBody(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	var body struct {
		Principals []string `json:"principals"`
	}
	if !decodeJSON(w, r, lookupBodyLimit, &body) || len(body.Principals) == 0 || len(body.Principals) > lookupMaxPrincipals {
		return nil, false
	}
	for n, id := range body.Principals {
		if !principalID.MatchString(id) || slices.Contains(body.Principals[:n], id) {
			return nil, false
		}
	}
	return body.Principals, true
}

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
// sends is Edge's defect (design section 05). The headers there that the client controls are refused
// for nothing: the stubs take any one cookie, Origin and trace context, the router leaves one trace
// context, and a repeated Origin carries no one origin that is the application origin, so it breaks
// the cross-site rule and is answered 403 cross_site_request. Every other operation answers 400
// invalid_request, which says nothing about any account.
func invalidParameter(w http.ResponseWriter, r *http.Request, err error) {
	if r.Pattern == authenticationPattern {
		var repeated *gen.TooManyValuesForParamError
		if errors.As(err, &repeated) && repeated.ParamName == originHeader {
			writeProblem(w, r, http.StatusForbidden, gen.IdentityErrorCodeCrossSiteRequest, crossSiteTitle)
			return
		}
		unavailable(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeProblem(w, r, http.StatusBadRequest, gen.IdentityErrorCodeInvalidRequest, invalidRequestTitle)
}
