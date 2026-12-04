package httpapi

import (
	"encoding/json"
	"net/http"
	"unicode/utf8"

	"go.opentelemetry.io/otel/trace"

	"github.com/ancyloce/contelys-cloud-identity/internal/interfaces/httpapi/gen"
)

// The one title of each code that Identity answers so far. A code keeps its title (ADR 0054).
const (
	unavailableTitle       = "The service cannot complete the request now."
	notPermittedTitle      = "The caller may not call this operation."
	invalidRequestTitle    = "The request does not match the contract."
	sessionRequiredTitle   = "The request needs a live session."
	invalidReturnPathTitle = "The return path is not a path of the application."
	signInFailedTitle      = "The sign-in failed."
	notActiveTitle         = "The principal may not use the application."
	crossSiteTitle         = "The request does not come from the application."
	// tokenInvalidTitle is the shared library's title of the code, which RequireInternal answers.
	tokenInvalidTitle       = "The token is missing, expired, altered, of the wrong kind, or for another audience."
	invalidLogoutTokenTitle = "The logout token does not verify."
	credentialsInvalidTitle = "The slug is unknown or the secret is wrong."
	targetNotPermittedTitle = "The caller may not call the target."
)

// idLimit is the most bytes that the problem body gives requestId and correlationId, which keeps
// them within the 128 characters of the contract.
const idLimit = 128

// writeProblem answers r with status and the problem body of Identity's contract with code and
// title (ADR 0054). requestId is the request ID that Edge set in X-Request-Id, and correlationId the
// request's trace ID, or the request ID when the request carries no trace. The body names no
// address, no name, no credential and no token.
func writeProblem(w http.ResponseWriter, r *http.Request, status int, code gen.IdentityErrorCode, title string) {
	body := gen.IdentityProblem{
		Type:      "about:blank",
		Title:     title,
		Status:    status,
		Code:      code,
		RequestId: limited(r.Header.Get("X-Request-Id")),
	}
	body.CorrelationId = body.RequestId
	if span := trace.SpanContextFromContext(r.Context()); span.HasTraceID() {
		body.CorrelationId = span.TraceID().String()
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// limited cuts s to idLimit bytes, at the start of a character, so that no character is split.
func limited(s string) string {
	if len(s) <= idLimit {
		return s
	}
	n := idLimit
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
