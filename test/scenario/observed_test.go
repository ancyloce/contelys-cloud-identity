//go:build scenario

package scenario

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// observing is the transport of every request that a scenario sends to Identity. It learns the
// personal data and the credentials of each exchange, keeps every error body for the sample, and
// checks every answer against Identity's contract (ticket T21).
type observing struct {
	next http.RoundTripper
}

func (o observing) RoundTrip(request *http.Request) (*http.Response, error) {
	var sent []byte
	if request.Body != nil {
		var err error
		if sent, err = io.ReadAll(request.Body); err != nil {
			return nil, err
		}
		request.Body = io.NopCloser(bytes.NewReader(sent))
	}
	learnRequest(request, sent)
	answer, err := o.next.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(answer.Body)
	_ = answer.Body.Close()
	if err != nil {
		return nil, err
	}
	answer.Body = io.NopCloser(bytes.NewReader(body))
	checkAnswer(request, answer, body)
	if answer.StatusCode >= http.StatusBadRequest {
		keep(fmt.Sprintf("the error body of %s %s, answered %d", request.Method, request.URL.Path, answer.StatusCode), string(body))
	} else {
		learnAnswer(request, answer, body)
	}
	return answer, nil
}

// learnRequest learns what a caller sends to Identity: its cookies, its credentials, the address of a
// registration, the code and the state of a callback, and a logout token.
func learnRequest(request *http.Request, body []byte) {
	for _, cookie := range request.Cookies() {
		learn("cookie", cookie.Value)
	}
	if scheme, credentials, found := strings.Cut(request.Header.Get("Authorization"), " "); found {
		learn("token", credentials)
		if scheme == "Bearer" {
			learnToken(credentials)
		}
	}
	if _, secret, ok := request.BasicAuth(); ok {
		learn("secret", secret)
	}
	query := request.URL.Query()
	learn("token", query.Get("code"), query.Get("state"))
	if form, err := url.ParseQuery(string(body)); err == nil {
		learn("token", form.Get("logout_token"))
	}
	var registration struct {
		Address string `json:"address"`
	}
	if json.Unmarshal(body, &registration) == nil {
		learn("address", registration.Address)
	}
}

// learnAnswer learns what Identity answers to a caller who may see it: the cookies that it sets, the
// state of a sign-in, the internal token of an admitted request, a workload token, and the principals
// of the answers of getMe and lookUpPrincipals.
func learnAnswer(request *http.Request, answer *http.Response, body []byte) {
	for _, cookie := range answer.Cookies() {
		learn("cookie", cookie.Value)
	}
	if location, err := url.Parse(answer.Header.Get("Location")); err == nil {
		learn("token", location.Query().Get("state"), location.Query().Get("nonce"), location.Query().Get("code_challenge"))
	}
	if token, found := strings.CutPrefix(answer.Header.Get("Authorization"), "Bearer "); found {
		learn("token", token)
		learnToken(token)
	}
	var answered struct {
		Token      string `json:"token"`
		ID         string `json:"id"`
		Name       string `json:"name"`
		Address    string `json:"address"`
		Principals []struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Address string `json:"address"`
		} `json:"principals"`
	}
	if json.Unmarshal(body, &answered) != nil {
		return
	}
	learn("token", answered.Token)
	learn("principal identifier", answered.ID)
	learn("name", answered.Name)
	learn("address", answered.Address)
	for _, principal := range answered.Principals {
		learn("principal identifier", principal.ID)
		learn("name", principal.Name)
		learn("address", principal.Address)
	}
}

// learnToken learns the principal that an internal token names, its subject.
func learnToken(token string) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return
	}
	var claims struct {
		Type    string `json:"typ"`
		Subject string `json:"sub"`
	}
	// A workload token's subject is a deployable, which is no personal data.
	if json.Unmarshal(payload, &claims) == nil && !strings.HasPrefix(claims.Subject, "urn:contelys:") {
		learn("principal identifier", claims.Subject)
	}
}
