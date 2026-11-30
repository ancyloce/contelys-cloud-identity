//go:build contract || scenario

// Package contract checks Identity against the shared contracts (ticket T21, ADR 0032, ADR 0057). A
// Version is one version of them: Identity's own contract, against which it checks what Identity
// answers, and the shared operation that installs a minimum authority version (ADR 0068), against which
// it checks what Identity sends. The scenario suite checks every exchange of its instances against the
// version that go.mod requires. The target contract-test checks them besides against the contracts as
// they are in contracts/, as they were in the previous released version, and as they are in the latest
// product version, which the tests of this directory find in the parent checkout.
package contract

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
)

// The files of a version of the shared contracts that Identity is checked against.
const (
	identityFile = "openapi/identity/openapi.yaml"
	minimumFile  = "openapi/shared/minimum-authority-version.yaml"
)

// BaselinesVariable names the environment variable through which the target contract-test gives the
// scenarios the baselines of ADR 0057: a JSON list of Baseline.
const BaselinesVariable = "IDENTITY_CONTRACT_BASELINES"

// Baseline is one version of the shared contracts on disk: its name, and the directory that holds its
// openapi/ tree.
type Baseline struct {
	Name string `json:"name"`
	Dir  string `json:"dir"`
}

// Version is one version of the shared contracts.
type Version struct {
	// Name says which version it is, such as "the previous released contracts, v0.1.0".
	Name string
	// identity is Identity's contract and minimum the shared operation, each nil in a version that
	// does not hold it yet.
	identity, minimum *document

	mu      sync.Mutex
	answers map[string]int
	calls   int
}

type document struct {
	router routers.Router
	// operations are the operationId of every operation of the document.
	operations []string
}

// Load reads the version name of the shared contracts from files, whose root holds openapi/. A
// version that holds neither Identity's contract nor the shared operation checks nothing.
func Load(name string, files fs.FS) (*Version, error) {
	v := &Version{Name: name, answers: map[string]int{}}
	var err error
	if v.identity, err = load(files, identityFile); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if v.minimum, err = load(files, minimumFile); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return v, nil
}

// load reads the OpenAPI document at path of files with what it refers to, and returns nil when files
// does not hold it.
func load(files fs.FS, path string) (*document, error) {
	content, err := fs.ReadFile(files, path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	loader := openapi3.NewLoader()
	loader.IsExternalRefsAllowed = true
	loader.ReadFromURIFunc = func(_ *openapi3.Loader, location *url.URL) ([]byte, error) {
		return fs.ReadFile(files, strings.TrimPrefix(location.Path, "/"))
	}
	doc, err := loader.LoadFromDataWithPath(content, &url.URL{Path: "/" + path})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := doc.Validate(loader.Context); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// The contract is checked on whichever listener reaches Identity, so no server narrows the routes.
	doc.Servers = nil
	router, err := gorillamux.NewRouter(doc)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	d := &document{router: router}
	for _, item := range doc.Paths.Map() {
		for _, operation := range item.Operations() {
			d.operations = append(d.operations, operation.OperationID)
		}
	}
	slices.Sort(d.operations)
	return d, nil
}

// Operations are the operations of Identity's contract in this version, by their operationId.
func (v *Version) Operations() []string {
	if v.identity == nil {
		return nil
	}
	return slices.Clone(v.identity.operations)
}

// CheckAnswer checks the answer that Identity gave request against Identity's contract in this
// version: its status, its headers and its body must be an answer that the contract gives the
// operation. It returns the operation's operationId, or "" for a request that is no operation of this
// version, which it does not check: a path outside the contract, or an operation that this version
// does not hold yet.
func (v *Version) CheckAnswer(request *http.Request, status int, header http.Header, body []byte) (string, error) {
	if v.identity == nil {
		return "", nil
	}
	route, parameters, err := v.identity.router.FindRoute(request)
	if err != nil {
		return "", nil
	}
	operation := route.Operation.OperationID
	input := &openapi3filter.ResponseValidationInput{
		RequestValidationInput: &openapi3filter.RequestValidationInput{Request: request, PathParams: parameters, Route: route},
		Status:                 status,
		Header:                 header,
		Options:                &openapi3filter.Options{IncludeResponseStatus: true, MultiError: true},
	}
	input.SetBodyBytes(body)
	v.mu.Lock()
	v.answers[fmt.Sprintf("%s %d", operation, status)]++
	v.mu.Unlock()
	if err := openapi3filter.ValidateResponse(context.Background(), input); err != nil {
		return operation, fmt.Errorf("%s: the answer %d of %s is none that Identity's contract gives it: %w", v.Name, status, operation, err)
	}
	return operation, nil
}

// CheckCall checks a call that Identity made to a registered domain service, as the service receives
// it behind Edge's internal listener, against the shared operation in this version: its path, its
// body and its workload token must be what the operation takes. A version that does not hold the
// shared operation checks nothing. The request's body can be read again afterwards.
func (v *Version) CheckCall(request *http.Request) error {
	if v.minimum == nil {
		return nil
	}
	var body []byte
	if request.Body != nil {
		var err error
		if body, err = io.ReadAll(request.Body); err != nil {
			return err
		}
	}
	defer func() { request.Body = io.NopCloser(bytes.NewReader(body)) }()
	request.Body = io.NopCloser(bytes.NewReader(body))
	v.mu.Lock()
	v.calls++
	v.mu.Unlock()
	route, parameters, err := v.minimum.router.FindRoute(request)
	if err != nil {
		return fmt.Errorf("%s: %s %s is not the shared operation: %w", v.Name, request.Method, request.URL.Path, err)
	}
	err = openapi3filter.ValidateRequest(context.Background(), &openapi3filter.RequestValidationInput{
		Request: request, PathParams: parameters, Route: route,
		Options: &openapi3filter.Options{MultiError: true, AuthenticationFunc: presentsBearer},
	})
	if err != nil {
		return fmt.Errorf("%s: Identity's call of %s is none that the shared operation takes: %w", v.Name, route.Operation.OperationID, err)
	}
	return nil
}

// presentsBearer requires the token that a security scheme of the contract asks for, which the
// recipient verifies.
func presentsBearer(_ context.Context, input *openapi3filter.AuthenticationInput) error {
	if !strings.HasPrefix(input.RequestValidationInput.Request.Header.Get("Authorization"), "Bearer ") {
		return errors.New("the call presents no bearer token")
	}
	return nil
}

// Answers are the answers that the version has checked, each as "<operationId> <status>", with how
// often, and Calls how many calls of the shared operation it has checked.
func (v *Version) Answers() map[string]int {
	v.mu.Lock()
	defer v.mu.Unlock()
	answers := make(map[string]int, len(v.answers))
	for answer, count := range v.answers {
		answers[answer] = count
	}
	return answers
}

func (v *Version) Calls() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.calls
}

// HoldsMinimum reports whether the version holds the shared operation.
func (v *Version) HoldsMinimum() bool {
	return v.minimum != nil
}
