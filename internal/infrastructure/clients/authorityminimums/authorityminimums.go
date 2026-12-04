// Package authorityminimums installs a principal's minimum authority version in a registered domain
// service, through the shared operation installMinimumAuthorityVersion of contracts/openapi/shared/
// minimum-authority-version.yaml (ADR 0068), whose client is generated under gen/ (Identity ADR
// 0009). It calls on Edge's internal listener, which reaches each deployable under its slug (Edge's
// detailed design, section 03).
package authorityminimums

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/ancyloce/contelys-cloud-identity/internal/application/revocation"
	"github.com/ancyloce/contelys-cloud-identity/internal/infrastructure/clients/authorityminimums/gen"
)

// Client calls the registered domain services through Edge's internal listener.
type Client struct {
	// Edge is the address of Edge's internal listener, such as https://edge:9444.
	Edge string
	// HTTP calls Edge, verifying its certificate for the name edge against the installation's
	// certificate authority (ADR 0039).
	HTTP *http.Client
	// Token returns a workload token of Identity's for the deployable target, which Identity mints in
	// process (design section 06).
	Token func(target string) (string, error)
}

var _ revocation.Minimums = Client{}

// Install installs minimum as the minimum authority version of principal in deployable, and returns nil
// only for the acknowledgement, the answer 204. Any other answer acknowledges nothing, and the step is
// repeated.
func (c Client) Install(ctx context.Context, deployable, principal string, minimum int64) error {
	token, err := c.Token(deployable)
	if err != nil {
		return fmt.Errorf("a workload token for %s: %w", deployable, err)
	}
	// The generated client puts the operation's path under its base address, Edge's listener followed
	// by the deployable's slug.
	client, err := gen.NewClient(strings.TrimSuffix(c.Edge, "/")+"/"+url.PathEscape(deployable), gen.WithHTTPClient(c.HTTP),
		gen.WithRequestEditorFn(func(_ context.Context, request *http.Request) error {
			request.Header.Set("Authorization", "Bearer "+token)
			return nil
		}))
	if err != nil {
		return err
	}
	answer, err := client.InstallMinimumAuthorityVersion(ctx, gen.Principal, principal, gen.MinimumAuthorityVersionInstallation{MinimumAuthorityVersion: minimum})
	if err != nil {
		// The cause alone, because the address names the principal.
		var failed *url.Error
		if errors.As(err, &failed) {
			err = failed.Err
		}
		return fmt.Errorf("the installation of a minimum in %s: %w", deployable, err)
	}
	defer answer.Body.Close()
	if answer.StatusCode == http.StatusNoContent {
		return nil
	}
	var problem gen.MinimumAuthorityVersionProblem
	_ = json.NewDecoder(io.LimitReader(answer.Body, problemLimit)).Decode(&problem)
	return fmt.Errorf("%s answered the installation of a minimum with %d %s", deployable, answer.StatusCode, problem.Code)
}

// problemLimit is the most bytes of a refusal's problem body that Install reads for its code.
const problemLimit = 4096
