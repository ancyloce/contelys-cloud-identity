package commands

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/ancyloce/contelys-cloud-identity/internal/application/revocation"
	"github.com/ancyloce/contelys-cloud-identity/internal/domain/operations"
)

// Kinds are the operator commands of design section 07, one for each kind of operation on a whole
// principal (Identity ADR 0007).
var Kinds = []string{string(operations.Disable), string(operations.Enable), string(operations.Erase)}

// ParseOperation reads the command line args of the operator command kind, and returns the
// configuration file that it names and the operation that it asks for: the principal, the reason and
// the operator's own name. It refuses a command line that lacks one of them, and writes the usage to
// out.
func ParseOperation(kind string, args []string, out io.Writer) (configPath string, request revocation.Request, err error) {
	flags := flag.NewFlagSet("identity "+kind, flag.ContinueOnError)
	flags.SetOutput(out)
	path := flags.String("config", "", "the configuration file that Ansible renders")
	principal := flags.String("principal", "", "the identifier of the principal")
	reason := flags.String("reason", "", "why the operator "+kind+"s the principal")
	operator := flags.String("operator", "", "the operator's name")
	if err := flags.Parse(args); err != nil {
		return "", revocation.Request{}, err
	}
	if flags.NArg() > 0 {
		return "", revocation.Request{}, fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	var missing []string
	for _, required := range []struct{ name, value string }{
		{"-config", *path}, {"-principal", *principal}, {"-reason", *reason}, {"-operator", *operator},
	} {
		if required.value == "" {
			missing = append(missing, required.name)
		}
	}
	if len(missing) > 0 {
		err := errors.New("identity " + kind + " requires " + strings.Join(missing, ", "))
		fmt.Fprintln(out, err)
		flags.Usage()
		return "", revocation.Request{}, err
	}
	return *path, revocation.Request{Kind: operations.Kind(kind), Principal: *principal, Reason: *reason, Operator: *operator}, nil
}

// Record has service record the operation that request asks for, which the jobs of the running
// instances carry out (design section 07), and tells the operator on out. It returns the exit code: 0
// with the operation's identifier once it is recorded, and 1 with the reason when it is refused or
// cannot be recorded.
func Record(ctx context.Context, service revocation.Service, request revocation.Request, out io.Writer) int {
	name := "identity " + string(request.Kind)
	id, err := service.Start(ctx, request)
	if err != nil {
		fmt.Fprintln(out, name+":", err)
		return 1
	}
	fmt.Fprintf(out, "%s: recorded the operation %s, which the running instances carry out\n", name, id)
	return 0
}
