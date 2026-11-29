// Package events maps the events of the principal family to their Protobuf messages in the shared
// contracts, `contelys/identity/v1/principal.proto`, generated under gen/ (design section 08, ADR
// 0038), and to the outbox events that the shared service library's relay publishes on the family's
// topic, keyed by the principal's identifier (ADR 0061). It also reads that topic back at start
// (Identity ADR 0008).
package events

import (
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/ancyloce/contelys-cloud-libs-service/outbox"

	"github.com/ancyloce/contelys-cloud-identity/internal/domain/principals"
	"github.com/ancyloce/contelys-cloud-identity/internal/infrastructure/events/gen"
)

// Topic is the topic of the principal family.
const Topic = "identity.principal"

// Outbox returns the outbox event of event: its message, on the family's topic, keyed by the
// principal's identifier, so that the events of one principal keep their order on one partition.
func Outbox(event principals.Event) (outbox.Event, error) {
	var message proto.Message
	switch event.Kind {
	case principals.Registered:
		message = &gen.PrincipalRegistered{
			PrincipalId: event.Principal, AuthorityVersion: event.AuthorityVersion, Revision: event.Revision,
		}
	case principals.SessionEnded:
		message = &gen.SessionEnded{
			PrincipalId: event.Principal, AuthorityVersion: event.AuthorityVersion, Revision: event.Revision,
			SessionId: event.Session,
		}
	case principals.PrincipalDisabled:
		message = &gen.PrincipalDisabled{
			PrincipalId: event.Principal, AuthorityVersion: event.AuthorityVersion, Revision: event.Revision,
		}
	case principals.PrincipalEnabled:
		message = &gen.PrincipalEnabled{
			PrincipalId: event.Principal, AuthorityVersion: event.AuthorityVersion, Revision: event.Revision,
		}
	case principals.PrincipalErased:
		message = &gen.PrincipalErased{
			PrincipalId: event.Principal, AuthorityVersion: event.AuthorityVersion, Revision: event.Revision,
		}
	default:
		return outbox.Event{}, fmt.Errorf("no message for the event kind %d", event.Kind)
	}
	return outbox.Event{Topic: Topic, Key: event.Principal, Message: message}, nil
}
