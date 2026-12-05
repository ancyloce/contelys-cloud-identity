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

// message is a message of the family, with the three fields that every one of them carries under the
// same numbers (the family's contract).
type message interface {
	proto.Message
	GetPrincipalId() string
	GetAuthorityVersion() int64
	GetRevision() int64
}

// family holds, for each kind of event that this version of Identity publishes, the message of an
// event of that kind. Outbox finds a message by its kind and decode by its name, so that what Identity
// publishes and what it reads back are the same messages.
var family = map[principals.EventKind]func(principals.Event) message{
	principals.PrincipalRegistered: func(e principals.Event) message {
		return &gen.PrincipalRegistered{PrincipalId: e.Principal, AuthorityVersion: e.AuthorityVersion, Revision: e.Revision}
	},
	principals.SessionEnded: func(e principals.Event) message {
		return &gen.SessionEnded{PrincipalId: e.Principal, AuthorityVersion: e.AuthorityVersion, Revision: e.Revision, SessionId: e.Session}
	},
	principals.PrincipalDisabled: func(e principals.Event) message {
		return &gen.PrincipalDisabled{PrincipalId: e.Principal, AuthorityVersion: e.AuthorityVersion, Revision: e.Revision}
	},
	principals.PrincipalEnabled: func(e principals.Event) message {
		return &gen.PrincipalEnabled{PrincipalId: e.Principal, AuthorityVersion: e.AuthorityVersion, Revision: e.Revision}
	},
	principals.PrincipalErased: func(e principals.Event) message {
		return &gen.PrincipalErased{PrincipalId: e.Principal, AuthorityVersion: e.AuthorityVersion, Revision: e.Revision}
	},
}

// Outbox returns the outbox event of event: its message, on the family's topic, keyed by the
// principal's identifier, so that the events of one principal keep their order on one partition.
func Outbox(event principals.Event) (outbox.Event, error) {
	build, published := family[event.Kind]
	if !published {
		return outbox.Event{}, fmt.Errorf("no message for the event kind %d", event.Kind)
	}
	return outbox.Event{Topic: Topic, Key: event.Principal, Message: build(event)}, nil
}
