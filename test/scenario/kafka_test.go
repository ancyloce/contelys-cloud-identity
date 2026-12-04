//go:build scenario

package scenario

import (
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	// The generated types register the messages of the principal family, which published decodes.
	_ "github.com/ancyloce/contelys-cloud-identity/internal/infrastructure/events/gen"
	"github.com/ancyloce/contelys-cloud-identity/test/fixture"
)

const (
	// kafkaImage is the Kafka of the tests, the pin of Notifications' scenarios.
	kafkaImage = "apache/kafka:4.4.0@sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f"
	// kafkaName is Kafka's alias on the run's network, where Identity reaches it at port 9092.
	kafkaName = "kafka"
	// principalTopic is the topic of the principal family (design section 08), and principalPartitions
	// the number of its partitions in the run.
	principalTopic      = "identity.principal"
	principalPartitions = 3
	// kafkaAdvertised is where the broker reads the listeners that it advertises, which the run writes
	// once it knows the port that Docker mapped for this process.
	kafkaAdvertised = "/tmp/advertised-listeners"
	// kafkaTLSPort is the broker's listener over TLS, with a certificate for the name kafka from the
	// run's authority, as the VM profile's brokers have (design section 12), and kafkaForeignPort one
	// whose certificate for the same name another authority issued.
	kafkaTLSPort     = 9095
	kafkaForeignPort = 9096
	// kafkaKeystores is where the broker reads the key and the certificate of each listener over TLS.
	kafkaKeystores = "/tmp/keystores"
)

// kafkaOverTLS is the section kafka of a configuration that reaches the run's broker over TLS at port.
func kafkaOverTLS(port int) string {
	return fmt.Sprintf("  brokers: [\"%s:%d\"]\n  tls: true\n", kafkaName, port)
}

// The run's Kafka: its container, and the address at which this process reaches its broker.
var (
	kafkaContainer *testcontainers.DockerContainer
	kafkaBrokers   string
)

// startKafka starts one broker in KRaft mode with two listeners: INTERNAL, which the containers reach
// as kafka:9092, and EXTERNAL, which this process reaches through its mapped port. It then creates the
// topic of the principal family, as Event Center does, with the retention of 15 days that design
// section 08 asks for (X09 of the plan).
func startKafka(ctx context.Context) error {
	var err error
	kafkaContainer, err = testcontainers.Run(ctx, kafkaImage,
		network.WithNetwork([]string{kafkaName}, dockerNetwork),
		testcontainers.WithExposedPorts("9093/tcp"),
		testcontainers.WithEnv(map[string]string{
			"KAFKA_NODE_ID":                        "1",
			"KAFKA_PROCESS_ROLES":                  "broker,controller",
			"KAFKA_LISTENERS":                      "INTERNAL://0.0.0.0:9092,EXTERNAL://0.0.0.0:9093,CONTROLLER://0.0.0.0:9094,TLS://0.0.0.0:9095,FOREIGN://0.0.0.0:9096",
			"KAFKA_LISTENER_SECURITY_PROTOCOL_MAP": "INTERNAL:PLAINTEXT,EXTERNAL:PLAINTEXT,CONTROLLER:PLAINTEXT,TLS:SSL,FOREIGN:SSL",
			// Each listener over TLS reads its key and certificate chain from one PEM file. The image's
			// own checks of SSL apply only to a listener named SSL, which neither is.
			"KAFKA_LISTENER_NAME_TLS_SSL_KEYSTORE_TYPE":         "PEM",
			"KAFKA_LISTENER_NAME_TLS_SSL_KEYSTORE_LOCATION":     kafkaKeystores + "/tls.pem",
			"KAFKA_LISTENER_NAME_FOREIGN_SSL_KEYSTORE_TYPE":     "PEM",
			"KAFKA_LISTENER_NAME_FOREIGN_SSL_KEYSTORE_LOCATION": kafkaKeystores + "/foreign.pem",
			"KAFKA_INTER_BROKER_LISTENER_NAME":                  "INTERNAL",
			"KAFKA_CONTROLLER_LISTENER_NAMES":                   "CONTROLLER",
			"KAFKA_CONTROLLER_QUORUM_VOTERS":                    "1@localhost:9094",
			"KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR":            "1",
			"KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR":    "1",
			"KAFKA_TRANSACTION_STATE_LOG_MIN_ISR":               "1",
			"KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS":            "0",
			"KAFKA_AUTO_CREATE_TOPICS_ENABLE":                   "false",
		}),
		testcontainers.WithEntrypoint("sh", "-c",
			"while [ ! -f "+kafkaAdvertised+" ]; do sleep 0.1; done; "+
				"export KAFKA_ADVERTISED_LISTENERS=\"$(cat "+kafkaAdvertised+")\"; exec /etc/kafka/docker/run"),
		testcontainers.WithLifecycleHooks(testcontainers.ContainerLifecycleHooks{
			PostStarts: []testcontainers.ContainerHook{func(ctx context.Context, c testcontainers.Container) error {
				if err := wait.ForMappedPort("9093/tcp").WaitUntilReady(ctx, c); err != nil {
					return err
				}
				endpoint, err := c.PortEndpoint(ctx, "9093/tcp", "")
				if err != nil {
					return err
				}
				if err := copyKeystores(ctx, c); err != nil {
					return err
				}
				advertised := "INTERNAL://" + kafkaName + ":9092,EXTERNAL://" + endpoint +
					fmt.Sprintf(",TLS://%s:%d,FOREIGN://%[1]s:%d", kafkaName, kafkaTLSPort, kafkaForeignPort)
				if err := c.CopyToContainer(ctx, []byte(advertised), kafkaAdvertised, 0o644); err != nil {
					return err
				}
				return wait.ForLog("Kafka Server started").WithStartupTimeout(2*time.Minute).WaitUntilReady(ctx, c)
			}},
		}),
	)
	if err != nil {
		return err
	}
	if kafkaBrokers, err = kafkaContainer.PortEndpoint(ctx, "9093/tcp", ""); err != nil {
		return err
	}
	return createPrincipalTopic(ctx)
}

// copyKeystores gives the broker the keystore of each listener over TLS: one for the name kafka from the
// run's authority, and one for the same name from an authority that no instance trusts.
func copyKeystores(ctx context.Context, c testcontainers.Container) error {
	foreign, err := fixture.NewAuthority()
	if err != nil {
		return err
	}
	for file, authority := range map[string]*fixture.Authority{"tls.pem": ca, "foreign.pem": foreign} {
		certificate, key, _, err := authority.IssueCertificate(kafkaName)
		if err != nil {
			return err
		}
		if err := c.CopyToContainer(ctx, append(key, certificate...), kafkaKeystores+"/"+file, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// createPrincipalTopic creates the topic of the principal family with three partitions and a retention
// of 15 days.
func createPrincipalTopic(ctx context.Context) error {
	client, err := kgo.NewClient(kgo.SeedBrokers(kafkaBrokers))
	if err != nil {
		return err
	}
	defer client.Close()
	request := kmsg.NewPtrCreateTopicsRequest()
	topic := kmsg.NewCreateTopicsRequestTopic()
	topic.Topic, topic.NumPartitions, topic.ReplicationFactor = principalTopic, principalPartitions, 1
	retention := kmsg.NewCreateTopicsRequestTopicConfig()
	retention.Name, retention.Value = "retention.ms", kmsg.StringPtr(strconv.FormatInt((15*24*time.Hour).Milliseconds(), 10))
	topic.Configs = append(topic.Configs, retention)
	request.Topics = append(request.Topics, topic)
	response, err := request.RequestWith(ctx, client)
	if err != nil {
		return err
	}
	for _, created := range response.Topics {
		if created.ErrorCode != 0 {
			return fmt.Errorf("create the topic %s: error code %d", created.Topic, created.ErrorCode)
		}
	}
	return nil
}

// published is one event of the principal family as a subscriber reads it from the topic: its
// CloudEvents type and ID, its record key, and the fields that every message of the family carries.
type published struct {
	ID, Type, Key                 string
	Principal, Session            string
	AuthorityVersion, Revision    int64
	SpecVersion, Source, Encoding string
}

// The types of the family's messages, as ce_type names them.
const (
	principalRegistered = "contelys.identity.v1.PrincipalRegistered"
	sessionEnded        = "contelys.identity.v1.SessionEnded"
)

// eventsOf reads the topic from its start, as a new subscriber would, until it has caught up with the
// topic and holds is true of the events about principal, and returns those events in the order of
// their revisions. It counts as caught up after a poll of two seconds that brings no record. It fails
// the scenario with what it read when holds is still false after timeout.
func eventsOf(t *testing.T, principal string, timeout time.Duration, holds func([]published) bool) []published {
	t.Helper()
	client, err := kgo.NewClient(kgo.SeedBrokers(kafkaBrokers), kgo.ConsumeTopics(principalTopic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var found []published
	for {
		poll, cancelPoll := context.WithTimeout(ctx, 2*time.Second)
		fetches := client.PollFetches(poll)
		cancelPoll()
		read := 0
		fetches.EachRecord(func(record *kgo.Record) {
			read++
			if string(record.Key) != principal {
				return
			}
			event, known := decode(t, record)
			if !known {
				return
			}
			found = append(found, event)
			slices.SortStableFunc(found, func(a, b published) int { return int(a.Revision - b.Revision) })
		})
		if read == 0 && holds(found) {
			return found
		}
		if ctx.Err() != nil {
			t.Fatalf("after %s the events of the principal are %+v", timeout, found)
		}
	}
}

// everythingPublished waits until the relay of i has published every event of its outbox, which the
// series outbox_lag_seconds says with 0: the relay deletes an event once Kafka holds it. A reading of
// the topic that follows sees every event that the calls before it wrote, so that a scenario can
// assert that no further event came.
func everythingPublished(t *testing.T, i *identity) {
	t.Helper()
	eventually(t, time.Minute, func() (bool, string) {
		lag, found := series(i.scrape(t), outboxLag)
		return found && lag == 0, fmt.Sprintf("the oldest event of the outbox is %v s old (series found: %t)", lag, found)
	})
}

// decode reads one record of the family: the message that its ce_type names, in the Protobuf binary
// encoding, with its CloudEvents headers. It reports false for the type that publishUnknown writes,
// which a subscriber skips as a type that it does not use (the family's contract).
func decode(t *testing.T, record *kgo.Record) (published, bool) {
	t.Helper()
	headers := map[string]string{}
	for _, header := range record.Headers {
		headers[header.Key] = string(header.Value)
	}
	event := published{
		ID: headers["ce_id"], Type: headers["ce_type"], Key: string(record.Key),
		SpecVersion: headers["ce_specversion"], Source: headers["ce_source"], Encoding: headers["content-type"],
	}
	if event.Type == unknownType {
		return event, false
	}
	kind, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName(event.Type))
	if err != nil {
		t.Fatalf("the record of type %q: %v", event.Type, err)
	}
	message := kind.New().Interface()
	if err := proto.Unmarshal(record.Value, message); err != nil {
		t.Fatalf("the record of type %s: %v", event.Type, err)
	}
	fields := message.ProtoReflect()
	field := func(name protoreflect.Name) protoreflect.Value {
		descriptor := fields.Descriptor().Fields().ByName(name)
		if descriptor == nil {
			return protoreflect.Value{}
		}
		return fields.Get(descriptor)
	}
	event.Principal = field("principal_id").String()
	event.AuthorityVersion = field("authority_version").Int()
	event.Revision = field("revision").Int()
	if session := field("session_id"); session.IsValid() {
		event.Session = session.String()
	}
	return event, true
}

// unknownType is a type of the family that no version of Identity publishes yet.
const unknownType = "contelys.identity.v1.PrincipalChangedLater"

// publishUnknown publishes a record about principal of a type that this version of Identity does not
// know, as a later version of Identity would: with the family's headers, keyed by the principal, and
// with the three fields that every message of the family carries under the same numbers, which
// PrincipalRegistered holds alone.
func publishUnknown(t *testing.T, principal string, authorityVersion, revision int64) {
	t.Helper()
	kind, err := protoregistry.GlobalTypes.FindMessageByName(principalRegistered)
	if err != nil {
		t.Fatal(err)
	}
	message := kind.New()
	fields := message.Descriptor().Fields()
	message.Set(fields.ByName("principal_id"), protoreflect.ValueOfString(principal))
	message.Set(fields.ByName("authority_version"), protoreflect.ValueOfInt64(authorityVersion))
	message.Set(fields.ByName("revision"), protoreflect.ValueOfInt64(revision))
	value, err := proto.Marshal(message.Interface())
	if err != nil {
		t.Fatal(err)
	}
	client, err := kgo.NewClient(kgo.SeedBrokers(kafkaBrokers))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	record := &kgo.Record{Topic: principalTopic, Key: []byte(principal), Value: value, Headers: []kgo.RecordHeader{
		{Key: "ce_specversion", Value: []byte("1.0")},
		{Key: "ce_id", Value: []byte(rand.Text())},
		{Key: "ce_source", Value: []byte("identity")},
		{Key: "ce_type", Value: []byte(unknownType)},
		{Key: "ce_time", Value: []byte(time.Now().UTC().Format(time.RFC3339))},
		{Key: "content-type", Value: []byte("application/protobuf")},
	}}
	if err := client.ProduceSync(ctx, record).FirstErr(); err != nil {
		t.Fatalf("publish a record of an unknown type: %v", err)
	}
}

// ofType are the events of kind among events.
func ofType(events []published, kind string) []published {
	var matching []published
	for _, event := range events {
		if event.Type == kind {
			matching = append(matching, event)
		}
	}
	return matching
}

// topicEnds returns, for each partition of the topic of the principal family, the offset after its last
// record.
func topicEnds(ctx context.Context) (map[int32]int64, error) {
	client, err := kgo.NewClient(kgo.SeedBrokers(kafkaBrokers))
	if err != nil {
		return nil, err
	}
	defer client.Close()
	request := kmsg.NewPtrListOffsetsRequest()
	request.ReplicaID = -1
	topic := kmsg.NewListOffsetsRequestTopic()
	topic.Topic = principalTopic
	for partition := range int32(principalPartitions) {
		p := kmsg.NewListOffsetsRequestTopicPartition()
		p.Partition, p.Timestamp = partition, -1
		topic.Partitions = append(topic.Partitions, p)
	}
	request.Topics = append(request.Topics, topic)
	response, err := request.RequestWith(ctx, client)
	if err != nil {
		return nil, err
	}
	ends := map[int32]int64{}
	for _, t := range response.Topics {
		for _, p := range t.Partitions {
			if p.ErrorCode != 0 {
				return nil, fmt.Errorf("the end of partition %d: error code %d", p.Partition, p.ErrorCode)
			}
			ends[p.Partition] = p.Offset
		}
	}
	return ends, nil
}
