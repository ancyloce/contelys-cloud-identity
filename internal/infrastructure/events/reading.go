package events

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"google.golang.org/protobuf/proto"

	"github.com/ancyloce/contelys-cloud-libs-service/outbox"

	"github.com/ancyloce/contelys-cloud-identity/internal/domain/principals"
	"github.com/ancyloce/contelys-cloud-identity/internal/infrastructure/events/gen"
)

// Reader reads Identity's own topic at start, from the last position that its database recorded as
// published (Identity ADR 0008). The shared service library's relay records that position for each
// partition (ADR 0034).
type Reader struct {
	Pool    *pgxpool.Pool
	Brokers []string
}

// Read returns the events that the topic holds after the recorded positions, up to the end of each
// partition when the reading starts, in the order of partitions and offsets, which is the order of the
// events of each principal. A partition without a recorded position is read from its start, because
// the database may have been restored to a point before the relay first published there. The relay
// publishes without transactions, so a partition's offsets hold only records, and its last record
// sits at its end less one. No bound covers the whole reading, which grows with how far a restore
// reaches back; each request to Kafka has requestTimeout, and the reading fails when a poll brings no
// record within idleTimeout.
func (r Reader) Read(ctx context.Context) ([]principals.Event, error) {
	positions, err := outbox.Positions(ctx, r.Pool, Topic)
	if err != nil {
		return nil, err
	}
	admin, err := kgo.NewClient(kgo.SeedBrokers(r.Brokers...))
	if err != nil {
		return nil, err
	}
	defer admin.Close()
	partitions, err := partitionsOf(ctx, admin)
	if err != nil {
		return nil, err
	}
	starts, err := offsets(ctx, admin, partitions, earliest)
	if err != nil {
		return nil, err
	}
	ends, err := offsets(ctx, admin, partitions, latest)
	if err != nil {
		return nil, err
	}
	from := map[int32]kgo.Offset{}
	remaining := map[int32]int64{}
	for _, partition := range partitions {
		start := starts[partition]
		if last, recorded := positions[partition]; recorded {
			start = max(start, last+1)
		}
		if start < ends[partition] {
			from[partition] = kgo.NewOffset().At(start)
			remaining[partition] = ends[partition]
		}
	}
	if len(from) == 0 {
		return nil, nil
	}
	consumer, err := kgo.NewClient(kgo.SeedBrokers(r.Brokers...),
		kgo.ConsumePartitions(map[string]map[int32]kgo.Offset{Topic: from}))
	if err != nil {
		return nil, err
	}
	defer consumer.Close()
	type placed struct {
		partition int32
		offset    int64
		event     principals.Event
		known     bool
	}
	var read []placed
	for len(remaining) > 0 {
		poll, cancel := context.WithTimeout(ctx, idleTimeout)
		fetches := consumer.PollFetches(poll)
		idle := poll.Err() != nil && fetches.NumRecords() == 0
		cancel()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if idle {
			return nil, fmt.Errorf("the topic %s brought no record for %s", Topic, idleTimeout)
		}
		for _, failed := range fetches.Errors() {
			if !errors.Is(failed.Err, context.DeadlineExceeded) && !errors.Is(failed.Err, context.Canceled) {
				return nil, fmt.Errorf("the topic %s, partition %d: %w", failed.Topic, failed.Partition, failed.Err)
			}
		}
		var decodeErr error
		fetches.EachRecord(func(record *kgo.Record) {
			end, reading := remaining[record.Partition]
			if !reading || record.Offset >= end {
				return
			}
			event, known, err := decode(record)
			if err != nil && decodeErr == nil {
				decodeErr = fmt.Errorf("the record at offset %d of partition %d: %w", record.Offset, record.Partition, err)
			}
			read = append(read, placed{partition: record.Partition, offset: record.Offset, event: event, known: known})
			if record.Offset+1 >= end {
				delete(remaining, record.Partition)
			}
		})
		if decodeErr != nil {
			return nil, decodeErr
		}
	}
	slices.SortFunc(read, func(a, b placed) int {
		return cmp.Or(cmp.Compare(a.partition, b.partition), cmp.Compare(a.offset, b.offset))
	})
	events := make([]principals.Event, 0, len(read))
	for _, p := range read {
		if p.known {
			events = append(events, p.event)
		}
	}
	return events, nil
}

// requestTimeout bounds each request to Kafka, and idleTimeout each poll that brings no record.
const (
	requestTimeout = 10 * time.Second
	idleTimeout    = 30 * time.Second
)

// The timestamps of ListOffsets that ask for a partition's first offset, and for the offset after its
// last record.
const (
	earliest = -2
	latest   = -1
)

// partitionsOf returns the partitions of the topic.
func partitionsOf(ctx context.Context, client *kgo.Client) ([]int32, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	request := kmsg.NewPtrMetadataRequest()
	topic := kmsg.NewMetadataRequestTopic()
	topic.Topic = kmsg.StringPtr(Topic)
	request.Topics = append(request.Topics, topic)
	response, err := request.RequestWith(ctx, client)
	if err != nil {
		return nil, err
	}
	var partitions []int32
	for _, t := range response.Topics {
		if err := kerr.ErrorForCode(t.ErrorCode); err != nil {
			return nil, fmt.Errorf("the topic %s: %w", Topic, err)
		}
		for _, p := range t.Partitions {
			partitions = append(partitions, p.Partition)
		}
	}
	if len(partitions) == 0 {
		return nil, fmt.Errorf("the topic %s has no partitions", Topic)
	}
	return partitions, nil
}

// offsets returns the offset of each partition at timestamp, earliest or latest.
func offsets(ctx context.Context, client *kgo.Client, partitions []int32, timestamp int64) (map[int32]int64, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	request := kmsg.NewPtrListOffsetsRequest()
	request.ReplicaID = -1
	topic := kmsg.NewListOffsetsRequestTopic()
	topic.Topic = Topic
	for _, partition := range partitions {
		p := kmsg.NewListOffsetsRequestTopicPartition()
		p.Partition, p.Timestamp = partition, timestamp
		topic.Partitions = append(topic.Partitions, p)
	}
	request.Topics = append(request.Topics, topic)
	response, err := request.RequestWith(ctx, client)
	if err != nil {
		return nil, err
	}
	found := map[int32]int64{}
	for _, t := range response.Topics {
		for _, p := range t.Partitions {
			if err := kerr.ErrorForCode(p.ErrorCode); err != nil {
				return nil, fmt.Errorf("the offsets of partition %d: %w", p.Partition, err)
			}
			found[p.Partition] = p.Offset
		}
	}
	for _, partition := range partitions {
		if _, ok := found[partition]; !ok {
			return nil, fmt.Errorf("no offset of partition %d", partition)
		}
	}
	return found, nil
}

// decode reads one record of the family back into its event, by the message that its ce_type names.
// It reports false for a type that this version of Identity does not know, which a later version may
// add (ADR 0038).
func decode(record *kgo.Record) (principals.Event, bool, error) {
	var kind string
	for _, header := range record.Headers {
		if header.Key == "ce_type" {
			kind = string(header.Value)
		}
	}
	var message interface {
		proto.Message
		GetPrincipalId() string
		GetAuthorityVersion() int64
		GetRevision() int64
	}
	var event principals.Event
	switch kind {
	case string(proto.MessageName(&gen.PrincipalRegistered{})):
		message, event.Kind = &gen.PrincipalRegistered{}, principals.Registered
	case string(proto.MessageName(&gen.SessionEnded{})):
		message, event.Kind = &gen.SessionEnded{}, principals.SessionEnded
	case string(proto.MessageName(&gen.PrincipalDisabled{})):
		message, event.Kind = &gen.PrincipalDisabled{}, principals.PrincipalDisabled
	case string(proto.MessageName(&gen.PrincipalEnabled{})):
		message, event.Kind = &gen.PrincipalEnabled{}, principals.PrincipalEnabled
	case string(proto.MessageName(&gen.PrincipalErased{})):
		message, event.Kind = &gen.PrincipalErased{}, principals.PrincipalErased
	default:
		return principals.Event{}, false, nil
	}
	if err := proto.Unmarshal(record.Value, message); err != nil {
		return principals.Event{}, false, err
	}
	event.Principal, event.AuthorityVersion, event.Revision = message.GetPrincipalId(), message.GetAuthorityVersion(), message.GetRevision()
	if ended, ok := message.(*gen.SessionEnded); ok {
		event.Session = ended.GetSessionId()
	}
	if event.Principal == "" || event.Revision < 1 {
		return principals.Event{}, false, fmt.Errorf("a %s without its principal or its revision", kind)
	}
	return event, true, nil
}
