package web

import (
	"context"
	"sync"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const subscriberBufferSize = 64

// Broker provides thread-safe pub/sub broadcasting of monotonically sequenced domain events.
type Broker struct {
	mu          sync.Mutex
	nextSeq     int64
	subscribers map[chan domain.Event]struct{}
}

// NewBroker constructs an initialized SSE event Broker.
func NewBroker() *Broker {
	return &Broker{
		subscribers: make(map[chan domain.Event]struct{}),
	}
}

// Subscribe registers a subscriber channel that receives published events until ctx is cancelled.
func (b *Broker) Subscribe(ctx context.Context) <-chan domain.Event {
	if ctx == nil {
		ctx = context.Background()
	}

	ch := make(chan domain.Event, subscriberBufferSize)
	if ctx.Err() != nil {
		close(ch)
		return ch
	}

	b.mu.Lock()
	b.subscribers[ch] = struct{}{}
	b.mu.Unlock()

	go func() {
		<-ctx.Done()
		b.unsubscribe(ch)
	}()

	return ch
}

func (b *Broker) unsubscribe(ch chan domain.Event) {
	b.mu.Lock()
	if _, ok := b.subscribers[ch]; ok {
		delete(b.subscribers, ch)
		close(ch)
	}
	b.mu.Unlock()
}

// Publish records a new monotonically sequenced event and delivers it to active subscribers.
func (b *Broker) Publish(eventType, repo string, crNumber int, message string, payload any) domain.Event {
	b.mu.Lock()
	b.nextSeq++
	ev := domain.Event{
		Sequence:  b.nextSeq,
		Type:      eventType,
		Timestamp: time.Now().UTC(),
		Repo:      repo,
		CRNumber:  crNumber,
		Message:   message,
		Payload:   payload,
	}
	for ch := range b.subscribers {
		select {
		case ch <- ev:
		default:
		}
	}
	b.mu.Unlock()
	return ev
}

// CurrentSeq returns the highest published event sequence number.
func (b *Broker) CurrentSeq() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.nextSeq
}

// SubscriberCount returns the number of active subscribers.
func (b *Broker) SubscriberCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subscribers)
}
