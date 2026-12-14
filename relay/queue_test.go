package relay

import (
	"slices"
	"testing"
	"time"
)

// fakeClock избавляет от ожидания суток: срок годности проверяется сдвигом
// времени, а не сном.
type fakeClock struct {
	now time.Time
}

func (c *fakeClock) Now() time.Time { return c.now }

func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

func newTestQueue(ttl time.Duration, maxPerRecipient, maxTotal int) (*OfflineQueue, *fakeClock) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	queue := NewOfflineQueue(ttl, maxPerRecipient, maxTotal)
	queue.now = clock.Now

	return queue, clock
}

func drainAll(queue *OfflineQueue, recipient string) []string {
	var got []string

	queue.Drain(recipient, func(data []byte) bool {
		got = append(got, string(data))
		return true
	})

	return got
}

func TestQueueDrainsInOrder(t *testing.T) {
	queue, _ := newTestQueue(time.Hour, 10, 10)

	queue.Put("bob", []byte("first"))
	queue.Put("bob", []byte("second"))
	queue.Put("bob", []byte("third"))

	got := drainAll(queue, "bob")
	if !slices.Equal(got, []string{"first", "second", "third"}) {
		t.Fatalf("expected FIFO order, got %v", got)
	}

	if queue.Len() != 0 {
		t.Fatalf("expected an empty queue, got %d", queue.Len())
	}
}

func TestQueueKeepsRecipientsApart(t *testing.T) {
	queue, _ := newTestQueue(time.Hour, 10, 10)

	queue.Put("bob", []byte("for bob"))
	queue.Put("carol", []byte("for carol"))

	got := drainAll(queue, "bob")
	if !slices.Equal(got, []string{"for bob"}) {
		t.Fatalf("expected only Bob's message, got %v", got)
	}

	if queue.Len() != 1 {
		t.Fatalf("Carol's message should still be queued, got %d", queue.Len())
	}
}

func TestQueueSkipsExpiredMessages(t *testing.T) {
	queue, clock := newTestQueue(time.Hour, 10, 10)

	queue.Put("bob", []byte("old"))
	clock.Advance(2 * time.Hour)

	got := drainAll(queue, "bob")
	if len(got) != 0 {
		t.Fatalf("expected nothing after the TTL, got %v", got)
	}

	if queue.Len() != 0 {
		t.Fatalf("expired message stayed in the queue, length %d", queue.Len())
	}
}

func TestQueueWithoutTTLKeepsMessages(t *testing.T) {
	queue, clock := newTestQueue(0, 10, 10)

	queue.Put("bob", []byte("still here"))
	clock.Advance(365 * 24 * time.Hour)

	got := drainAll(queue, "bob")
	if !slices.Equal(got, []string{"still here"}) {
		t.Fatalf("expected the message to survive without a TTL, got %v", got)
	}
}

func TestQueueExpiredMessagesDoNotTakeSlots(t *testing.T) {
	queue, clock := newTestQueue(time.Hour, 2, 2)

	queue.Put("bob", []byte("old"))
	clock.Advance(2 * time.Hour)

	queue.Put("bob", []byte("fresh one"))
	queue.Put("bob", []byte("fresh two"))

	got := drainAll(queue, "bob")
	if !slices.Equal(got, []string{"fresh one", "fresh two"}) {
		t.Fatalf("expired message stole a slot, got %v", got)
	}
}

func TestQueueDropsOldestPerRecipient(t *testing.T) {
	queue, _ := newTestQueue(time.Hour, 2, 10)

	queue.Put("bob", []byte("first"))
	queue.Put("bob", []byte("second"))
	queue.Put("bob", []byte("third"))

	got := drainAll(queue, "bob")
	if !slices.Equal(got, []string{"second", "third"}) {
		t.Fatalf("expected the oldest dropped, got %v", got)
	}
}

func TestQueueDropsOldestAcrossRecipients(t *testing.T) {
	queue, _ := newTestQueue(time.Hour, 10, 3)

	queue.Put("bob", []byte("bob one"))
	queue.Put("carol", []byte("carol one"))
	queue.Put("bob", []byte("bob two"))
	queue.Put("carol", []byte("carol two"))

	// Общий потолок вытеснил самое старое — «bob one».
	if got := drainAll(queue, "bob"); !slices.Equal(got, []string{"bob two"}) {
		t.Fatalf("unexpected Bob's queue %v", got)
	}

	if got := drainAll(queue, "carol"); !slices.Equal(got, []string{"carol one", "carol two"}) {
		t.Fatalf("unexpected Carol's queue %v", got)
	}
}

func TestQueueKeepsRestWhenDeliveryStops(t *testing.T) {
	queue, _ := newTestQueue(time.Hour, 10, 10)

	queue.Put("bob", []byte("first"))
	queue.Put("bob", []byte("second"))

	var delivered []string
	queue.Drain("bob", func(data []byte) bool {
		delivered = append(delivered, string(data))
		return false
	})

	if !slices.Equal(delivered, []string{"first"}) {
		t.Fatalf("expected to stop after the first message, got %v", delivered)
	}

	// Недоставленный «first» вернулся в начало, «second» его не обогнал.
	if queue.Len() != 2 {
		t.Fatalf("expected both messages to stay queued, got %d", queue.Len())
	}

	// Следующее подключение получает остаток, и ничего не теряется.
	if got := drainAll(queue, "bob"); !slices.Equal(got, []string{"first", "second"}) {
		t.Fatalf("expected the whole tail in order, got %v", got)
	}
}
