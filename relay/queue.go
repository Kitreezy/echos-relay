package relay

import (
	"sync"
	"time"
)

// Пределы очереди недоставленного по умолчанию.
//
// Сутки — это не «сколько хранит релей», а сколько сообщение имеет смысл
// донести: переписка суточной давности уже не новость, а память процесса
// не бесконечна.
const (
	DefaultQueueTTL             = 24 * time.Hour
	DefaultQueueMaxPerRecipient = 100
	DefaultQueueMaxTotal        = 1000
)

// OfflineQueue — конверты для тех, кого сейчас нет на релее.
//
// Релей по-прежнему ничего не пишет на диск: очередь живёт в памяти и
// исчезает вместе с процессом. Её задача — пережить отсутствие собеседника,
// а не перезапуск сервиса: пока его нет, адресные сообщения копятся, а на
// следующем hello уходят ему одному.
//
// Содержимое релей не читает: в очередь кладётся уже запечатанный конверт,
// ровно тот, что ушёл бы сразу. Ключей у сервера нет и появиться не может.
//
// TTL меньше или равный нулю означает «не истекает»: потолки по количеству
// всё равно не дают очереди расти бесконечно.
type OfflineQueue struct {
	mu          sync.Mutex
	byRecipient map[string][]queued
	total       int
	nextSeq     uint64

	ttl             time.Duration
	maxPerRecipient int
	maxTotal        int

	// now подменяется в тестах: ждать сутки, чтобы проверить срок, не нужно.
	now func() time.Time
}

type queued struct {
	data      []byte
	expiresAt time.Time
	seq       uint64
}

func NewOfflineQueue(ttl time.Duration, maxPerRecipient, maxTotal int) *OfflineQueue {
	if maxPerRecipient <= 0 {
		maxPerRecipient = DefaultQueueMaxPerRecipient
	}
	if maxTotal <= 0 {
		maxTotal = DefaultQueueMaxTotal
	}

	return &OfflineQueue{
		byRecipient:     make(map[string][]queued),
		ttl:             ttl,
		maxPerRecipient: maxPerRecipient,
		maxTotal:        maxTotal,
		now:             time.Now,
	}
}

// Put оставляет конверт получателю.
//
// Переполнение решается в пользу свежего: старые сообщения вытесняются,
// потому что человек, вернувшийся через неделю, скорее ждёт последние.
// Данные не копируются: вызывающий больше их не меняет.
func (q *OfflineQueue) Put(recipient string, data []byte) {
	if recipient == "" {
		return
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	now := q.now()
	q.pruneRecipientLocked(recipient, now)

	bucket := append(q.byRecipient[recipient], q.entryLocked(data, now))
	q.total++

	if len(bucket) > q.maxPerRecipient {
		drop := len(bucket) - q.maxPerRecipient
		copy(bucket, bucket[drop:])
		// Хвост за новым срезом ещё принадлежит массиву: без обнуления
		// вытесненные конверты висели бы в памяти до перераспределения.
		clear(bucket[q.maxPerRecipient:])
		bucket = bucket[:q.maxPerRecipient]
		q.total -= drop
	}

	q.byRecipient[recipient] = bucket

	if q.total > q.maxTotal {
		q.pruneExpiredLocked(now)
		q.enforceTotalLocked()
	}
}

// Drain отдаёт накопленное по одному в порядке отправки.
//
// send возвращает false, если отдать не удалось: клиент отвалился или читает
// слишком медленно. Тогда остаток остаётся в очереди до следующего hello, а
// не теряется — сообщение могло ждать получателя сутки.
func (q *OfflineQueue) Drain(recipient string, send func(data []byte) bool) {
	if recipient == "" {
		return
	}

	for {
		entry, ok := q.takeOne(recipient)
		if !ok {
			return
		}

		if !send(entry.data) {
			q.restore(recipient, entry)
			return
		}
	}
}

// Len — сколько конвертов сейчас лежит во всей очереди.
func (q *OfflineQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()

	return q.total
}

func (q *OfflineQueue) entryLocked(data []byte, now time.Time) queued {
	q.nextSeq++
	entry := queued{data: data, seq: q.nextSeq}
	if q.ttl > 0 {
		entry.expiresAt = now.Add(q.ttl)
	}

	return entry
}

func (q *OfflineQueue) takeOne(recipient string) (queued, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	q.pruneRecipientLocked(recipient, q.now())

	bucket := q.byRecipient[recipient]
	if len(bucket) == 0 {
		return queued{}, false
	}

	entry := bucket[0]
	bucket[0] = queued{}
	q.total--
	if len(bucket) == 1 {
		delete(q.byRecipient, recipient)
	} else {
		q.byRecipient[recipient] = bucket[1:]
	}

	return entry, true
}

// restore возвращает недоставленный конверт в начало: порядок переписки
// важнее, чем порядок пополнения очереди. Срок при этом не продлевается —
// сообщение уже подождало своё.
func (q *OfflineQueue) restore(recipient string, entry queued) {
	q.mu.Lock()
	defer q.mu.Unlock()

	now := q.now()
	if q.expired(entry, now) {
		return
	}

	q.byRecipient[recipient] = append([]queued{entry}, q.byRecipient[recipient]...)
	q.total++

	if q.total > q.maxTotal {
		q.pruneExpiredLocked(now)
		q.enforceTotalLocked()
	}
}

func (q *OfflineQueue) expired(entry queued, now time.Time) bool {
	return !entry.expiresAt.IsZero() && !now.Before(entry.expiresAt)
}

func (q *OfflineQueue) pruneRecipientLocked(recipient string, now time.Time) {
	bucket, ok := q.byRecipient[recipient]
	if !ok {
		return
	}

	live := bucket[:0]
	for _, entry := range bucket {
		if q.expired(entry, now) {
			q.total--
			continue
		}
		live = append(live, entry)
	}

	clear(bucket[len(live):])

	if len(live) == 0 {
		delete(q.byRecipient, recipient)
		return
	}

	q.byRecipient[recipient] = live
}

func (q *OfflineQueue) pruneExpiredLocked(now time.Time) {
	for recipient := range q.byRecipient {
		q.pruneRecipientLocked(recipient, now)
	}
}

// enforceTotalLocked вытесняет самые старые конверты, пока очередь не
// влезет в общий потолок. Порядок внутри получателя при этом сохраняется.
func (q *OfflineQueue) enforceTotalLocked() {
	for q.total > q.maxTotal {
		oldestRecipient := ""
		var oldestSeq uint64

		for recipient, bucket := range q.byRecipient {
			if len(bucket) == 0 {
				continue
			}
			if oldestRecipient == "" || bucket[0].seq < oldestSeq {
				oldestRecipient = recipient
				oldestSeq = bucket[0].seq
			}
		}

		if oldestRecipient == "" {
			return
		}

		current := q.byRecipient[oldestRecipient]
		current[0] = queued{}
		bucket := current[1:]
		q.total--
		if len(bucket) == 0 {
			delete(q.byRecipient, oldestRecipient)
		} else {
			q.byRecipient[oldestRecipient] = bucket
		}
	}
}
