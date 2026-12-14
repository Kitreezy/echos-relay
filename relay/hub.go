package relay

import (
	"context"
	"log"
	"slices"
	"strings"
	"sync"
	"time"
)

// Client — одно подключение.
//
// Писать в вебсокет из нескольких горутин нельзя, поэтому у каждого клиента
// своя очередь и свой писатель: все, кто хочет что-то отправить, кладут в
// канал, а достаёт из него один.
type Client struct {
	ID   uint64
	Send chan []byte

	// Nonce — что этот клиент должен подписать. Своя строка на каждое
	// подключение, поэтому лежит здесь, а не в хабе.
	Nonce []byte

	mu          sync.RWMutex
	name        string
	fingerprint string
	keys        KeyBundle
}

// KeyBundle — открытые ключи клиента, как он их прислал в hello.
type KeyBundle struct {
	PublicKey      []byte
	AgreementKey   []byte
	AgreementProof []byte
	SessionKey     []byte
	SessionProof   []byte
}

func (c *Client) Name() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.name
}

// Fingerprint — отпечаток ключа, которым клиент подтвердил имя.
func (c *Client) Fingerprint() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.fingerprint
}

// Keys — ключи, которыми клиент представился.
func (c *Client) Keys() KeyBundle {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.keys
}

func (c *Client) setIdentity(name, fingerprint string, keys KeyBundle) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.name = name
	c.fingerprint = fingerprint
	c.keys = keys
}

// HasIntroduced — клиент прислал hello и подпись сошлась. До этого мы не
// знаем, от кого сообщения, и не обслуживаем его.
func (c *Client) HasIntroduced() bool {
	return c.Name() != ""
}

// Hub — все, кто сейчас в комнате.
//
// Состояние держится в памяти: релей ничего не хранит и не переживает
// перезапуск. Отсюда же и потолок — один инстанс. Когда понадобится второй,
// присутствие придётся выносить в Redis, иначе половина собеседников не
// увидит другую.
type Hub struct {
	mu      sync.RWMutex
	clients map[uint64]*Client
	lastID  uint64

	// queue — сообщения тем, кого сейчас нет. Единственное, что переживает
	// уход клиента; перезапуск сервера она не переживает, как и всё здесь.
	queue *OfflineQueue

	// sendQueueSize — насколько клиент может отстать, прежде чем его отключат.
	sendQueueSize int
}

// queuedDeliveryTimeout — сколько ждём, пока клиент разберёт накопленное.
//
// Дольше держать нельзя: это время соединение не читает входящее, а
// остаток всё равно вернётся в очередь до следующего hello.
const queuedDeliveryTimeout = 2 * time.Second

func NewHub() *Hub {
	return NewHubWithQueue(NewOfflineQueue(
		DefaultQueueTTL,
		DefaultQueueMaxPerRecipient,
		DefaultQueueMaxTotal,
	))
}

func NewHubWithQueue(queue *OfflineQueue) *Hub {
	return &Hub{
		clients:       make(map[uint64]*Client),
		queue:         queue,
		sendQueueSize: 32,
	}
}

// Register закрепляет за клиентом его личность.
//
// Реестра имён здесь нет и не нужно: адресуют по отпечатку ключа, а имя —
// подпись на экране. Два человека могут называться одинаково, и ничего от
// этого не сломается: конверт всё равно уйдёт тому, чей отпечаток указан.
//
// Подпись под nonce к этому моменту уже проверена.
func (h *Hub) Register(name string, keys KeyBundle, client *Client) {
	client.setIdentity(name, Fingerprint(keys.PublicKey), keys)
}

func (h *Hub) Add() *Client {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.lastID++
	client := &Client{
		ID:   h.lastID,
		Send: make(chan []byte, h.sendQueueSize),
	}
	h.clients[client.ID] = client

	return client
}

func (h *Hub) Remove(client *Client) {
	h.mu.Lock()
	_, exists := h.clients[client.ID]
	delete(h.clients, client.ID)
	h.mu.Unlock()

	if !exists {
		return
	}

	close(client.Send)

	if client.HasIntroduced() {
		log.Printf("'%s' left (%s)", client.Name(), client.Fingerprint())
		h.BroadcastPresence()
	}
}

// Presence — представившиеся, по отпечатку.
//
// Порядок стабильный намеренно: клиент сравнивает списки, чтобы не дёргать
// UI на одинаковых обновлениях, а со случайным порядком это не работает.
// Сортировка по отпечатку, а не по имени: имена могут совпадать.
func (h *Hub) Presence() []Participant {
	h.mu.RLock()
	defer h.mu.RUnlock()

	seen := make(map[string]bool, len(h.clients))
	participants := make([]Participant, 0, len(h.clients))

	for _, client := range h.clients {
		fingerprint := client.Fingerprint()

		// Один ключ может держать два соединения разом: старое ещё не убрано,
		// а клиент уже переподключился. В списке это один человек.
		if fingerprint == "" || seen[fingerprint] {
			continue
		}

		seen[fingerprint] = true
		keys := client.Keys()
		participants = append(participants, Participant{
			ID:             fingerprint,
			Name:           client.Name(),
			PublicKey:      keys.PublicKey,
			AgreementKey:   keys.AgreementKey,
			AgreementProof: keys.AgreementProof,
			SessionKey:     keys.SessionKey,
			SessionProof:   keys.SessionProof,
		})
	}

	slices.SortFunc(participants, func(a, b Participant) int {
		return strings.Compare(a.ID, b.ID)
	})

	return participants
}

func (h *Hub) BroadcastPresence() {
	envelope, err := PresenceEnvelope(h.Presence())
	if err != nil {
		log.Printf("presence encode failed: %v", err)
		return
	}

	data, err := envelope.Encode()
	if err != nil {
		log.Printf("presence encode failed: %v", err)
		return
	}

	h.mu.RLock()
	defer h.mu.RUnlock()

	for _, client := range h.clients {
		if client.HasIntroduced() {
			h.enqueue(client, data)
		}
	}
}

// Relay пересылает конверт всем, кроме отправителя.
func (h *Hub) Relay(data []byte, from *Client) {
	h.mu.RLock()
	defer h.mu.RUnlock()

	for _, client := range h.clients {
		if client.ID != from.ID && client.HasIntroduced() {
			h.enqueue(client, data)
		}
	}
}

// RelayTo отправляет конверт одному получателю — по отпечатку его ключа.
//
// Если такого отпечатка на релее нет, возвращает false: что с конвертом
// делать дальше, решает вызывающий. Сообщения он оставляет в очереди, а
// остальное живёт одним моментом и пропадает.
//
// Отправляется всем соединениям с этим отпечатком, а не первому попавшемуся:
// в момент переподключения их бывает два, и угадывать живое незачем.
func (h *Hub) RelayTo(data []byte, recipient string, from *Client) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()

	delivered := false

	for _, client := range h.clients {
		if client.ID != from.ID && client.Fingerprint() == recipient {
			h.enqueue(client, data)
			delivered = true
		}
	}

	return delivered
}

// Queue оставляет конверт получателю, которого сейчас нет на релее.
func (h *Hub) Queue(recipient string, data []byte) {
	h.queue.Put(recipient, data)
}

// DeliverQueued отдаёт накопленное клиенту, который только что представился.
//
// Вызывать строго после BroadcastPresence: собеседник должен сначала узнать
// ключи всех, кто на связи, иначе не сможет открыть пришедшие сообщения.
//
// Отдача идёт по одному и ждёт места в канале: потерять сообщение, которое
// человек ждал сутки, хуже, чем задержать чтение этого соединения. Если
// клиент за это время не разобрал очередь, остаток вернётся в неё и будет
// ждать следующего подключения.
func (h *Hub) DeliverQueued(ctx context.Context, client *Client) {
	recipient := client.Fingerprint()

	h.queue.Drain(recipient, func(data []byte) bool {
		select {
		case client.Send <- data:
			return true

		case <-ctx.Done():
			return false

		case <-time.After(queuedDeliveryTimeout):
			log.Printf("'%s' is too slow for queued delivery, keeping the rest",
				client.Name())
			return false
		}
	})
}

// enqueue кладёт в очередь клиента, не блокируясь.
//
// Если очередь переполнена, клиент не успевает читать — рассылка не должна
// вставать из-за одного отстающего. Такое подключение просто закрывается,
// клиент переподключится сам.
func (h *Hub) enqueue(client *Client, data []byte) {
	select {
	case client.Send <- data:
	default:
		log.Printf("'%s' is too slow, dropping connection", client.Name())
	}
}
