package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"echos-relay/config"
	"echos-relay/handlers"
	"echos-relay/relay"
	"echos-relay/relay/attest"
	"echos-relay/relay/attest/attesttest"
)

// App Attest в рукопожатии: три политики и то, как под каждую из них
// ведёт себя честный клиент, старая сборка и подделка. Аттестации
// выпускает тестовый корень — настоящих без устройства не бывает.

func startRelayWithAttest(t *testing.T, policy config.AppAttestPolicy, ca *attesttest.CA) string {
	t.Helper()

	cfg := config.Load()
	cfg.PingInterval = 100 * time.Millisecond
	cfg.PongTimeout = time.Second
	cfg.AuthTimeout = 500 * time.Millisecond
	cfg.AppAttest = policy
	cfg.AppAttestAppID = attesttest.AppID
	cfg.AppAttestEnvironment = string(attest.Development)

	ws := &handlers.WS{Hub: relay.NewHub(), Cfg: cfg, Attest: handlers.NewAttestation(cfg, ca.Pool)}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /ws", ws.Serve)

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	return "ws" + strings.TrimPrefix(server.URL, "http") + "/ws"
}

// attestedClient — приложение с ключом в Secure Enclave, которое один раз
// аттестовало его и дальше подписывает каждое подключение.
type attestedClient struct {
	name             string
	public           ed25519.PublicKey
	private          ed25519.PrivateKey
	device           *attesttest.Device
	attestation      []byte
	attestChallenge  []byte
	counter          uint32
	forgeAssertionBy *attesttest.Device // если задан — assertion подпишет чужой ключ
}

func newAttestedClient(t *testing.T, ca *attesttest.CA, name string) *attestedClient {
	t.Helper()
	public, private := keyFor(name)
	device := attesttest.NewDevice(t)

	// Аттестация делается под каким-то вызовом релея — здесь под
	// выдуманным: релей его не помнит и помнить не должен.
	challenge := []byte("challenge at first launch")
	hash := sha256.Sum256(challenge)

	return &attestedClient{
		name:            name,
		public:          public,
		private:         private,
		device:          device,
		attestation:     device.Attest(t, ca, hash[:], attesttest.Params{}),
		attestChallenge: challenge,
	}
}

func (c *attestedClient) introduce(t *testing.T, conn *websocket.Conn) {
	t.Helper()

	challenge := receiveKind(t, conn, relay.KindChallenge)
	c.counter++

	signer := c.device
	if c.forgeAssertionBy != nil {
		signer = c.forgeAssertionBy
	}
	clientHash := sha256.Sum256(relay.AssertionClientData(challenge.Payload, c.public))

	payload, err := json.Marshal(relay.HelloPayload{
		PublicKey:       c.public,
		Signature:       ed25519.Sign(c.private, challenge.Payload),
		AttestKeyID:     c.device.KeyID,
		Attestation:     c.attestation,
		AttestChallenge: c.attestChallenge,
		Assertion:       signer.Assert(t, clientHash[:], c.counter, ""),
	})
	if err != nil {
		t.Fatal(err)
	}
	send(t, conn, relay.Envelope{Kind: relay.KindHello, Sender: c.name, Payload: payload})
}

func expectDropped(t *testing.T, conn *websocket.Conn, why string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, _, err := conn.Read(ctx); err == nil {
		t.Fatalf("%s — а клиент остался на связи", why)
	}
}

func attestedFlag(t *testing.T, conn *websocket.Conn, id string) bool {
	t.Helper()
	for _, p := range presenceOf(t, conn) {
		if p.ID == id {
			return p.Attested
		}
	}
	t.Fatalf("%s нет в списке", id)
	return false
}

// --- off ------------------------------------------------------------------

func TestAttestOff_IgnoresAttestationEvenIfSent(t *testing.T) {
	ca := attesttest.NewCA(t)
	url := startRelayWithAttest(t, config.AppAttestOff, ca)

	alice := newAttestedClient(t, ca, "Alice")
	conn := dial(t, url)
	alice.introduce(t, conn)

	if attestedFlag(t, conn, fingerprintOf("Alice")) {
		t.Fatal("в off релей не проверяет и не должен ничего отмечать")
	}
}

// --- optional -------------------------------------------------------------

func TestAttestOptional_PlainClientStillJoins(t *testing.T) {
	// Старая сборка и cmd/peer: без App Attest, как раньше.
	ca := attesttest.NewCA(t)
	url := startRelayWithAttest(t, config.AppAttestOptional, ca)

	conn := dial(t, url)
	introduce(t, conn, "Bob")

	if attestedFlag(t, conn, fingerprintOf("Bob")) {
		t.Fatal("клиент без аттестации не может быть отмечен проверенным")
	}
}

func TestAttestOptional_AttestedClientIsMarked(t *testing.T) {
	ca := attesttest.NewCA(t)
	url := startRelayWithAttest(t, config.AppAttestOptional, ca)

	alice := newAttestedClient(t, ca, "Alice")
	conn := dial(t, url)
	alice.introduce(t, conn)

	if !attestedFlag(t, conn, fingerprintOf("Alice")) {
		t.Fatal("аттестованный клиент должен быть отмечен в присутствии")
	}
}

func TestAttestOptional_ForgedAttestationIsDropped(t *testing.T) {
	// Тот, кто прислал аттестацию и не прошёл, — не «клиент без App
	// Attest», а клиент, который пытался выдать себя за проверенный.
	ours, theirs := attesttest.NewCA(t), attesttest.NewCA(t)
	url := startRelayWithAttest(t, config.AppAttestOptional, ours)

	mallory := newAttestedClient(t, theirs, "Mallory")
	conn := dial(t, url)
	mallory.introduce(t, conn)

	expectDropped(t, conn, "аттестация от чужого корня")
}

func TestAttestOptional_OtherPeopleSeeTheMark(t *testing.T) {
	ca := attesttest.NewCA(t)
	url := startRelayWithAttest(t, config.AppAttestOptional, ca)

	alice := newAttestedClient(t, ca, "Alice")
	aliceConn := dial(t, url)
	alice.introduce(t, aliceConn)
	presenceOf(t, aliceConn)

	bobConn := dial(t, url)
	introduce(t, bobConn, "Bob")

	if !attestedFlag(t, bobConn, fingerprintOf("Alice")) {
		t.Fatal("отметка нужна собеседникам, а не только самому клиенту")
	}
}

// --- required -------------------------------------------------------------

func TestAttestRequired_PlainClientIsDropped(t *testing.T) {
	ca := attesttest.NewCA(t)
	url := startRelayWithAttest(t, config.AppAttestRequired, ca)

	conn := dial(t, url)
	introduce(t, conn, "Bob")

	expectDropped(t, conn, "в required без аттестации")
}

func TestAttestRequired_AttestedClientJoins(t *testing.T) {
	ca := attesttest.NewCA(t)
	url := startRelayWithAttest(t, config.AppAttestRequired, ca)

	alice := newAttestedClient(t, ca, "Alice")
	conn := dial(t, url)
	alice.introduce(t, conn)

	if !attestedFlag(t, conn, fingerprintOf("Alice")) {
		t.Fatal("аттестованный клиент не прошёл")
	}
}

func TestAttestRequired_AssertionByAnotherDeviceIsDropped(t *testing.T) {
	// Аттестация настоящая — украдена у честного устройства, — но
	// assertion под текущий вызов подписать нечем: закрытый ключ остался
	// в чужом Secure Enclave.
	ca := attesttest.NewCA(t)
	url := startRelayWithAttest(t, config.AppAttestRequired, ca)

	alice := newAttestedClient(t, ca, "Alice")
	alice.forgeAssertionBy = attesttest.NewDevice(t)
	conn := dial(t, url)
	alice.introduce(t, conn)

	expectDropped(t, conn, "assertion чужим ключом")
}

func TestAttestRequired_AssertionVouchesForThisIdentityKey(t *testing.T) {
	// Assertion подписана под вызов и ключ личности вместе. Подменить
	// личность, оставив чужую assertion, нельзя.
	ca := attesttest.NewCA(t)
	url := startRelayWithAttest(t, config.AppAttestRequired, ca)

	alice := newAttestedClient(t, ca, "Alice")
	conn := dial(t, url)

	challenge := receiveKind(t, conn, relay.KindChallenge)
	otherPublic, otherPrivate := keyFor("Eve")
	clientHash := sha256.Sum256(relay.AssertionClientData(challenge.Payload, alice.public))
	payload, _ := json.Marshal(relay.HelloPayload{
		PublicKey:       otherPublic,
		Signature:       ed25519.Sign(otherPrivate, challenge.Payload),
		AttestKeyID:     alice.device.KeyID,
		Attestation:     alice.attestation,
		AttestChallenge: alice.attestChallenge,
		Assertion:       alice.device.Assert(t, clientHash[:], 1, ""),
	})
	send(t, conn, relay.Envelope{Kind: relay.KindHello, Sender: "Eve", Payload: payload})

	expectDropped(t, conn, "assertion за чужой ключ личности")
}

func TestAttestRequired_ReconnectNeedsAFreshAssertion(t *testing.T) {
	// Второе подключение — новый вызов и счётчик выше. Та же assertion
	// не подошла бы дважды, а свежая проходит.
	ca := attesttest.NewCA(t)
	url := startRelayWithAttest(t, config.AppAttestRequired, ca)

	alice := newAttestedClient(t, ca, "Alice")
	first := dial(t, url)
	alice.introduce(t, first)
	presenceOf(t, first)
	first.Close(websocket.StatusNormalClosure, "")

	second := dial(t, url)
	alice.introduce(t, second)

	if !attestedFlag(t, second, fingerprintOf("Alice")) {
		t.Fatal("переподключение с новой assertion должно проходить")
	}
}

func TestAttestRequired_ReplayedCounterIsDropped(t *testing.T) {
	// Клиент, который не увеличил счётчик, шлёт старую assertion —
	// или её переигрывает кто-то, кто её подслушал.
	ca := attesttest.NewCA(t)
	url := startRelayWithAttest(t, config.AppAttestRequired, ca)

	alice := newAttestedClient(t, ca, "Alice")
	first := dial(t, url)
	alice.introduce(t, first)
	presenceOf(t, first)
	first.Close(websocket.StatusNormalClosure, "")

	alice.counter-- // introduce снова поднимет до того же значения
	second := dial(t, url)
	alice.introduce(t, second)

	expectDropped(t, second, "assertion с тем же счётчиком")
}
