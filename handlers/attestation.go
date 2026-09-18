package handlers

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"echos-relay/config"
	"echos-relay/relay"
	"echos-relay/relay/attest"
)

// Attestation — проверка App Attest в рукопожатии и память о счётчиках.
//
// Память здесь только на время жизни процесса: релей по замыслу ничего не
// хранит. После перезапуска счётчики забываются, и первая assertion от
// каждого ключа принимается с любым значением — повтор старой assertion в
// это окно не заметить. Окно короткое, а платить за него базой не хочется;
// если релей когда-нибудь станет чем-то большим, счётчики переедут туда же,
// куда и всё остальное.
type Attestation struct {
	Policy config.AppAttestPolicy
	Opts   attest.Options

	mu       sync.Mutex
	counters map[string]uint32
}

// NewAttestation собирает проверку из конфига. Roots — для тестов; в
// проде nil, то есть корень Apple.
func NewAttestation(cfg config.Config, roots *x509.CertPool) *Attestation {
	return &Attestation{
		Policy: cfg.AppAttest,
		Opts: attest.Options{
			AppID:       cfg.AppAttestAppID,
			Environment: attest.Environment(cfg.AppAttestEnvironment),
			Roots:       roots,
		},
		counters: map[string]uint32{},
	}
}

var errAttestationRequired = errors.New("attestation required")

// Check решает судьбу hello по политике. Возвращает, считать ли ключ
// подтверждённым, и ошибку, если пускать нельзя.
func (a *Attestation) Check(hello relay.HelloPayload, nonce []byte) (bool, error) {
	if a == nil || a.Policy == config.AppAttestOff {
		return false, nil
	}
	if !hello.HasAttestation() {
		if a.Policy == config.AppAttestRequired {
			return false, errAttestationRequired
		}
		return false, nil
	}

	attested, err := a.verify(hello, nonce)
	if err != nil {
		// В optional поддельная аттестация — тоже отказ: тот, кто прислал
		// её и не прошёл, не «клиент без App Attest», а клиент, который
		// пытался выдать себя за проверенный.
		return false, err
	}
	return attested, nil
}

func (a *Attestation) verify(hello relay.HelloPayload, nonce []byte) (bool, error) {
	// Аттестация привязана к вызову, под который её делали, — он приходит
	// вместе с ней. Проверить, что вызов когда-то выдавали мы, нечем, но
	// это и не нужно: свежесть доказывает assertion под текущим.
	attestHash := sha256.Sum256(hello.AttestChallenge)
	key, err := attest.VerifyAttestation(hello.Attestation, hello.AttestKeyID, attestHash[:], a.Opts)
	if err != nil {
		return false, err
	}

	id := hex.EncodeToString(key.ID)
	a.mu.Lock()
	defer a.mu.Unlock()
	key.Counter = a.counters[id]

	clientHash := sha256.Sum256(relay.AssertionClientData(nonce, hello.PublicKey))
	key, err = attest.VerifyAssertion(hello.Assertion, clientHash[:], key, a.Opts)
	if err != nil {
		return false, fmt.Errorf("assertion: %w", err)
	}
	a.counters[id] = key.Counter
	return true, nil
}
