package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"

	"echos-relay/relay"
)

// Пара с детерминированными ключами — чтобы вектор для Swift-теста
// воспроизводился.
func fixedPair(t *testing.T) (alice, bob identity) {
	t.Helper()
	return identityFor("Alice"), identityFor("Bob")
}

func participantOf(i identity, name string) relay.Participant {
	return relay.Participant{
		ID:             i.fingerprint(),
		Name:           name,
		PublicKey:      i.public,
		AgreementKey:   i.agreement.public(),
		AgreementProof: i.agreement.proof(i.private),
	}
}

func TestBothSidesDeriveTheSameKey(t *testing.T) {
	alice, bob := fixedPair(t)

	bobKey, err := verifiedPeer(participantOf(bob, "Bob"))
	if err != nil {
		t.Fatal(err)
	}
	aliceKey, err := verifiedPeer(participantOf(alice, "Alice"))
	if err != nil {
		t.Fatal(err)
	}

	aliceSide, _ := newConversationCipher(alice.agreement, alice.fingerprint(), bobKey, bob.fingerprint())
	bobSide, _ := newConversationCipher(bob.agreement, bob.fingerprint(), aliceKey, alice.fingerprint())

	sealed, err := aliceSide.seal(Message{Text: "привет"}, alice.fingerprint(), bob.fingerprint())
	if err != nil {
		t.Fatal(err)
	}

	var opened Message
	if err := bobSide.open(sealed, alice.fingerprint(), bob.fingerprint(), &opened); err != nil {
		t.Fatalf("Bob could not open: %v", err)
	}
	if opened.Text != "привет" {
		t.Fatalf("got %q", opened.Text)
	}

	// Отражённый конверт не откроется: направление входит в проверку.
	if err := aliceSide.open(sealed, bob.fingerprint(), alice.fingerprint(), &opened); err == nil {
		t.Fatal("reflected envelope must not open")
	}
}

func TestSwappedAgreementKeyIsRejected(t *testing.T) {
	_, bob := fixedPair(t)
	mallory := identityFor("Mallory")

	swapped := participantOf(bob, "Bob")
	swapped.AgreementKey = mallory.agreement.public()

	if _, err := verifiedPeer(swapped); err == nil {
		t.Fatal("agreement key of another identity must be rejected")
	}
}

func TestParticipantWithoutKeysIsRejected(t *testing.T) {
	if _, err := verifiedPeer(relay.Participant{ID: "0123456789abcdef", Name: "Старая"}); err == nil {
		t.Fatal("participant without keys must be rejected")
	}
}

// TestVectorForSwift печатает вектор для ConversationCipherTests в приложении.
// Запускать руками: go test ./cmd/peer -run TestVectorForSwift -v
//
// Ключи здесь сырые, чтобы Swift мог собрать те же самые личности.
func TestVectorForSwift(t *testing.T) {
	alice, bob := fixedPair(t)

	bobKey, _ := verifiedPeer(participantOf(bob, "Bob"))
	aliceSide, _ := newConversationCipher(alice.agreement, alice.fingerprint(), bobKey, bob.fingerprint())

	sealed, err := aliceSide.seal(Message{
		ID:         "00000000-0000-0000-0000-000000000001",
		Text:       "из Go в Swift",
		SenderName: "Alice",
		Timestamp:  1_700_000_000,
	}, alice.fingerprint(), bob.fingerprint())
	if err != nil {
		t.Fatal(err)
	}

	var payload sealedPayload
	json.Unmarshal(sealed, &payload)

	seedA := sha256.Sum256([]byte("echos-peer:Alice"))
	seedB := sha256.Sum256([]byte("echos-peer:Bob"))
	agrA := sha256.Sum256([]byte("echos-peer-agreement:Alice"))
	agrB := sha256.Sum256([]byte("echos-peer-agreement:Bob"))

	_ = ed25519.NewKeyFromSeed
	_ = ecdh.X25519

	fmt.Println("aliceSigningSeed:", base64.StdEncoding.EncodeToString(seedA[:]))
	fmt.Println("aliceAgreementSeed:", base64.StdEncoding.EncodeToString(agrA[:]))
	fmt.Println("bobSigningSeed:", base64.StdEncoding.EncodeToString(seedB[:]))
	fmt.Println("bobAgreementSeed:", base64.StdEncoding.EncodeToString(agrB[:]))
	fmt.Println("aliceFingerprint:", alice.fingerprint())
	fmt.Println("bobFingerprint:", bob.fingerprint())
	fmt.Println("box:", base64.StdEncoding.EncodeToString(payload.Box))
}
