package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"

	"echos-relay/relay"
)

// fixedPair — пара с детерминированными ключами, включая сессионные, —
// чтобы вектор для Swift-теста воспроизводился.
func fixedPair(t *testing.T) (alice, bob identity) {
	t.Helper()
	alice = identityFor("Alice")
	alice.session = agreementFor("session:Alice")
	bob = identityFor("Bob")
	bob.session = agreementFor("session:Bob")
	return alice, bob
}

func participantOf(i identity, name string) relay.Participant {
	return relay.Participant{
		ID:             i.fingerprint(),
		Name:           name,
		PublicKey:      i.public,
		AgreementKey:   i.agreement.public(),
		AgreementProof: i.agreement.proof(i.private),
		SessionKey:     i.session.public(),
		SessionProof:   i.session.sessionProof(i.private),
	}
}

func cipherBetween(t *testing.T, me, them identity) *conversationCipher {
	t.Helper()
	theirKeys, err := verifiedPeer(participantOf(them, "them"))
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := newConversationCipher(me.agreement, me.session, me.fingerprint(), theirKeys, them.fingerprint())
	if err != nil {
		t.Fatal(err)
	}
	return cipher
}

func TestBothSidesDeriveTheSameKey(t *testing.T) {
	alice, bob := fixedPair(t)
	aliceSide := cipherBetween(t, alice, bob)
	bobSide := cipherBetween(t, bob, alice)

	sealed, err := aliceSide.seal(Message{Text: "привет"}, kindMessage, alice.fingerprint(), bob.fingerprint())
	if err != nil {
		t.Fatal(err)
	}

	var opened Message
	if err := bobSide.open(sealed, kindMessage, alice.fingerprint(), bob.fingerprint(), &opened); err != nil {
		t.Fatalf("Bob could not open: %v", err)
	}
	if opened.Text != "привет" {
		t.Fatalf("got %q", opened.Text)
	}

	// Отражённый конверт не откроется: направление входит в проверку.
	if err := aliceSide.open(sealed, kindMessage, bob.fingerprint(), alice.fingerprint(), &opened); err == nil {
		t.Fatal("reflected envelope must not open")
	}
}

// Новая сессия — новый ключ: записанное в прошлой не открыть.
func TestNewSessionCannotOpenThePreviousOne(t *testing.T) {
	alice, bob := fixedPair(t)
	recorded, _ := cipherBetween(t, alice, bob).seal(Message{Text: "что было"}, kindMessage, alice.fingerprint(), bob.fingerprint())

	alice.session = freshAgreement()
	bob.session = freshAgreement()
	later := cipherBetween(t, bob, alice)

	var opened Message
	if err := later.open(recorded, kindMessage, alice.fingerprint(), bob.fingerprint(), &opened); err == nil {
		t.Fatal("past session must stay closed")
	}
}

// Росчерк, выданный за сообщение, не открывается: род входит в проверку.
func TestKindIsPartOfTheSeal(t *testing.T) {
	alice, bob := fixedPair(t)
	aliceSide := cipherBetween(t, alice, bob)
	bobSide := cipherBetween(t, bob, alice)

	sealed, _ := aliceSide.seal(Stroke{Author: alice.fingerprint()}, kindStroke, alice.fingerprint(), bob.fingerprint())

	var asMessage Message
	if err := bobSide.open(sealed, kindMessage, alice.fingerprint(), bob.fingerprint(), &asMessage); err == nil {
		t.Fatal("stroke must not open as a message")
	}
	var asStroke Stroke
	if err := bobSide.open(sealed, kindStroke, alice.fingerprint(), bob.fingerprint(), &asStroke); err != nil {
		t.Fatalf("stroke must open as a stroke: %v", err)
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

func TestSwappedSessionKeyIsRejected(t *testing.T) {
	_, bob := fixedPair(t)

	swapped := participantOf(bob, "Bob")
	swapped.SessionKey = freshAgreement().public()

	if _, err := verifiedPeer(swapped); err == nil {
		t.Fatal("session key without Bob's signature must be rejected")
	}
}

// Подпись под статическим ключом не годится под сессионный: префиксы разные.
func TestAgreementProofDoesNotProveASessionKey(t *testing.T) {
	_, bob := fixedPair(t)

	confused := participantOf(bob, "Bob")
	confused.SessionKey = confused.AgreementKey
	confused.SessionProof = confused.AgreementProof

	if _, err := verifiedPeer(confused); err == nil {
		t.Fatal("agreement proof must not pass as a session proof")
	}
}

func TestParticipantWithoutKeysIsRejected(t *testing.T) {
	if _, err := verifiedPeer(relay.Participant{ID: "0123456789abcdef", Name: "Старая"}); err == nil {
		t.Fatal("participant without keys must be rejected")
	}
}

func TestParticipantWithoutSessionKeyIsRejected(t *testing.T) {
	_, bob := fixedPair(t)
	old := participantOf(bob, "Bob")
	old.SessionKey, old.SessionProof = nil, nil

	if _, err := verifiedPeer(old); err == nil {
		t.Fatal("participant without a session key must be rejected")
	}
}

// TestVectorForSwift печатает вектор для ConversationCipherTests в приложении.
// Запускать руками: go test ./cmd/peer -run TestVectorForSwift -v
//
// Ключи здесь сырые, чтобы Swift мог собрать те же самые личности и сессии.
func TestVectorForSwift(t *testing.T) {
	alice, bob := fixedPair(t)

	sealed, err := cipherBetween(t, alice, bob).seal(Message{
		ID:         "00000000-0000-0000-0000-000000000001",
		Text:       "из Go в Swift",
		SenderName: "Alice",
		Timestamp:  1_700_000_000,
	}, kindMessage, alice.fingerprint(), bob.fingerprint())
	if err != nil {
		t.Fatal(err)
	}

	var payload sealedPayload
	json.Unmarshal(sealed, &payload)

	b64 := base64.StdEncoding.EncodeToString
	fmt.Println("aliceSigningSeed:", b64(alice.private.Seed()))
	fmt.Println("aliceAgreementSeed:", b64(alice.agreement.private.Bytes()))
	fmt.Println("aliceSessionSeed:", b64(alice.session.private.Bytes()))
	fmt.Println("bobSigningSeed:", b64(bob.private.Seed()))
	fmt.Println("bobAgreementSeed:", b64(bob.agreement.private.Bytes()))
	fmt.Println("bobSessionSeed:", b64(bob.session.private.Bytes()))
	fmt.Println("aliceFingerprint:", alice.fingerprint())
	fmt.Println("bobFingerprint:", bob.fingerprint())
	fmt.Println("box:", b64(payload.Box))
}
