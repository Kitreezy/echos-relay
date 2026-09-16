package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"echos-relay/relay"
)

// Шифрование переписки — то же, что в приложении, иначе оно не прочитает.
//
// Ключ пары выводится через HKDF-SHA256 из двух секретов X25519 —
// сессионного и статического, — с фиксированной солью и адресами в
// отсортированном порядке; сообщение запечатывается AES-GCM, а направление
// входит в дополнительные данные. Константы должны совпадать с
// ConversationCipher.swift байт в байт.

const (
	bindingPrefix = "echos/agreement-key/v1:"
	sessionPrefix = "echos/session-key/v1:"
	hkdfSalt      = "echos/e2e/v2"
	sealedVersion = 2
)

// sealedPayload — то, что лежит в конверте вместо открытого сообщения.
type sealedPayload struct {
	Version int    `json:"version"`
	Box     []byte `json:"box"`
}

// agreement — ключ соглашения и его привязка к подписывающему.
type agreement struct {
	private *ecdh.PrivateKey
}

func agreementFor(seedName string) agreement {
	seed := sha256.Sum256([]byte("echos-peer-agreement:" + seedName))
	private, err := ecdh.X25519().NewPrivateKey(seed[:])
	if err != nil {
		panic(err) // 32 байта для X25519 годятся всегда
	}
	return agreement{private: private}
}

func freshAgreement() agreement {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return agreement{private: private}
}

func (a agreement) public() []byte {
	return a.private.PublicKey().Bytes()
}

// proof — подпись под ключом соглашения подписывающим ключом.
func (a agreement) proof(signing ed25519.PrivateKey) []byte {
	return ed25519.Sign(signing, append([]byte(bindingPrefix), a.public()...))
}

// sessionProof — та же привязка, но со своим префиксом: подпись под
// статическим ключом не должна сходить за подпись под сессионным.
func (a agreement) sessionProof(signing ed25519.PrivateKey) []byte {
	return ed25519.Sign(signing, append([]byte(sessionPrefix), a.public()...))
}

// verifiedPeerKeys — оба ключа собеседника после проверки.
type verifiedPeerKeys struct {
	agreement *ecdh.PublicKey
	session   *ecdh.PublicKey
}

// conversationCipher — ключ переписки с одним собеседником.
type conversationCipher struct {
	aead cipher.AEAD
}

// verifiedPeer проверяет ключи из присутствия так же, как приложение:
// ключи разбираются, подпись под ключом соглашения сходится, отпечаток
// совпадает с адресом.
func verifiedPeer(participant relay.Participant) (*verifiedPeerKeys, error) {
	if len(participant.PublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("нет подписывающего ключа")
	}
	if fp := fingerprintOfKey(participant.PublicKey); fp != participant.ID {
		return nil, fmt.Errorf("ключ не от этого адреса: %s ≠ %s", fp, participant.ID)
	}
	signing := ed25519.PublicKey(participant.PublicKey)

	agreement, err := ecdh.X25519().NewPublicKey(participant.AgreementKey)
	if err != nil {
		return nil, errors.New("нет ключа соглашения")
	}
	binding := append([]byte(bindingPrefix), participant.AgreementKey...)
	if !ed25519.Verify(signing, binding, participant.AgreementProof) {
		return nil, errors.New("ключ соглашения не подтверждён подписью")
	}

	session, err := ecdh.X25519().NewPublicKey(participant.SessionKey)
	if err != nil {
		return nil, errors.New("нет сессионного ключа")
	}
	sessionBinding := append([]byte(sessionPrefix), participant.SessionKey...)
	if !ed25519.Verify(signing, sessionBinding, participant.SessionProof) {
		return nil, errors.New("сессионный ключ не подтверждён подписью")
	}

	return &verifiedPeerKeys{agreement: agreement, session: session}, nil
}

func fingerprintOfKey(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:8])
}

// newConversationCipher выводит ключ на сессию. Порядок секретов
// фиксирован: сессионный, потом статический — как в приложении.
func newConversationCipher(mine agreement, mySession agreement, myFingerprint string,
	theirs *verifiedPeerKeys, theirFingerprint string) (*conversationCipher, error) {
	ephemeral, err := mySession.private.ECDH(theirs.session)
	if err != nil {
		return nil, err
	}
	longTerm, err := mine.private.ECDH(theirs.agreement)
	if err != nil {
		return nil, err
	}

	pair := []string{myFingerprint, theirFingerprint}
	sort.Strings(pair)

	key, err := hkdf.Key(sha256.New, append(ephemeral, longTerm...), []byte(hkdfSalt), strings.Join(pair, "|"), 32)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	return &conversationCipher{aead: aead}, nil
}

// Род содержимого входит в проверяемые данные — как в приложении.
const (
	kindMessage = "message"
	kindStroke  = "stroke"
	kindWall    = "wall"
)

func associatedData(kind, sender, recipient string) []byte {
	return []byte("echos/" + kind + "/v1:" + sender + ">" + recipient)
}

func (c *conversationCipher) seal(value any, kind, sender, recipient string) ([]byte, error) {
	plaintext, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	// CryptoKit хранит combined как nonce + шифртекст + тег; Seal в Go
	// отдаёт шифртекст + тег, nonce приписываем спереди сами.
	box := c.aead.Seal(nonce, nonce, plaintext, associatedData(kind, sender, recipient))

	return json.Marshal(sealedPayload{Version: sealedVersion, Box: box})
}

func (c *conversationCipher) open(payload []byte, kind, sender, recipient string, into any) error {
	var sealed sealedPayload
	if err := json.Unmarshal(payload, &sealed); err != nil {
		return err
	}
	if sealed.Version != sealedVersion {
		return fmt.Errorf("неизвестная версия %d", sealed.Version)
	}

	size := c.aead.NonceSize()
	if len(sealed.Box) < size {
		return errors.New("конверт короче nonce")
	}

	plaintext, err := c.aead.Open(nil, sealed.Box[:size], sealed.Box[size:],
		associatedData(kind, sender, recipient))
	if err != nil {
		return err
	}

	return json.Unmarshal(plaintext, into)
}
