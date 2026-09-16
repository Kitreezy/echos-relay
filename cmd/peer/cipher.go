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
// Ключ пары выводится из X25519 через HKDF-SHA256 с фиксированной солью и
// адресами в отсортированном порядке, сообщение запечатывается AES-GCM, а
// направление входит в дополнительные данные. Константы должны совпадать
// с ConversationCipher.swift байт в байт.

const (
	bindingPrefix = "echos/agreement-key/v1:"
	hkdfSalt      = "echos/e2e/v1"
	sealedVersion = 1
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

// conversationCipher — ключ переписки с одним собеседником.
type conversationCipher struct {
	aead cipher.AEAD
}

// verifiedPeer проверяет ключи из присутствия так же, как приложение:
// ключи разбираются, подпись под ключом соглашения сходится, отпечаток
// совпадает с адресом.
func verifiedPeer(participant relay.Participant) (*ecdh.PublicKey, error) {
	if len(participant.PublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("нет подписывающего ключа")
	}
	if fp := fingerprintOfKey(participant.PublicKey); fp != participant.ID {
		return nil, fmt.Errorf("ключ не от этого адреса: %s ≠ %s", fp, participant.ID)
	}

	key, err := ecdh.X25519().NewPublicKey(participant.AgreementKey)
	if err != nil {
		return nil, errors.New("нет ключа соглашения")
	}

	binding := append([]byte(bindingPrefix), participant.AgreementKey...)
	if !ed25519.Verify(ed25519.PublicKey(participant.PublicKey), binding, participant.AgreementProof) {
		return nil, errors.New("ключ соглашения не подтверждён подписью")
	}

	return key, nil
}

func fingerprintOfKey(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:8])
}

func newConversationCipher(mine agreement, myFingerprint string,
	theirs *ecdh.PublicKey, theirFingerprint string) (*conversationCipher, error) {
	secret, err := mine.private.ECDH(theirs)
	if err != nil {
		return nil, err
	}

	pair := []string{myFingerprint, theirFingerprint}
	sort.Strings(pair)

	key, err := hkdf.Key(sha256.New, secret, []byte(hkdfSalt), strings.Join(pair, "|"), 32)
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

func associatedData(sender, recipient string) []byte {
	return []byte("echos/message/v1:" + sender + ">" + recipient)
}

func (c *conversationCipher) seal(value any, sender, recipient string) ([]byte, error) {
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
	box := c.aead.Seal(nonce, nonce, plaintext, associatedData(sender, recipient))

	return json.Marshal(sealedPayload{Version: sealedVersion, Box: box})
}

func (c *conversationCipher) open(payload []byte, sender, recipient string, into any) error {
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
		associatedData(sender, recipient))
	if err != nil {
		return err
	}

	return json.Unmarshal(plaintext, into)
}
