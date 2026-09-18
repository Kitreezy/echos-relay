// Package attest проверяет, что ключ создало наше приложение на настоящем
// устройстве Apple, а не скрипт с любым Ed25519-ключом в кармане.
//
// Схема App Attest в двух шагах. Один раз за жизнь ключа приложение просит
// Secure Enclave создать пару P-256 и получает у Apple аттестацию: цепочку
// сертификатов до корня Apple, в листе которой лежит хэш от того, что
// приложение хотело привязать к ключу. Дальше на каждое подключение
// приложение подписывает этим ключом assertion — тем же ключом, но уже без
// участия Apple. Сервер проверяет аттестацию, запоминает открытый ключ и
// затем сверяет с ним каждую assertion.
//
// Формат описан у Apple в «Validating apps that connect to your server»;
// имена полей и порядок проверок здесь повторяют тот документ, чтобы его
// можно было читать рядом с кодом.
package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	_ "embed"

	"github.com/fxamacker/cbor/v2"
)

//go:embed apple_root.pem
var appleRootPEM []byte

// AppleRoot — корень Apple App Attestation Root CA, снятый с
// apple.com/certificateauthority. Срок — до марта 2045.
func AppleRoot() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(appleRootPEM)
	return pool
}

// AppleRootCertificate — тот же корень как сертификат: посмотреть, кто он
// и до какого числа действует.
func AppleRootCertificate() (*x509.Certificate, error) {
	block, _ := pem.Decode(appleRootPEM)
	if block == nil {
		return nil, errors.New("attest: embedded root is not PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

// Environment — какой Apple выдал аттестацию. В сборке из Xcode ключи
// аттестуются в development и к production-корню не подходят: aaguid в
// authData у них другой, и проверка обязана их различать.
type Environment string

const (
	Development Environment = "development"
	Production  Environment = "production"
)

// AAGUID — шестнадцать байт в authData, по которым видно среду.
func (e Environment) AAGUID() []byte {
	if e == Development {
		return []byte("appattestdevelop")
	}
	return append([]byte("appattest"), 0, 0, 0, 0, 0, 0, 0)
}

// Options — чему верить.
type Options struct {
	// AppID — TEAMID.bundle.id. Хэш от него лежит в authData, и аттестация
	// чужого приложения, даже настоящая, к нашему не подойдёт.
	AppID string

	Environment Environment

	// Roots — доверенные корни. По умолчанию корень Apple; тесты подставляют
	// свой, потому что настоящую аттестацию без устройства и entitlement не
	// получить.
	Roots *x509.CertPool

	// Now — для проверки сроков сертификатов. По умолчанию time.Now.
	Now func() time.Time
}

func (o Options) roots() *x509.CertPool {
	if o.Roots != nil {
		return o.Roots
	}
	return AppleRoot()
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

var (
	ErrFormat    = errors.New("attest: not an apple-appattest object")
	ErrChain     = errors.New("attest: certificate chain does not lead to a trusted root")
	ErrNonce     = errors.New("attest: nonce in certificate does not match")
	ErrKeyID     = errors.New("attest: key id does not match the certificate key")
	ErrAppID     = errors.New("attest: rpIdHash does not match the app id")
	ErrCounter   = errors.New("attest: counter is not what it should be")
	ErrAAGUID    = errors.New("attest: aaguid does not match the environment")
	ErrSignature = errors.New("attest: assertion signature is invalid")
)

// NonceOID — расширение в листовом сертификате, куда Apple кладёт nonce.
var NonceOID = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}

// authData — разобранная часть authenticator data, общая для аттестации
// и assertion. Формат позаимствован у WebAuthn: сначала хэш rpId, потом
// флаги, потом счётчик, потом (только в аттестации) описание ключа.
type authData struct {
	rpIDHash     []byte
	counter      uint32
	aaguid       []byte
	credentialID []byte
}

func parseAuthData(raw []byte, withCredential bool) (authData, error) {
	if len(raw) < 37 {
		return authData{}, fmt.Errorf("%w: authData too short", ErrFormat)
	}
	data := authData{
		rpIDHash: raw[:32],
		counter:  binary.BigEndian.Uint32(raw[33:37]),
	}
	if !withCredential {
		return data, nil
	}
	if len(raw) < 55 {
		return authData{}, fmt.Errorf("%w: authData has no credential", ErrFormat)
	}
	data.aaguid = raw[37:53]
	length := int(binary.BigEndian.Uint16(raw[53:55]))
	if len(raw) < 55+length {
		return authData{}, fmt.Errorf("%w: credential id is cut", ErrFormat)
	}
	data.credentialID = raw[55 : 55+length]
	return data, nil
}

// attestationObject — CBOR, который отдаёт DCAppAttestService.attestKey.
type attestationObject struct {
	Format   string `cbor:"fmt"`
	AuthData []byte `cbor:"authData"`
	Stmt     struct {
		X5C     [][]byte `cbor:"x5c"`
		Receipt []byte   `cbor:"receipt"`
	} `cbor:"attStmt"`
}

// Key — то, что сервер запоминает после аттестации и с чем сверяет
// каждую следующую assertion.
type Key struct {
	ID        []byte
	PublicKey *ecdsa.PublicKey

	// Counter растёт с каждой assertion. Повтор старой — с тем же или
	// меньшим счётчиком — признак того, что кто-то её переигрывает.
	Counter uint32
}

// VerifyAttestation проверяет объект аттестации и возвращает ключ, которому
// теперь можно верить.
//
// clientDataHash — SHA-256 от того, что приложение передало в attestKey.
// У нас это вызов релея: так аттестация привязана к одному подключению и
// чужую не подсунуть.
func VerifyAttestation(object, keyID, clientDataHash []byte, opts Options) (Key, error) {
	var att attestationObject
	if err := cbor.Unmarshal(object, &att); err != nil {
		return Key{}, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if att.Format != "apple-appattest" {
		return Key{}, fmt.Errorf("%w: fmt is %q", ErrFormat, att.Format)
	}
	if len(att.Stmt.X5C) < 2 {
		return Key{}, fmt.Errorf("%w: x5c has %d certificates", ErrFormat, len(att.Stmt.X5C))
	}

	// 1. Цепочка: лист, промежуточный, корень.
	leaf, err := x509.ParseCertificate(att.Stmt.X5C[0])
	if err != nil {
		return Key{}, fmt.Errorf("%w: leaf: %v", ErrFormat, err)
	}
	intermediates := x509.NewCertPool()
	for _, der := range att.Stmt.X5C[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return Key{}, fmt.Errorf("%w: intermediate: %v", ErrFormat, err)
		}
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         opts.roots(),
		Intermediates: intermediates,
		CurrentTime:   opts.now(),
		// У листа App Attest нет extKeyUsage для сервера/клиента, и
		// стандартная проверка с ExtKeyUsageServerAuth его бы отвергла.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return Key{}, fmt.Errorf("%w: %v", ErrChain, err)
	}

	// 2–4. nonce = SHA-256(authData || clientDataHash) — и он же лежит в
	// расширении листа. Так Apple подтверждает не только ключ, но и то,
	// что приложение привязало к нему именно наш вызов.
	expected := sha256.Sum256(append(append([]byte{}, att.AuthData...), clientDataHash...))
	nonce, err := nonceFromCertificate(leaf)
	if err != nil {
		return Key{}, err
	}
	if !bytes.Equal(nonce, expected[:]) {
		return Key{}, ErrNonce
	}

	// 5. keyId — это SHA-256 от открытого ключа листа в несжатом виде.
	publicKey, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.Curve != elliptic.P256() {
		return Key{}, fmt.Errorf("%w: leaf key is not P-256", ErrFormat)
	}
	if !bytes.Equal(keyID, KeyID(publicKey)) {
		return Key{}, ErrKeyID
	}

	// 6–9. authData: приложение, нулевой счётчик, среда, тот же keyId.
	data, err := parseAuthData(att.AuthData, true)
	if err != nil {
		return Key{}, err
	}
	appHash := sha256.Sum256([]byte(opts.AppID))
	if !bytes.Equal(data.rpIDHash, appHash[:]) {
		return Key{}, ErrAppID
	}
	if data.counter != 0 {
		return Key{}, fmt.Errorf("%w: fresh key has counter %d", ErrCounter, data.counter)
	}
	if !bytes.Equal(data.aaguid, opts.Environment.AAGUID()) {
		return Key{}, ErrAAGUID
	}
	if !bytes.Equal(data.credentialID, keyID) {
		return Key{}, fmt.Errorf("%w: credential id differs", ErrKeyID)
	}

	return Key{ID: keyID, PublicKey: publicKey, Counter: 0}, nil
}

// assertionObject — CBOR, который отдаёт generateAssertion.
type assertionObject struct {
	Signature         []byte `cbor:"signature"`
	AuthenticatorData []byte `cbor:"authenticatorData"`
}

// VerifyAssertion проверяет подпись под clientDataHash ключом, прошедшим
// аттестацию, и возвращает ключ с обновлённым счётчиком.
//
// Подписывается не сам clientDataHash, а SHA-256(authenticatorData ||
// clientDataHash): так в подпись попадает и счётчик, и его нельзя
// переставить в старой assertion.
func VerifyAssertion(object, clientDataHash []byte, key Key, opts Options) (Key, error) {
	var as assertionObject
	if err := cbor.Unmarshal(object, &as); err != nil {
		return key, fmt.Errorf("%w: %v", ErrFormat, err)
	}

	nonce := sha256.Sum256(append(append([]byte{}, as.AuthenticatorData...), clientDataHash...))
	if !ecdsa.VerifyASN1(key.PublicKey, nonce[:], as.Signature) {
		return key, ErrSignature
	}

	data, err := parseAuthData(as.AuthenticatorData, false)
	if err != nil {
		return key, err
	}
	appHash := sha256.Sum256([]byte(opts.AppID))
	if !bytes.Equal(data.rpIDHash, appHash[:]) {
		return key, ErrAppID
	}
	if data.counter <= key.Counter {
		return key, fmt.Errorf("%w: got %d after %d", ErrCounter, data.counter, key.Counter)
	}

	key.Counter = data.counter
	return key, nil
}

// KeyID — идентификатор ключа так, как его считает Apple: SHA-256 от
// несжатой точки (0x04 || X || Y). Приложение получает его строкой base64
// из generateKey и шлёт серверу вместе с аттестацией.
func KeyID(key *ecdsa.PublicKey) []byte {
	point, err := key.ECDH()
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(point.Bytes())
	return sum[:]
}

// nonceFromCertificate достаёт nonce из расширения Apple.
//
// Внутри ASN.1: SEQUENCE { [1] EXPLICIT OCTET STRING }. Один элемент с
// тегом 1 — так у Apple, и разбирать это через структуру проще, чем
// объяснять, почему.
func nonceFromCertificate(cert *x509.Certificate) ([]byte, error) {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(NonceOID) {
			continue
		}
		var wrapper struct {
			Nonce []byte `asn1:"tag:1,explicit"`
		}
		if _, err := asn1.Unmarshal(ext.Value, &wrapper); err != nil {
			return nil, fmt.Errorf("%w: nonce extension: %v", ErrFormat, err)
		}
		return wrapper.Nonce, nil
	}
	return nil, fmt.Errorf("%w: no nonce extension in leaf", ErrFormat)
}
