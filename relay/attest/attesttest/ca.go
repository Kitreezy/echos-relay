// Package attesttest выпускает аттестации и assertion, неотличимые по
// форме от тех, что приходят от Apple, — но подписанные своим корнем.
//
// Настоящую без устройства и entitlement не получить, а проверять логику
// надо. Каждое поле можно подменить, чтобы сломать ровно одну проверку.
package attesttest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"echos-relay/relay/attest"
)

// AppID — приложение, чьи аттестации принимают тесты.
const AppID = "LJZ97X76W9.com.kitreezy.echos"

// CA — свой корень и промежуточный сертификат.
type CA struct {
	Root            *x509.Certificate
	Intermediate    *x509.Certificate
	intermediateKey *ecdsa.PrivateKey

	// Pool — то, что подставляется в attest.Options.Roots.
	Pool *x509.CertPool
}

func NewCA(t testing.TB) *CA {
	t.Helper()

	rootKey := mustKey(t)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test App Attest Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	root := mustCert(t, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)

	interKey := mustKey(t)
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test App Attest CA 1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	inter := mustCert(t, interTmpl, root, &interKey.PublicKey, rootKey)

	pool := x509.NewCertPool()
	pool.AddCert(root)
	return &CA{Root: root, Intermediate: inter, intermediateKey: interKey, Pool: pool}
}

// Options — опции проверки, которым верит этот корень.
func (ca *CA) Options() attest.Options {
	return attest.Options{AppID: AppID, Environment: attest.Development, Roots: ca.Pool}
}

// leaf выпускает сертификат ключа устройства с nonce в расширении Apple.
func (ca *CA) leaf(t testing.TB, key *ecdsa.PrivateKey, nonce []byte) []byte {
	t.Helper()

	value, err := asn1.Marshal(struct {
		Nonce []byte `asn1:"tag:1,explicit"`
	}{nonce})
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(3),
		Subject:         pkix.Name{CommonName: "device key"},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(24 * time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: attest.NonceOID, Value: value}},
	}
	return mustCert(t, tmpl, ca.Intermediate, &key.PublicKey, ca.intermediateKey).Raw
}

// Device — ключ в «Secure Enclave» теста и всё, что он умеет.
type Device struct {
	Key   *ecdsa.PrivateKey
	KeyID []byte
}

func NewDevice(t testing.TB) *Device {
	t.Helper()
	key := mustKey(t)
	return &Device{Key: key, KeyID: attest.KeyID(&key.PublicKey)}
}

// Params — чем отступить от честной аттестации. Нулевое значение — честно.
type Params struct {
	AppID   string
	Counter uint32
	AAGUID  []byte
	CredID  []byte
	Nonce   []byte
}

// Attest выпускает объект аттестации под clientDataHash.
func (d *Device) Attest(t testing.TB, ca *CA, clientDataHash []byte, p Params) []byte {
	t.Helper()
	if p.AppID == "" {
		p.AppID = AppID
	}
	if p.AAGUID == nil {
		p.AAGUID = attest.Development.AAGUID()
	}
	if p.CredID == nil {
		p.CredID = d.KeyID
	}
	auth := AuthData(p.AppID, p.Counter, p.AAGUID, p.CredID)
	nonce := p.Nonce
	if nonce == nil {
		sum := sha256.Sum256(append(append([]byte{}, auth...), clientDataHash...))
		nonce = sum[:]
	}

	encoded, err := cbor.Marshal(map[string]any{
		"fmt":      "apple-appattest",
		"authData": auth,
		"attStmt": map[string]any{
			"x5c":     [][]byte{ca.leaf(t, d.Key, nonce), ca.Intermediate.Raw},
			"receipt": []byte("receipt"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// Assert подписывает clientDataHash так, как это делает generateAssertion.
// Пустой appID — наш.
func (d *Device) Assert(t testing.TB, clientDataHash []byte, counter uint32, appID string) []byte {
	t.Helper()
	if appID == "" {
		appID = AppID
	}
	auth := AuthData(appID, counter, nil, nil)
	nonce := sha256.Sum256(append(append([]byte{}, auth...), clientDataHash...))
	signature, err := ecdsa.SignASN1(rand.Reader, d.Key, nonce[:])
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := cbor.Marshal(map[string]any{
		"signature":         signature,
		"authenticatorData": auth,
	})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// AuthData собирает authenticator data по формату WebAuthn. Без
// credentialID — вариант для assertion.
func AuthData(appID string, counter uint32, aaguid, credentialID []byte) []byte {
	rp := sha256.Sum256([]byte(appID))
	out := append([]byte{}, rp[:]...)
	out = append(out, 0x40)
	out = binary.BigEndian.AppendUint32(out, counter)
	if credentialID != nil {
		out = append(out, aaguid...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(credentialID)))
		out = append(out, credentialID...)
	}
	return out
}

func mustKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func mustCert(t testing.TB, tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
