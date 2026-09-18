package attest_test

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"echos-relay/relay/attest"
	"echos-relay/relay/attest/attesttest"
)

// Настоящую аттестацию без устройства и entitlement не получить, поэтому
// объекты выпускает attesttest своим корнем. Проверяется логика проверки;
// корень подставляется опциями.

func hashOf(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

// --- Аттестация -----------------------------------------------------------

func TestAttestationFromOurAppOnRealDeviceIsAccepted(t *testing.T) {
	ca, dev := attesttest.NewCA(t), attesttest.NewDevice(t)
	challenge := hashOf("challenge")

	key, err := attest.VerifyAttestation(dev.Attest(t, ca, challenge, attesttest.Params{}), dev.KeyID, challenge, ca.Options())
	if err != nil {
		t.Fatalf("честная аттестация отвергнута: %v", err)
	}
	if !key.PublicKey.Equal(&dev.Key.PublicKey) {
		t.Fatal("вернулся не тот ключ")
	}
	if key.Counter != 0 {
		t.Fatalf("счётчик свежего ключа %d", key.Counter)
	}
}

func TestAttestationSignedByStrangerIsRejected(t *testing.T) {
	ours, theirs, dev := attesttest.NewCA(t), attesttest.NewCA(t), attesttest.NewDevice(t)
	challenge := hashOf("challenge")

	_, err := attest.VerifyAttestation(dev.Attest(t, theirs, challenge, attesttest.Params{}), dev.KeyID, challenge, ours.Options())
	if !errors.Is(err, attest.ErrChain) {
		t.Fatalf("цепочка к чужому корню должна отвергаться, а вернулось: %v", err)
	}
}

func TestAttestationForAnotherChallengeIsRejected(t *testing.T) {
	// Объект настоящий, но привязан к другому вызову: кто-то подслушал и
	// переигрывает. Nonce в сертификате с нашим вызовом не сойдётся.
	ca, dev := attesttest.NewCA(t), attesttest.NewDevice(t)
	object := dev.Attest(t, ca, hashOf("old challenge"), attesttest.Params{})

	_, err := attest.VerifyAttestation(object, dev.KeyID, hashOf("new challenge"), ca.Options())
	if !errors.Is(err, attest.ErrNonce) {
		t.Fatalf("ожидался ErrNonce, вернулось: %v", err)
	}
}

func TestAttestationWithForeignKeyIDIsRejected(t *testing.T) {
	ca, dev, other := attesttest.NewCA(t), attesttest.NewDevice(t), attesttest.NewDevice(t)
	challenge := hashOf("challenge")

	_, err := attest.VerifyAttestation(dev.Attest(t, ca, challenge, attesttest.Params{}), other.KeyID, challenge, ca.Options())
	if !errors.Is(err, attest.ErrKeyID) {
		t.Fatalf("ожидался ErrKeyID, вернулось: %v", err)
	}
}

func TestAttestationOfAnotherAppIsRejected(t *testing.T) {
	// Настоящее устройство, настоящая Apple — но приложение чужое.
	ca, dev := attesttest.NewCA(t), attesttest.NewDevice(t)
	challenge := hashOf("challenge")
	object := dev.Attest(t, ca, challenge, attesttest.Params{AppID: "TEAM.com.somebody.else"})

	_, err := attest.VerifyAttestation(object, dev.KeyID, challenge, ca.Options())
	if !errors.Is(err, attest.ErrAppID) {
		t.Fatalf("ожидался ErrAppID, вернулось: %v", err)
	}
}

func TestAttestationWithUsedCounterIsRejected(t *testing.T) {
	ca, dev := attesttest.NewCA(t), attesttest.NewDevice(t)
	challenge := hashOf("challenge")
	object := dev.Attest(t, ca, challenge, attesttest.Params{Counter: 5})

	_, err := attest.VerifyAttestation(object, dev.KeyID, challenge, ca.Options())
	if !errors.Is(err, attest.ErrCounter) {
		t.Fatalf("ожидался ErrCounter, вернулось: %v", err)
	}
}

func TestProductionAttestationDoesNotPassAsDevelopment(t *testing.T) {
	ca, dev := attesttest.NewCA(t), attesttest.NewDevice(t)
	challenge := hashOf("challenge")
	object := dev.Attest(t, ca, challenge, attesttest.Params{AAGUID: attest.Production.AAGUID()})

	_, err := attest.VerifyAttestation(object, dev.KeyID, challenge, ca.Options())
	if !errors.Is(err, attest.ErrAAGUID) {
		t.Fatalf("ожидался ErrAAGUID, вернулось: %v", err)
	}
}

func TestGarbageIsNotAnAttestation(t *testing.T) {
	ca := attesttest.NewCA(t)
	for name, object := range map[string][]byte{
		"пусто":      nil,
		"не CBOR":    []byte("{\"fmt\":\"apple-appattest\"}"),
		"без x5c":    must(cbor.Marshal(map[string]any{"fmt": "apple-appattest", "authData": []byte{}, "attStmt": map[string]any{}})),
		"другой fmt": must(cbor.Marshal(map[string]any{"fmt": "packed", "authData": []byte{}, "attStmt": map[string]any{}})),
	} {
		if _, err := attest.VerifyAttestation(object, nil, hashOf("x"), ca.Options()); !errors.Is(err, attest.ErrFormat) {
			t.Errorf("%s: ожидался ErrFormat, вернулось: %v", name, err)
		}
	}
}

// --- Assertion ------------------------------------------------------------

func attested(t *testing.T) (*attesttest.CA, *attesttest.Device, attest.Key) {
	t.Helper()
	ca, dev := attesttest.NewCA(t), attesttest.NewDevice(t)
	challenge := hashOf("first")
	key, err := attest.VerifyAttestation(dev.Attest(t, ca, challenge, attesttest.Params{}), dev.KeyID, challenge, ca.Options())
	if err != nil {
		t.Fatal(err)
	}
	return ca, dev, key
}

func TestAssertionByAttestedKeyIsAccepted(t *testing.T) {
	ca, dev, key := attested(t)
	challenge := hashOf("second connection")

	key, err := attest.VerifyAssertion(dev.Assert(t, challenge, 1, ""), challenge, key, ca.Options())
	if err != nil {
		t.Fatalf("честная assertion отвергнута: %v", err)
	}
	if key.Counter != 1 {
		t.Fatalf("счётчик не обновился: %d", key.Counter)
	}
}

func TestAssertionByAnotherKeyIsRejected(t *testing.T) {
	ca, _, key := attested(t)
	impostor := attesttest.NewDevice(t)
	challenge := hashOf("second connection")

	_, err := attest.VerifyAssertion(impostor.Assert(t, challenge, 1, ""), challenge, key, ca.Options())
	if !errors.Is(err, attest.ErrSignature) {
		t.Fatalf("ожидался ErrSignature, вернулось: %v", err)
	}
}

func TestAssertionForAnotherChallengeIsRejected(t *testing.T) {
	ca, dev, key := attested(t)

	_, err := attest.VerifyAssertion(dev.Assert(t, hashOf("A"), 1, ""), hashOf("B"), key, ca.Options())
	if !errors.Is(err, attest.ErrSignature) {
		t.Fatalf("подпись под чужим вызовом должна не сойтись, вернулось: %v", err)
	}
}

func TestReplayedAssertionIsRejected(t *testing.T) {
	// Та же assertion второй раз: подпись верна, но счётчик не вырос.
	ca, dev, key := attested(t)
	challenge := hashOf("second connection")
	assertion := dev.Assert(t, challenge, 1, "")

	key, err := attest.VerifyAssertion(assertion, challenge, key, ca.Options())
	if err != nil {
		t.Fatal(err)
	}
	_, err = attest.VerifyAssertion(assertion, challenge, key, ca.Options())
	if !errors.Is(err, attest.ErrCounter) {
		t.Fatalf("повтор должен отвергаться по счётчику, вернулось: %v", err)
	}
}

func TestAssertionCounterMustGrow(t *testing.T) {
	ca, dev, key := attested(t)
	key, _ = attest.VerifyAssertion(dev.Assert(t, hashOf("1"), 7, ""), hashOf("1"), key, ca.Options())

	_, err := attest.VerifyAssertion(dev.Assert(t, hashOf("2"), 3, ""), hashOf("2"), key, ca.Options())
	if !errors.Is(err, attest.ErrCounter) {
		t.Fatalf("счётчик назад — это повтор, вернулось: %v", err)
	}
}

func TestAssertionOfAnotherAppIsRejected(t *testing.T) {
	ca, dev, key := attested(t)
	challenge := hashOf("x")

	_, err := attest.VerifyAssertion(dev.Assert(t, challenge, 1, "TEAM.com.other"), challenge, key, ca.Options())
	if !errors.Is(err, attest.ErrAppID) {
		t.Fatalf("ожидался ErrAppID, вернулось: %v", err)
	}
}

// --- Корень Apple ---------------------------------------------------------

func TestAppleRootIsEmbeddedAndCurrent(t *testing.T) {
	// Подлинность корня проверить нечем — отпечаток сверен с apple.com
	// при добавлении. Здесь проверяется, что встроен именно он и ещё
	// действует.
	root, err := attest.AppleRootCertificate()
	if err != nil {
		t.Fatalf("корень не разбирается: %v", err)
	}
	if root.Subject.CommonName != "Apple App Attestation Root CA" {
		t.Fatalf("встроен не тот сертификат: %q", root.Subject.CommonName)
	}
	if !root.NotAfter.After(time.Now().AddDate(1, 0, 0)) {
		t.Fatalf("корень истекает %s — пора обновлять", root.NotAfter.Format("2006-01-02"))
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
