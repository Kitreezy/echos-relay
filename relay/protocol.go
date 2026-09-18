package relay

import "encoding/json"

// Kind — тип конверта. Значения совпадают с RelayEnvelopeKind в iOS-клиенте.
type Kind string

const (
	// KindChallenge — сервер → клиент: случайная строка, которую нужно
	// подписать. Уходит первой, сразу после рукопожатия.
	KindChallenge Kind = "challenge"

	// KindHello — клиент представляется. Приходит при каждом подключении:
	// после реконнекта сервер о клиенте ничего не помнит.
	//
	// В payload лежит HelloPayload — открытый ключ и подпись под nonce.
	// Одного имени мало: назваться можно кем угодно.
	KindHello Kind = "hello"

	// KindPresence — список тех, кто сейчас в комнате. Только от сервера.
	KindPresence Kind = "presence"

	KindMessage Kind = "message"
	KindTyping  Kind = "typing"

	// KindStroke — росчерк на стене. Сервер, как и с сообщениями, содержимое
	// не разбирает: точки лежат в payload и его не касаются.
	KindStroke Kind = "stroke"

	// KindWallRequest — просьба прислать свою стену целиком, KindWallState —
	// ответ на неё.
	//
	// Нужны потому, что росчерк, отправленный отсутствующему, пропадает: в
	// памяти релея очередей нет. Владелец стены — источник правды, и при
	// открытии стены собеседники сверяются с ним напрямую.
	KindWallRequest Kind = "wallRequest"
	KindWallState   Kind = "wallState"
)

// Participant — один человек в комнате.
//
// Имя и адрес разделены намеренно. Имя человек выбирает сам, оно может
// повторяться и меняться; адрес — отпечаток ключа, он уникален и подделать
// его нельзя, не имея закрытой части.
type Participant struct {
	ID   string `json:"id"`
	Name string `json:"name"`

	// Ключи, которыми человек представился. Собеседникам они нужны, чтобы
	// шифровать переписку между собой: релей её не читает. Сервер только
	// передаёт их дальше — проверять привязку ключа соглашения к личности
	// должны те, кто ей пользуется.
	//
	// omitempty ради старых клиентов: у них ключа соглашения нет, и пустое
	// поле в списке их не сломает.
	PublicKey      []byte `json:"publicKey,omitempty"`
	AgreementKey   []byte `json:"agreementKey,omitempty"`
	AgreementProof []byte `json:"agreementProof,omitempty"`

	// Сессионный ключ — свой на каждое подключение. Из него собеседники
	// выводят ключ переписки на эту сессию; прошлые сессии остаются
	// закрытыми, даже если долгие ключи однажды утекут.
	SessionKey   []byte `json:"sessionKey,omitempty"`
	SessionProof []byte `json:"sessionProof,omitempty"`

	// Attested — ключ личности подтверждён устройством через App Attest.
	// Собеседникам это знать полезно: с таким ключом точно говорит наше
	// приложение на настоящем iPhone, а не чей-то скрипт.
	Attested bool `json:"attested,omitempty"`
}

// Envelope — то, что ходит по сокету.
//
// Payload — это []byte, и Go кодирует его в base64, как и JSONEncoder в Swift
// для типа Data. Поэтому вложенный JSON (MessagePayload, TypingEvent, список
// имён) сервер не разбирает вообще: он его пересылает как есть.
type Envelope struct {
	Kind Kind `json:"kind"`

	// Sender — отпечаток ключа отправителя, а не имя. Сервер проставляет его
	// сам, из того ключа, которым клиент подтвердил подключение.
	//
	// Имя для этого не годится: назваться Bob может кто угодно, и входящее
	// от самозванца легло бы в переписку с настоящим Bob.
	Sender string `json:"sender"`

	// Recipient — отпечаток получателя. Пусто — всем, кроме отправителя.
	//
	// Нужен для стены: росчерк адресован конкретному человеку, и рассылать
	// его всем неправильно — при трёх участниках рисунок для одного увидят
	// остальные.
	Recipient string `json:"recipient,omitempty"`

	// omitempty важен: в Swift payload объявлен как Data?, и для hello
	// ключа в JSON нет вовсе.
	Payload []byte `json:"payload,omitempty"`
}

func Decode(data []byte) (Envelope, error) {
	var envelope Envelope
	err := json.Unmarshal(data, &envelope)
	return envelope, err
}

func (e Envelope) Encode() ([]byte, error) {
	return json.Marshal(e)
}

// HelloPayload — то, чем клиент доказывает право на имя.
//
// Ключ приходит целиком, а не отпечатком: проверить подпись по отпечатку
// нельзя, а хранить чужие ключи между запусками релею негде.
//
// Ключ соглашения и подпись под ним — для собеседников, не для сервера.
// Необязательны: старая сборка их не шлёт, и отказывать ей в подключении
// незачем — просто новые клиенты не смогут ей писать.
type HelloPayload struct {
	PublicKey      []byte `json:"publicKey"`
	Signature      []byte `json:"signature"`
	AgreementKey   []byte `json:"agreementKey,omitempty"`
	AgreementProof []byte `json:"agreementProof,omitempty"`
	SessionKey     []byte `json:"sessionKey,omitempty"`
	SessionProof   []byte `json:"sessionProof,omitempty"`

	// App Attest, если приложение его умеет. Все четыре поля либо есть,
	// либо нет.
	//
	// Аттестация приходит при каждом подключении, а не один раз: релей
	// между перезапусками ничего не помнит, а аттестовать ключ повторно
	// Apple не даёт. Переигрывать её бессмысленно — она доказывает только
	// то, что ключ живёт в Secure Enclave нашего приложения, а свежесть
	// подключения доказывает assertion под текущим вызовом.
	AttestKeyID     []byte `json:"attestKeyId,omitempty"`
	Attestation     []byte `json:"attestation,omitempty"`
	AttestChallenge []byte `json:"attestChallenge,omitempty"`
	Assertion       []byte `json:"assertion,omitempty"`
}

// HasAttestation — приложение прислало всё, что нужно для проверки.
func (h HelloPayload) HasAttestation() bool {
	return len(h.AttestKeyID) > 0 && len(h.Attestation) > 0 &&
		len(h.AttestChallenge) > 0 && len(h.Assertion) > 0
}

// AssertionClientData — то, что приложение подписывает assertion'ом:
// вызов релея и ключ личности вместе. Так устройство ручается не вообще
// за себя, а за этот Ed25519-ключ в этом подключении.
func AssertionClientData(nonce, publicKey []byte) []byte {
	return append(append([]byte{}, nonce...), publicKey...)
}

func DecodeHello(payload []byte) (HelloPayload, error) {
	var hello HelloPayload
	err := json.Unmarshal(payload, &hello)
	return hello, err
}

// ChallengeEnvelope кладёт nonce прямо в payload, без вложенного JSON:
// это просто набор байтов, разбирать в нём нечего.
func ChallengeEnvelope(nonce []byte) Envelope {
	return Envelope{Kind: KindChallenge, Payload: nonce}
}

// PresenceEnvelope собирает список присутствующих.
func PresenceEnvelope(participants []Participant) (Envelope, error) {
	payload, err := json.Marshal(participants)
	if err != nil {
		return Envelope{}, err
	}

	return Envelope{Kind: KindPresence, Payload: payload}, nil
}

// StampedBy возвращает копию с подставленным отправителем.
//
// Отпечаток берётся из ключа, которым клиент подтвердил подключение, а не из
// конверта: содержимому от клиента доверять нельзя.
func (e Envelope) StampedBy(fingerprint string) Envelope {
	e.Sender = fingerprint
	return e
}
