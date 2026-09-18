package config

import (
	"os"
	"strconv"
	"time"
)

type Config struct {
	Port string

	// PingInterval — как часто слать клиенту ping. Нужен не только для
	// keep-alive: половина хостингов и NAT-роутеров рвут молчащее соединение,
	// а прокси Render закрывает его после минуты тишины.
	PingInterval time.Duration

	// PongTimeout — сколько ждать ответа, прежде чем считать клиента мёртвым.
	PongTimeout time.Duration

	// MaxMessageBytes — потолок на входящий кадр.
	MaxMessageBytes int64

	// AuthTimeout — сколько ждать hello с подписью, прежде чем закрыть
	// соединение.
	AuthTimeout time.Duration

	// Room — общая комната. Пока одна на всех; когда понадобятся отдельные
	// чаты, имя переедет в путь запроса.
	Room string

	// AppAttest — что делать с App Attest в hello.
	//
	// off — не смотреть вовсе. optional — проверять, если прислали, и
	// отмечать проверенных в списке присутствия; без аттестации пускать
	// как раньше. required — без действительной аттестации не пускать.
	//
	// required отрезает всё, что не наше приложение на настоящем iPhone,
	// включая cmd/peer: инструмент проверки в этом режиме — тоже «атака».
	AppAttest AppAttestPolicy

	// AppAttestAppID — TEAMID.bundle.id приложения, чья аттестация
	// принимается. Без него required не имеет смысла: аттестация любого
	// приложения на настоящем устройстве — всё ещё чужая.
	AppAttestAppID string

	// AppAttestEnvironment — development для сборок из Xcode, production
	// для App Store и TestFlight. Ключи из одной среды в другой не подходят.
	AppAttestEnvironment string
}

type AppAttestPolicy string

const (
	AppAttestOff      AppAttestPolicy = "off"
	AppAttestOptional AppAttestPolicy = "optional"
	AppAttestRequired AppAttestPolicy = "required"
)

func Load() Config {
	return Config{
		Port:            getEnv("PORT", "8080"),
		PingInterval:    time.Duration(getEnvInt("PING_INTERVAL_SEC", 20)) * time.Second,
		PongTimeout:     time.Duration(getEnvInt("PONG_TIMEOUT_SEC", 10)) * time.Second,
		MaxMessageBytes: int64(getEnvInt("MAX_MESSAGE_KB", 64)) * 1024,
		AuthTimeout:     time.Duration(getEnvInt("AUTH_TIMEOUT_SEC", 10)) * time.Second,
		Room:            getEnv("ROOM", "default"),

		AppAttest:            AppAttestPolicy(getEnv("APP_ATTEST", string(AppAttestOff))),
		AppAttestAppID:       getEnv("APP_ATTEST_APP_ID", ""),
		AppAttestEnvironment: getEnv("APP_ATTEST_ENV", "development"),
	}
}

func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v, ok := os.LookupEnv(key); ok {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}
