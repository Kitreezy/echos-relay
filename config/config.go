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

	// QueueTTL — сколько сообщение ждёт получателя, которого нет на релее.
	// Ноль и меньше — не истекает; потолки по количеству всё равно
	// ограничивают память.
	QueueTTL time.Duration

	// QueueMaxPerRecipient — сколько сообщений копить одному человеку.
	// Переполнение вытесняет самые старые.
	QueueMaxPerRecipient int

	// QueueMaxTotal — потолок всей очереди. Общий, а не на получателя:
	// память принадлежит процессу, а не отдельному человеку.
	QueueMaxTotal int
}

func Load() Config {
	return Config{
		Port:            getEnv("PORT", "8080"),
		PingInterval:    time.Duration(getEnvInt("PING_INTERVAL_SEC", 20)) * time.Second,
		PongTimeout:     time.Duration(getEnvInt("PONG_TIMEOUT_SEC", 10)) * time.Second,
		MaxMessageBytes: int64(getEnvInt("MAX_MESSAGE_KB", 64)) * 1024,
		AuthTimeout:     time.Duration(getEnvInt("AUTH_TIMEOUT_SEC", 10)) * time.Second,
		Room:            getEnv("ROOM", "default"),

		QueueTTL:             time.Duration(getEnvInt("QUEUE_TTL_SEC", 24*60*60)) * time.Second,
		QueueMaxPerRecipient: getEnvInt("QUEUE_MAX_PER_RECIPIENT", 100),
		QueueMaxTotal:        getEnvInt("QUEUE_MAX_TOTAL", 1000),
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
