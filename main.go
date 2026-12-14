// echos-relay — вебсокет-релей для echos.
//
// Принял соединение, запомнил имя, разослал остальным. Истории и аккаунтов
// не хранит, базы нет. Всё состояние живёт в памяти процесса: список тех,
// кто сейчас на связи, и очередь сообщений тем, кого нет.
package main

import (
	"log"
	"net/http"

	"echos-relay/config"
	"echos-relay/handlers"
	"echos-relay/relay"
)

func main() {
	cfg := config.Load()
	hub := relay.NewHubWithQueue(relay.NewOfflineQueue(
		cfg.QueueTTL,
		cfg.QueueMaxPerRecipient,
		cfg.QueueMaxTotal,
	))

	ws := &handlers.WS{Hub: hub, Cfg: cfg}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", handlers.Health)
	mux.HandleFunc("GET /ws", ws.Serve)

	log.Printf("echos-relay listening on :%s", cfg.Port)
	if err := http.ListenAndServe(":"+cfg.Port, mux); err != nil {
		log.Fatal(err)
	}
}
