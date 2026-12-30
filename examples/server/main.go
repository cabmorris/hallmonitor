// Command server is a web server that replies with what Hall Monitor found out
// about each request.
//
//	go run ./examples/server
//
// To try it with a local key, pass that key's directory with -keys. The server
// then accepts it for the agent https://agent.example/keys.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/cabmorris/hallmonitor"
)

func main() {
	listen := flag.String("listen", "localhost:8080", "address to listen on")
	keys := flag.String("keys", "", "key directory file for https://agent.example/keys")
	flag.Parse()

	// A real server sets the hosts that it serves.
	opts := []hallmonitor.Option{hallmonitor.WithHostnames(*listen)}
	if *keys != "" {
		data, err := os.ReadFile(*keys)
		if err != nil {
			log.Fatal(err)
		}
		opts = append(opts, hallmonitor.WithStaticKeys("https://agent.example/keys", data))
	}
	monitor, err := hallmonitor.New(opts...)
	if err != nil {
		log.Fatal(err)
	}
	defer monitor.Close()

	srv := &http.Server{
		Addr:              *listen,
		Handler:           hallmonitor.Middleware(monitor)(http.HandlerFunc(report)),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("listening on http://%s", *listen)
	log.Print(srv.ListenAndServe())
}

func report(w http.ResponseWriter, r *http.Request) {
	res, _ := hallmonitor.FromContext(r.Context())
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(res)
}
