// The program of the Go sources: a request handler and a background job.
// The handler reaches the TLS client configuration in internal/tlsconfig
// and the correct seal in internal/gcm; the job reaches the object id in
// internal/gitid. The server itself runs on the legacy configuration of
// internal/tlsconfig/server.go.
package main

import (
	"crypto/rand"
	"log"
	"net/http"
	"time"

	"example.com/cryptopg/internal/gcm"
	"example.com/cryptopg/internal/gitid"
	"example.com/cryptopg/internal/tlsconfig"
)

// exportHandler serves /export: it fetches the upstream export over the
// insecure client and seals the answer.
func exportHandler(w http.ResponseWriter, r *http.Request) {
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsconfig.Insecure()}}
	response, err := client.Get("https://upstream.invalid/export")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sealed, err := gcm.Seal(key, []byte(r.URL.Path))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Write(sealed)
}

// exportJob writes the object id of the day's export once an hour.
func exportJob() {
	for range time.Tick(time.Hour) {
		log.Println(gitid.ObjectId([]byte("export")))
	}
}

func main() {
	http.HandleFunc("/export", exportHandler)
	go exportJob()
	server := &http.Server{Addr: ":8443", TLSConfig: tlsconfig.LegacyServer()}
	log.Fatal(server.ListenAndServeTLS("certs/server.crt", "certs/server.key"))
}
