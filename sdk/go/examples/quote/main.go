// Command quote answers each request with the prices of a second service.
package main

import (
	"io"
	"log"
	"net/http"
	"time"

	"github.com/isochore/rhodamine/sdk/go/lease"
)

func handler(prices string) http.Handler {
	client := &http.Client{Transport: lease.Transport{}, Timeout: 10 * time.Second}
	return lease.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out, err := http.NewRequestWithContext(r.Context(), http.MethodGet, prices, nil)
		if err != nil {
			http.Error(w, "the address of the price service is not valid", http.StatusInternalServerError)
			return
		}
		answer, err := client.Do(out)
		if err != nil {
			http.Error(w, "the price service does not answer", http.StatusBadGateway)
			return
		}
		defer func() { _ = answer.Body.Close() }()
		w.WriteHeader(answer.StatusCode)
		if _, err := io.Copy(w, answer.Body); err != nil {
			log.Print(err)
		}
	}))
}

func main() {
	server := &http.Server{
		Addr:              ":8080",
		Handler:           handler("http://prices:8080/"),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}
