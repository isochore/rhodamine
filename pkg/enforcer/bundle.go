package enforcer

import (
	"bytes"
	"crypto/subtle"
	"log/slog"
	"net/http"
	"os"
	"time"
)

// BundleHandler serves the configuration of the Envoy filter to clients that
// have the token in tokenFile. It reads the file for each request, because
// Kubernetes changes it.
func BundleHandler(store *Store, tokenFile string, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/bundle", func(w http.ResponseWriter, r *http.Request) {
		token, err := os.ReadFile(tokenFile)
		token = bytes.TrimSpace(token)
		if err != nil || len(token) == 0 {
			log.ErrorContext(r.Context(), "the bundle token is not available", "file", tokenFile, "error", err)
			http.Error(w, "the bundle token is not available", http.StatusServiceUnavailable)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), append([]byte("Bearer "), token...)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "the bearer token is not correct", http.StatusUnauthorized)
			return
		}
		bundle, etag := store.Bundle()
		if bundle == nil {
			http.Error(w, "the enforcer has no configuration", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.Header().Set("ETag", etag)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(bundle))
	})
	return mux
}
