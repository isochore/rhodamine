package enforcer

import (
	"crypto/tls"
	"fmt"
)

// ServerTLS returns the TLS configuration of a listener. It reads the files for
// each handshake, because cert-manager and Kubernetes change them.
func ServerTLS(certFile, keyFile string) (*tls.Config, error) {
	load := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("reading the server certificate: %w", err)
		}
		return &certificate, nil
	}
	if _, err := load(nil); err != nil {
		return nil, err
	}
	return &tls.Config{GetCertificate: load, MinVersion: tls.VersionTLS13}, nil
}
