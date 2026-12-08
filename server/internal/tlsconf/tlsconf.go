// Package tlsconf builds the TLS configuration of pclited: TLS 1.3 only,
// and, when a client CA is configured, mutual TLS (only clients with a
// certificate from that CA, e.g. the reverse proxy, may connect).
package tlsconf

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
)

// ErrNoCA means the client CA file holds no usable certificate.
var ErrNoCA = errors.New("tlsconf: no certificate in client CA file")

// Build loads the server certificate and, if clientCAFile is set, the CA
// used to verify client certificates.
func Build(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	if clientCAFile == "" {
		return cfg, nil
	}
	pem, err := os.ReadFile(clientCAFile) // #nosec G304 -- path from the operator's configuration
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, ErrNoCA
	}
	cfg.ClientCAs = pool
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	return cfg, nil
}
