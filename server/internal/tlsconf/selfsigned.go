package tlsconf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// SelfSignedDays is how long a certificate made by EnsureSelfSigned lasts.
const SelfSignedDays = 900

// ErrHalfPair means only one of the certificate and key files exists: a
// pair is never completed or replaced, it might be the operator's own.
var ErrHalfPair = errors.New("tlsconf: only one of the certificate and key files exists")

// EnsureSelfSigned makes a self-signed certificate (ECDSA P-256, valid
// SelfSignedDays) for hosts and writes it with its key, when neither file
// exists, so the server can start without one. Existing files are never
// touched. It reports whether it made one, and the SHA-256 fingerprint of
// the certificate, for clients to check.
func EnsureSelfSigned(certFile, keyFile string, hosts []string, now time.Time) (created bool, fingerprint string, err error) {
	certThere, keyThere := exists(certFile), exists(keyFile)
	switch {
	case certThere && keyThere:
		return false, "", nil
	case certThere || keyThere:
		return false, "", ErrHalfPair
	}
	certPEM, keyPEM, sum, err := selfSigned(hosts, now)
	if err != nil {
		return false, "", err
	}
	for _, dir := range []string{filepath.Dir(certFile), filepath.Dir(keyFile)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return false, "", err
		}
	}
	if err := writeNew(keyFile, keyPEM, 0o600); err != nil {
		return false, "", err
	}
	if err := writeNew(certFile, certPEM, 0o644); err != nil {
		_ = os.Remove(keyFile) // never leave half a pair behind
		return false, "", err
	}
	return true, sum, nil
}

func selfSigned(hosts []string, now time.Time) (certPEM, keyPEM []byte, fingerprint string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "pclited (self-signed)"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(SelfSignedDays * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, "", err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, "", err
	}
	sum := sha256.Sum256(der)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), hex.EncodeToString(sum[:]), nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) // #nosec G304 -- path from the operator's configuration
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}
