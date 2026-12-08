package keyring

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// Wrapper encrypts and decrypts a small secret under a key-encryption key.
// Implement it to keep the KEK in a KMS or HSM; NewKeyWrapper covers a local
// 256-bit KEK. Unwrap must fail when the wrapped value or aad was altered.
type Wrapper interface {
	Wrap(secret, aad []byte) ([]byte, error)
	Unwrap(wrapped, aad []byte) ([]byte, error)
}

// Argon2Params is the cost of the Argon2id derivation of a passphrase.
type Argon2Params struct {
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
}

// DefaultArgon2Params follows the second recommendation of RFC 9106
// (3 passes, 64 MiB, 4 lanes).
var DefaultArgon2Params = Argon2Params{Time: 3, MemoryKiB: 64 * 1024, Threads: 4}

// Bounds accepted for Argon2id. The upper bounds also stop a crafted keyring
// file from forcing an expensive derivation.
const (
	minArgon2Memory = 8 * 1024    // 8 MiB
	maxArgon2Memory = 1024 * 1024 // 1 GiB
	maxArgon2Time   = 16
	maxArgon2Lanes  = 64
)

func (p Argon2Params) validate() error {
	if p.Time < 1 || p.Time > maxArgon2Time ||
		p.MemoryKiB < minArgon2Memory || p.MemoryKiB > maxArgon2Memory ||
		p.Threads < 1 || p.Threads > maxArgon2Lanes {
		return errors.Join(ErrFormat, errors.New("keyring: argon2id parameters out of range"))
	}
	return nil
}

// aeadWrapper wraps secrets with XChaCha20-Poly1305 and a random nonce.
type aeadWrapper struct{ aead cipher.AEAD }

// NewKeyWrapper returns a Wrapper for a local 256-bit KEK, using
// XChaCha20-Poly1305. The KEK is copied; the caller may clear its slice.
func NewKeyWrapper(kek []byte) (Wrapper, error) {
	if len(kek) != KeySize {
		return nil, errors.New("keyring: KEK must be 32 bytes")
	}
	aead, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return nil, err
	}
	return aeadWrapper{aead: aead}, nil
}

func (w aeadWrapper) Wrap(secret, aad []byte) ([]byte, error) {
	nonce := make([]byte, w.aead.NonceSize(), w.aead.NonceSize()+len(secret)+w.aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return w.aead.Seal(nonce, nonce, secret, aad), nil
}

func (w aeadWrapper) Unwrap(wrapped, aad []byte) ([]byte, error) {
	n := w.aead.NonceSize()
	if len(wrapped) < n+w.aead.Overhead() {
		return nil, ErrWrongKey
	}
	secret, err := w.aead.Open(nil, wrapped[:n], wrapped[n:], aad)
	if err != nil {
		return nil, ErrWrongKey
	}
	return secret, nil
}

// passphraseWrapper derives the KEK from passphrase and salt with Argon2id
// and, with a pepper, mixes it in with HMAC-SHA-256 (pepper as the key).
func passphraseWrapper(passphrase, salt []byte, p Argon2Params, pepper []byte) (Wrapper, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	if pepper != nil && len(pepper) < MinPepperSize {
		return nil, errors.Join(ErrFormat, errors.New("keyring: pepper too short"))
	}
	kek := argon2.IDKey(passphrase, salt, p.Time, p.MemoryKiB, p.Threads, KeySize)
	defer clear(kek)
	if pepper != nil {
		mac := hmac.New(sha256.New, pepper)
		mac.Write(kek)
		peppered := mac.Sum(nil)
		defer clear(peppered)
		return NewKeyWrapper(peppered)
	}
	return NewKeyWrapper(kek)
}
