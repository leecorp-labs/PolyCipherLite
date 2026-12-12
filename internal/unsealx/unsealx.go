// Package unsealx is the remote unseal exchange of pclited (stage 10b),
// shared by the server and pclite, and reproducible with WebCrypto:
//
//  1. the server creates a one-time X25519 key pair and a random session id;
//  2. the client creates its own X25519 pair, computes the shared secret,
//     derives key = HKDF-SHA-256(secret, salt = id, info = Info, 32 bytes);
//  3. the client sends AES-256-GCM(key, nonce, passphrase, AAD = id).
//
// The passphrase never travels in plaintext inside TLS, so a reverse proxy
// that terminates TLS does not see it.
package unsealx

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

// HKDF info strings, version 1: one per use, so a message made for one use
// never opens for another.
const (
	Info      = "pclited/unseal/1" // server unseal
	LoginInfo = "pclited/login/1"  // user login (bound to the user name)
	AdminInfo = "pclited/admin/1"  // administration: server or new user passphrase (bound to the operation)
	SetupInfo = "pclited/setup/1"  // first setup from the web: unseal and administrator passphrases (bound to the administrator name)
)

// Message is what the client sends back for session ID.
type Message struct {
	ID         string
	PublicKey  []byte // client X25519 public key
	Nonce      []byte
	Ciphertext []byte
}

// ErrExchange means the exchange message cannot be opened: wrong key, wrong
// session id, altered ciphertext or malformed input.
var ErrExchange = errors.New("unsealx: invalid exchange message")

// NewSession returns a random session id and a one-time X25519 key pair.
func NewSession() (id string, priv *ecdh.PrivateKey, err error) {
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	priv, err = ecdh.X25519().GenerateKey(rand.Reader)
	return base64.RawURLEncoding.EncodeToString(raw), priv, err
}

func key(secret []byte, id, info string) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, secret, []byte(id), info, 32)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// aad is the session id, followed by a zero byte and bind when bind is set
// (the user name for a login).
func aad(id, bind string) []byte {
	if bind == "" {
		return []byte(id)
	}
	return []byte(id + "\x00" + bind)
}

// Seal is the client side of the unseal exchange.
func Seal(serverPub []byte, id string, passphrase []byte) (Message, error) {
	return SealFor(serverPub, id, Info, "", passphrase)
}

// Open is the server side of the unseal exchange.
func Open(priv *ecdh.PrivateKey, m Message) ([]byte, error) { return OpenFor(priv, m, Info, "") }

// SealFor encrypts passphrase for the server public key of session id, for
// the use named by info, bound to bind (may be empty).
func SealFor(serverPub []byte, id, info, bind string, passphrase []byte) (Message, error) {
	sp, err := ecdh.X25519().NewPublicKey(serverPub)
	if err != nil {
		return Message{}, ErrExchange
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Message{}, err
	}
	secret, err := priv.ECDH(sp)
	if err != nil {
		return Message{}, ErrExchange
	}
	defer clear(secret)
	aead, err := key(secret, id, info)
	if err != nil {
		return Message{}, err
	}
	random := make([]byte, aead.NonceSize())
	if _, err := rand.Read(random); err != nil {
		return Message{}, err
	}
	return Message{ID: id, PublicKey: priv.PublicKey().Bytes(), Nonce: random,
		Ciphertext: aead.Seal(nil, random, passphrase, aad(id, bind))}, nil
}

// OpenFor decrypts the passphrase of m with the private key of its session,
// for the use info and the value bind it was sealed for.
func OpenFor(priv *ecdh.PrivateKey, m Message, info, bind string) ([]byte, error) {
	cp, err := ecdh.X25519().NewPublicKey(m.PublicKey)
	if err != nil {
		return nil, ErrExchange
	}
	secret, err := priv.ECDH(cp)
	if err != nil {
		return nil, ErrExchange
	}
	defer clear(secret)
	aead, err := key(secret, m.ID, info)
	if err != nil || len(m.Nonce) != aead.NonceSize() {
		return nil, ErrExchange
	}
	pass, err := aead.Open(nil, m.Nonce, m.Ciphertext, aad(m.ID, bind))
	if err != nil {
		return nil, ErrExchange
	}
	return pass, nil
}
