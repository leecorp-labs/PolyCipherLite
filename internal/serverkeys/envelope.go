package serverkeys

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// Key envelopes (ARCHITECTURE D37). A user keyring holds only the user's
// X25519 private key (UserKeyPurpose), sealed with the user's passphrase and
// the pepper; its public key is in the user's grants. The keys of the
// tables the user may decrypt travel in the user's envelope file: a keyring
// sealed to that public key and authenticated by the server, so the open
// instance can change it at any time without the user's passphrase, and
// only the user's passphrase opens it.

// UserKeyPurpose is the purpose of the X25519 private key in a user keyring.
const UserKeyPurpose = "user:x25519"

const (
	envelopeInfo  = "pclited/envelope/1"
	envelopeLabel = "pcl-envelope/1|"
)

// Errors about envelopes.
var (
	ErrEnvelope    = errors.New("serverkeys: envelope altered, not issued by this server, or not for this user")
	ErrNoPublicKey = errors.New("serverkeys: user has no public key")
)

// EnvelopeFile returns the envelope file of user in dir, or ErrUserName.
func EnvelopeFile(dir, user string) (string, error) {
	if _, err := UserFile(dir, user); err != nil {
		return "", err
	}
	return filepath.Join(dir, user+".envelope"), nil
}

// x25519Wrapper is a keyring.Wrapper that seals to a public key: an
// ephemeral X25519 exchange, HKDF-SHA256 and XChaCha20-Poly1305. Wrapping
// needs only pub; unwrapping needs priv.
type x25519Wrapper struct {
	pub  *ecdh.PublicKey
	priv *ecdh.PrivateKey
}

func (w x25519Wrapper) key(shared, ephPub []byte) ([]byte, error) {
	salt := append(append([]byte(nil), ephPub...), w.pub.Bytes()...)
	return hkdf.Key(sha256.New, shared, salt, envelopeInfo, chacha20poly1305.KeySize)
}

func (w x25519Wrapper) Wrap(secret, aad []byte) ([]byte, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(w.pub)
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	k, err := w.key(shared, eph.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	defer clear(k)
	aead, err := chacha20poly1305.NewX(k)
	if err != nil {
		return nil, err
	}
	out := append(eph.PublicKey().Bytes(), make([]byte, aead.NonceSize())...)
	if _, err := rand.Read(out[32:]); err != nil {
		return nil, err
	}
	return aead.Seal(out, out[32:], secret, aad), nil
}

func (w x25519Wrapper) Unwrap(wrapped, aad []byte) ([]byte, error) {
	if w.priv == nil || len(wrapped) < 32+chacha20poly1305.NonceSizeX {
		return nil, ErrEnvelope
	}
	ephPub, err := ecdh.X25519().NewPublicKey(wrapped[:32])
	if err != nil {
		return nil, ErrEnvelope
	}
	shared, err := w.priv.ECDH(ephPub)
	if err != nil {
		return nil, ErrEnvelope
	}
	defer clear(shared)
	k, err := w.key(shared, wrapped[:32])
	if err != nil {
		return nil, err
	}
	defer clear(k)
	aead, err := chacha20poly1305.NewX(k)
	if err != nil {
		return nil, err
	}
	nonce := wrapped[32 : 32+aead.NonceSize()]
	return aead.Open(nil, nonce, wrapped[32+aead.NonceSize():], aad)
}

// AddUserKey adds a new X25519 private key to a user keyring and returns
// its public key, for the user's grants.
func AddUserKey(user *keyring.Keyring) ([]byte, error) {
	if _, err := user.Rotate(UserKeyPurpose); err != nil {
		return nil, err
	}
	priv, err := userPrivate(user)
	if err != nil {
		return nil, err
	}
	return priv.PublicKey().Bytes(), nil
}

// HasUserKey reports whether a user keyring holds a private key (keyrings
// made before D37 hold column keys instead).
func HasUserKey(user *keyring.Keyring) bool {
	_, err := user.Active(UserKeyPurpose)
	return err == nil
}

func userPrivate(user *keyring.Keyring) (*ecdh.PrivateKey, error) {
	k, err := user.Active(UserKeyPurpose)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPrivateKey(k.Bytes())
}

// DecryptPurposes returns the purposes of src that the grants let the user
// decrypt. An entry of g.Decrypt names a whole table, "<table>" (its column
// keys and its table key), or one column, "<table>:<column>"; tables are
// named as in grants ("<db>.<table>" outside the main database), which is
// also their namespaced name in purposes.
func DecryptPurposes(src *keyring.Keyring, g Grants) []string {
	var out []string
	for _, p := range src.Purposes() {
		for _, entry := range g.Decrypt {
			if decrypts(entry, p) {
				out = append(out, p)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// PurposeTable returns the table of a column or table purpose, named as in
// grants ("<table>" or "<db>.<table>").
func PurposeTable(purpose string) (string, bool) {
	if t, ok := strings.CutPrefix(purpose, "table:"); ok {
		return t, true
	}
	rest, ok := strings.CutPrefix(purpose, "column:")
	if i := strings.LastIndex(rest, "."); ok && i > 0 {
		return rest[:i], true
	}
	return "", false
}

func decrypts(entry, purpose string) bool {
	if t, c, ok := strings.Cut(entry, ":"); ok {
		return purpose == "column:"+t+"."+c
	}
	rest, ok := strings.CutPrefix(purpose, "column:"+entry+".")
	return purpose == "table:"+entry || (ok && !strings.Contains(rest, "."))
}

type sealedEnvelope struct {
	User   string `json:"user"`
	Sealed string `json:"sealed"`
	MAC    string `json:"mac"`
}

func envelopeMAC(gkey []byte, user string, sealed []byte) []byte {
	m := hmac.New(sha256.New, gkey)
	m.Write([]byte(envelopeLabel + user + "|"))
	m.Write(sealed)
	return m.Sum(nil)
}

// SealEnvelope builds the envelope file of g.User: the purposes of src that
// g lets the user decrypt, sealed to g.PublicKey and authenticated with the
// grants key.
func SealEnvelope(src *keyring.Keyring, gkey []byte, g Grants) ([]byte, error) {
	if len(g.PublicKey) == 0 {
		return nil, ErrNoPublicKey
	}
	pub, err := ecdh.X25519().NewPublicKey(g.PublicKey)
	if err != nil {
		return nil, ErrNoPublicKey
	}
	keys, err := src.Share(DecryptPurposes(src, g))
	if err != nil {
		return nil, err
	}
	defer keys.Wipe()
	sealed, err := keys.Seal(x25519Wrapper{pub: pub})
	if err != nil {
		return nil, err
	}
	return json.Marshal(sealedEnvelope{User: g.User, Sealed: base64.StdEncoding.EncodeToString(sealed),
		MAC: base64.StdEncoding.EncodeToString(envelopeMAC(gkey, g.User, sealed))})
}

// OpenEnvelope checks the envelope file of user and opens it with the
// private key of the user keyring; the result is the session keyring.
func OpenEnvelope(user *keyring.Keyring, gkey []byte, name string, data []byte) (*keyring.Keyring, error) {
	var s sealedEnvelope
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil || s.User != name {
		return nil, ErrEnvelope
	}
	sealed, err1 := base64.StdEncoding.DecodeString(s.Sealed)
	mac, err2 := base64.StdEncoding.DecodeString(s.MAC)
	if err1 != nil || err2 != nil || !hmac.Equal(mac, envelopeMAC(gkey, name, sealed)) {
		return nil, ErrEnvelope
	}
	priv, err := userPrivate(user)
	if err != nil {
		return nil, err
	}
	r, err := keyring.Open(sealed, x25519Wrapper{pub: priv.PublicKey(), priv: priv})
	if err != nil {
		return nil, ErrEnvelope
	}
	return r, nil
}
