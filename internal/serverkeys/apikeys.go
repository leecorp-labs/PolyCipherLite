package serverkeys

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// API keys (ARCHITECTURE D47): a user creates keys for programs that call
// the API without the user's passphrase. Each key has its own X25519 key
// pair: the private key is sealed with a key derived from the secret, which
// only the program holds, and the key gets its own envelope with the keys
// of the tables the user may decrypt. A key gives exactly the user's grants
// and follows their changes. Files, under <users>/apikeys/:
//
//   - <id>.json: owner, name, dates, public key, revoked flag, authenticated
//     with the grants key;
//   - <id>.key: the private key, sealed with the secret (removed on revoke);
//   - <id>.envelope: the table keys, sealed to the public key.
//
// The token is "pclk_<id>_<secret>"; the server never stores the secret.

// TokenPrefix starts every API key token.
const TokenPrefix = "pclk_"

// Errors of API keys.
var (
	ErrAPIKey       = errors.New("serverkeys: API key invalid, revoked or expired")
	ErrAPIKeyFormat = errors.New("serverkeys: not an API key token")
)

// APIKey is the authenticated description of one key.
type APIKey struct {
	ID        string `json:"id"`
	Owner     string `json:"owner"`
	Name      string `json:"name"`
	Created   string `json:"created"`
	Expires   string `json:"expires,omitempty"` // RFC 3339; empty = never
	PublicKey []byte `json:"public_key"`
	Revoked   bool   `json:"revoked,omitempty"`
}

// Valid reports whether the key may be used at now.
func (k APIKey) Valid(now time.Time) bool {
	if k.Revoked {
		return false
	}
	if k.Expires == "" {
		return true
	}
	t, err := time.Parse(time.RFC3339, k.Expires)
	return err == nil && now.Before(t)
}

var keyID = regexp.MustCompile(`^[0-9a-f]{16}$`)

// ParseToken splits a token into its id and secret.
func ParseToken(token string) (id string, secret []byte, err error) {
	rest, ok := strings.CutPrefix(token, TokenPrefix)
	if !ok {
		return "", nil, ErrAPIKeyFormat
	}
	id, enc, ok := strings.Cut(rest, "_")
	if !ok || !keyID.MatchString(id) {
		return "", nil, ErrAPIKeyFormat
	}
	secret, err = base64.RawURLEncoding.DecodeString(enc)
	if err != nil || len(secret) != 32 {
		return "", nil, ErrAPIKeyFormat
	}
	return id, secret, nil
}

// KeyDir is the folder of the API keys of the users in dir.
func KeyDir(dir string) string { return filepath.Join(dir, "apikeys") }

func keyPath(dir, id, ext string) (string, error) {
	if !keyID.MatchString(id) {
		return "", ErrAPIKey
	}
	return filepath.Join(KeyDir(dir), id+ext), nil
}

// keyWrapper derives, from the secret, the key that seals the private key.
func keyWrapper(id string, secret []byte) (keyring.Wrapper, error) {
	kek, err := hkdf.Key(sha256.New, secret, []byte(id), "pcl-apikey/1", 32)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	return keyring.NewKeyWrapper(kek)
}

// KeySpec names a new key and its dates; a zero Expires never expires.
type KeySpec struct {
	Name         string
	Now, Expires time.Time
}

// NewAPIKey creates a key for g.User: it writes the three files and
// returns the token, shown once.
func NewAPIKey(dir string, server *keyring.Keyring, gkey []byte, g Grants, spec KeySpec) (APIKey, string, error) {
	name, now, expires := spec.Name, spec.Now, spec.Expires
	raw := make([]byte, 8+32)
	if _, err := rand.Read(raw); err != nil {
		return APIKey{}, "", err
	}
	id, secret := hex.EncodeToString(raw[:8]), raw[8:]
	defer clear(secret)
	holder := keyring.New()
	defer holder.Wipe()
	pub, err := AddUserKey(holder)
	if err != nil {
		return APIKey{}, "", err
	}
	w, err := keyWrapper(id, secret)
	if err != nil {
		return APIKey{}, "", err
	}
	sealed, err := holder.Seal(w)
	if err != nil {
		return APIKey{}, "", err
	}
	k := APIKey{ID: id, Owner: g.User, Name: name, Created: now.UTC().Format(time.RFC3339), PublicKey: pub}
	if !expires.IsZero() {
		k.Expires = expires.UTC().Format(time.RFC3339)
	}
	if err := os.MkdirAll(KeyDir(dir), 0o700); err != nil {
		return APIKey{}, "", err
	}
	if err := WriteKeyEnvelope(dir, server, gkey, g, k); err != nil {
		return APIKey{}, "", err
	}
	path, _ := keyPath(dir, id, ".key")
	if err := writeExclusive(path, sealed); err != nil {
		return APIKey{}, "", err
	}
	if err := WriteAPIKey(dir, gkey, k); err != nil {
		return APIKey{}, "", err
	}
	return k, TokenPrefix + id + "_" + base64.RawURLEncoding.EncodeToString(secret), nil
}

// WriteKeyEnvelope seals, to the key's public key, the table keys g lets
// its owner decrypt.
func WriteKeyEnvelope(dir string, server *keyring.Keyring, gkey []byte, g Grants, k APIKey) error {
	g.PublicKey = k.PublicKey
	env, err := SealEnvelope(server, gkey, g)
	if err != nil {
		return err
	}
	path, err := keyPath(dir, k.ID, ".envelope")
	if err != nil {
		return err
	}
	return writeReplace(path, env)
}

type sealedAPIKey struct {
	Key APIKey `json:"key"`
	MAC string `json:"mac"`
}

func apiKeyMAC(gkey []byte, k APIKey) ([]byte, error) {
	body, err := json.Marshal(k)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, gkey)
	m.Write([]byte("pcl-apikey-file/1|"))
	m.Write(body)
	return m.Sum(nil), nil
}

// WriteAPIKey writes the authenticated description of k.
func WriteAPIKey(dir string, gkey []byte, k APIKey) error {
	mac, err := apiKeyMAC(gkey, k)
	if err != nil {
		return err
	}
	data, err := json.Marshal(sealedAPIKey{Key: k, MAC: base64.StdEncoding.EncodeToString(mac)})
	if err != nil {
		return err
	}
	path, err := keyPath(dir, k.ID, ".json")
	if err != nil {
		return err
	}
	return writeReplace(path, data)
}

// ReadAPIKey reads and checks the description of key id.
func ReadAPIKey(dir string, gkey []byte, id string) (APIKey, error) {
	path, err := keyPath(dir, id, ".json")
	if err != nil {
		return APIKey{}, err
	}
	data, err := os.ReadFile(path) // #nosec G304 -- id checked by keyPath
	if err != nil {
		return APIKey{}, ErrAPIKey
	}
	var s sealedAPIKey
	if err := json.Unmarshal(data, &s); err != nil {
		return APIKey{}, ErrAPIKey
	}
	mac, err := base64.StdEncoding.DecodeString(s.MAC)
	want, werr := apiKeyMAC(gkey, s.Key)
	if err != nil || werr != nil || !hmac.Equal(mac, want) || s.Key.ID != id {
		return APIKey{}, ErrAPIKey
	}
	return s.Key, nil
}

// ListAPIKeys returns the keys of owner (every key when owner is "").
func ListAPIKeys(dir string, gkey []byte, owner string) ([]APIKey, error) {
	matches, err := filepath.Glob(filepath.Join(KeyDir(dir), "*.json"))
	if err != nil {
		return nil, err
	}
	out := []APIKey{} // [] in JSON, never null
	for _, m := range matches {
		k, err := ReadAPIKey(dir, gkey, strings.TrimSuffix(filepath.Base(m), ".json"))
		if err == nil && (owner == "" || k.Owner == owner) {
			out = append(out, k)
		}
	}
	return out, nil
}

// OpenAPIKey opens the private key of k with the secret and then its
// envelope: the result is the session keyring.
func OpenAPIKey(dir string, gkey []byte, k APIKey, secret []byte) (*keyring.Keyring, error) {
	path, err := keyPath(dir, k.ID, ".key")
	if err != nil {
		return nil, err
	}
	sealed, err := os.ReadFile(path) // #nosec G304 -- id checked by keyPath
	if err != nil {
		return nil, ErrAPIKey
	}
	w, err := keyWrapper(k.ID, secret)
	if err != nil {
		return nil, err
	}
	holder, err := keyring.Open(sealed, w)
	if err != nil {
		return nil, ErrAPIKey // a wrong secret fails to open
	}
	defer holder.Wipe()
	epath, _ := keyPath(dir, k.ID, ".envelope")
	env, err := os.ReadFile(epath) // #nosec G304 -- id checked by keyPath
	if err != nil {
		return nil, ErrAPIKey
	}
	return OpenEnvelope(holder, gkey, k.Owner, env)
}

// RevokeAPIKey marks k revoked and removes its private key and envelope:
// the secret opens nothing afterwards. The description stays, for the
// record.
func RevokeAPIKey(dir string, gkey []byte, k APIKey) error {
	k.Revoked = true
	if err := WriteAPIKey(dir, gkey, k); err != nil {
		return err
	}
	var errs []error
	for _, ext := range []string{".key", ".envelope"} {
		path, _ := keyPath(dir, k.ID, ext)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
