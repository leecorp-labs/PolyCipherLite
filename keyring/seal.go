package keyring

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

// Sealed format (JSON, version 1):
//
//	format, version, kek  header, authenticated as associated data
//	wrapped_key           random data key wrapped by the KEK
//	nonce, ciphertext     key list encrypted with XChaCha20-Poly1305
//	                      under the data key
//
// Any change to the header, the wrapped key or the ciphertext makes Open fail
// with ErrWrongKey.
const (
	formatName    = "polycipherlite-keyring"
	formatVersion = 1
	kindWrapper   = "wrapper"
	kindPass      = "passphrase"
	saltSize      = 16
	maxSealedSize = 16 << 20
)

type kekInfo struct {
	Kind   string        `json:"kind"`
	Salt   []byte        `json:"salt,omitempty"`
	Argon2 *Argon2Params `json:"argon2id,omitempty"`
	// Pepper records that the KEK also depends on a secret held outside the
	// keyring file (WithPepper). Authenticated with the rest of the header.
	Pepper bool `json:"pepper,omitempty"`
}

type envelope struct {
	Format     string  `json:"format"`
	Version    int     `json:"version"`
	KEK        kekInfo `json:"kek"`
	WrappedKey []byte  `json:"wrapped_key"`
	Nonce      []byte  `json:"nonce"`
	Ciphertext []byte  `json:"ciphertext"`
}

type payloadPurpose struct {
	Active uint32            `json:"active"`
	Keys   map[uint32][]byte `json:"keys"`
	// Created is when each key was made, in Unix seconds; keyrings sealed
	// before it existed lack it (dates unknown).
	Created map[uint32]int64 `json:"created,omitempty"`
}

type payload struct {
	Purposes map[string]payloadPurpose `json:"purposes"`
}

// headerAAD binds the header fields to both encryption steps.
func (e *envelope) headerAAD() ([]byte, error) {
	h, err := json.Marshal(struct {
		Format  string  `json:"format"`
		Version int     `json:"version"`
		KEK     kekInfo `json:"kek"`
	}{e.Format, e.Version, e.KEK})
	if err != nil {
		return nil, err
	}
	return append([]byte("pcl-keyring|"), h...), nil
}

// Seal encrypts the keyring under the KEK held by w.
func (r *Keyring) Seal(w Wrapper) ([]byte, error) {
	if w == nil {
		return nil, errors.New("keyring: nil wrapper")
	}
	return r.seal(w, kekInfo{Kind: kindWrapper})
}

// SealWithPassphrase encrypts the keyring under a KEK derived from passphrase
// with Argon2id (WithArgon2Params) and a new random salt.
func (r *Keyring) SealWithPassphrase(passphrase []byte) ([]byte, error) {
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	params := r.opts.argon2
	w, err := passphraseWrapper(passphrase, salt, params, r.opts.pepper)
	if err != nil {
		r.emit(Event{Kind: EventSeal, Err: err})
		return nil, err
	}
	return r.seal(w, kekInfo{Kind: kindPass, Salt: salt, Argon2: &params, Pepper: r.opts.pepper != nil})
}

func (r *Keyring) seal(w Wrapper, kek kekInfo) (sealed []byte, err error) {
	defer func() { r.emit(Event{Kind: EventSeal, Err: err}) }()
	plain, err := r.marshalKeys()
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	env := envelope{Format: formatName, Version: formatVersion, KEK: kek}
	aad, err := env.headerAAD()
	if err != nil {
		return nil, err
	}
	dataKey := make([]byte, KeySize)
	defer clear(dataKey)
	if _, err := rand.Read(dataKey); err != nil {
		return nil, err
	}
	if env.WrappedKey, err = w.Wrap(dataKey, aad); err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(dataKey)
	if err != nil {
		return nil, err
	}
	env.Nonce = make([]byte, aead.NonceSize())
	if _, err := rand.Read(env.Nonce); err != nil {
		return nil, err
	}
	env.Ciphertext = aead.Seal(nil, env.Nonce, plain, append(aad, env.WrappedKey...))
	return json.Marshal(env)
}

// marshalKeys encodes the key list while holding the read lock, so a
// concurrent Rotate cannot change the maps being encoded.
func (r *Keyring) marshalKeys() ([]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p := payload{Purposes: make(map[string]payloadPurpose, len(r.purposes))}
	for name, pk := range r.purposes {
		p.Purposes[name] = payloadPurpose{Active: pk.active, Keys: pk.keys, Created: pk.created}
	}
	return json.Marshal(p)
}

// Open decrypts a keyring sealed with Seal, using the KEK held by w.
func Open(sealed []byte, w Wrapper, opts ...Option) (*Keyring, error) {
	r := New(opts...)
	env, err := parseEnvelope(sealed, kindWrapper)
	if err == nil && w == nil {
		err = errors.New("keyring: nil wrapper")
	}
	if err != nil {
		r.emit(Event{Kind: EventOpen, Err: err})
		return nil, err
	}
	return r.open(env, w)
}

// OpenWithPassphrase decrypts a keyring sealed with SealWithPassphrase.
func OpenWithPassphrase(sealed, passphrase []byte, opts ...Option) (*Keyring, error) {
	r := New(opts...)
	env, err := parseEnvelope(sealed, kindPass)
	var w Wrapper
	if err == nil {
		err = checkPassphraseHeader(env, r.opts.pepper)
	}
	if err == nil {
		w, err = passphraseWrapper(passphrase, env.KEK.Salt, *env.KEK.Argon2, r.opts.pepper)
	}
	if err != nil {
		r.emit(Event{Kind: EventOpen, Err: err})
		return nil, err
	}
	return r.open(env, w)
}

// checkPassphraseHeader validates the KEK header of a passphrase keyring
// against the pepper the caller holds. A caller with a pepper refuses a
// keyring sealed without one: otherwise whoever can write the keyring store
// could replace a user's keyring with one sealed under a passphrase of their
// choice.
func checkPassphraseHeader(env *envelope, pepper []byte) error {
	switch {
	case env.KEK.Argon2 == nil || len(env.KEK.Salt) < saltSize || len(env.KEK.Salt) > 64:
		return ErrFormat
	case env.KEK.Pepper && pepper == nil:
		return ErrPepperRequired
	case !env.KEK.Pepper && pepper != nil:
		return errors.Join(ErrFormat, errors.New("keyring: sealed without the required pepper"))
	}
	return nil
}

func parseEnvelope(sealed []byte, kind string) (*envelope, error) {
	if len(sealed) > maxSealedSize {
		return nil, ErrFormat
	}
	dec := json.NewDecoder(bytes.NewReader(sealed))
	dec.DisallowUnknownFields()
	var env envelope
	if err := dec.Decode(&env); err != nil {
		return nil, ErrFormat
	}
	if env.Format != formatName || env.Version != formatVersion || env.KEK.Kind != kind {
		return nil, ErrFormat
	}
	return &env, nil
}

func (r *Keyring) open(env *envelope, w Wrapper) (_ *Keyring, err error) {
	defer func() { r.emit(Event{Kind: EventOpen, Err: err}) }()
	aad, err := env.headerAAD()
	if err != nil {
		return nil, ErrFormat
	}
	dataKey, err := w.Unwrap(env.WrappedKey, aad)
	if err != nil {
		return nil, ErrWrongKey
	}
	defer clear(dataKey)
	aead, err := chacha20poly1305.NewX(dataKey)
	if err != nil || len(env.Nonce) != aead.NonceSize() {
		return nil, ErrWrongKey
	}
	plain, err := aead.Open(nil, env.Nonce, env.Ciphertext, append(aad, env.WrappedKey...))
	if err != nil {
		return nil, ErrWrongKey
	}
	defer clear(plain)
	var p payload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, ErrFormat
	}
	if err := r.load(p); err != nil {
		return nil, err
	}
	return r, nil
}

// load validates a decrypted payload and installs it. The same key material
// under two ids or two purposes is rejected: Rotate never produces it, so it
// means a forged or broken keyring.
func (r *Keyring) load(p payload) error {
	purposes := make(map[string]*purposeKeys, len(p.Purposes))
	seen := map[string]struct{}{}
	for name, pp := range p.Purposes {
		pk, err := loadPurpose(name, pp, seen)
		if err != nil {
			return err
		}
		purposes[name] = pk
	}
	r.mu.Lock()
	r.purposes = purposes
	r.mu.Unlock()
	return nil
}

// loadPurpose validates the keys and dates of one purpose; seen collects the
// key material of every purpose, which must never repeat.
func loadPurpose(name string, pp payloadPurpose, seen map[string]struct{}) (*purposeKeys, error) {
	if !purposeSyntax.MatchString(name) {
		return nil, ErrFormat
	}
	if _, ok := pp.Keys[pp.Active]; !ok || pp.Active == 0 {
		return nil, ErrFormat
	}
	pk := &purposeKeys{active: pp.Active, keys: make(map[uint32][]byte, len(pp.Keys))}
	var err error
	if pk.created, err = loadDates(pp); err != nil {
		return nil, err
	}
	for id, material := range pp.Keys {
		if id == 0 || id > pp.Active || len(material) != KeySize {
			return nil, ErrFormat
		}
		if _, dup := seen[string(material)]; dup {
			return nil, ErrFormat
		}
		seen[string(material)] = struct{}{}
		pk.keys[id] = material
	}
	return pk, nil
}

// loadDates returns the creation dates of a purpose; each must belong to
// one of its keys.
func loadDates(pp payloadPurpose) (map[uint32]int64, error) {
	out := make(map[uint32]int64, len(pp.Created))
	for id, s := range pp.Created {
		if _, ok := pp.Keys[id]; !ok || s < 0 {
			return nil, ErrFormat
		}
		out[id] = s
	}
	return out, nil
}
