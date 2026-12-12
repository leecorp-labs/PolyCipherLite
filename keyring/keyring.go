// Package keyring manages the data keys (DEKs) of every encryption layer.
//
// Each purpose (for example "file:main" or "column:users.email") owns a list
// of random 256-bit keys identified by an increasing id. The newest key is the
// active one; older keys stay available to decrypt existing data until the
// application re-encrypts it. Rotate adds a key to a purpose.
//
// A keyring is stored sealed: Seal and SealWithPassphrase encrypt it under a
// key-encryption key (KEK); Open and OpenWithPassphrase reverse it. Rotating
// the KEK means opening with the old one and sealing with the new one; the
// data keys do not change, so no data has to be re-encrypted.
package keyring

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"math"
	"regexp"
	"sort"
	"sync"
	"time"
)

// KeySize is the size in bytes of every data key.
const KeySize = 32

// Errors returned by the package. They are part of the API.
var (
	// ErrWrongKey means the KEK is wrong or the sealed keyring was altered;
	// authenticated encryption cannot tell the two apart.
	ErrWrongKey = errors.New("keyring: wrong key or tampered keyring")
	// ErrFormat means the sealed keyring is malformed or uses unsupported
	// parameters.
	ErrFormat = errors.New("keyring: invalid keyring format")
	// ErrInvalidPurpose means a purpose name does not match the allowed syntax.
	ErrInvalidPurpose = errors.New("keyring: invalid purpose")
	// ErrUnknownPurpose means the keyring has no key for the purpose.
	ErrUnknownPurpose = errors.New("keyring: unknown purpose")
	// ErrUnknownKey means the purpose has no key with the given id.
	ErrUnknownKey = errors.New("keyring: unknown key id")
	// ErrActiveKey means Retire was asked for the active key of a purpose.
	ErrActiveKey = errors.New("keyring: the active key cannot be retired")
	// ErrPepperRequired means the keyring was sealed with a pepper and none
	// was given (WithPepper).
	ErrPepperRequired = errors.New("keyring: pepper required")
	// ErrPurposeExists means Import was asked for a purpose the keyring
	// already holds.
	ErrPurposeExists = errors.New("keyring: purpose exists")
	// ErrKeyConflict means Merge found one key id with two different keys.
	ErrKeyConflict = errors.New("keyring: same key id, different key")
)

// purposeSyntax: lowercase ASCII, digits and ". _ : -", up to 128 bytes.
var purposeSyntax = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:-]{0,127}$`)

// Key is one data key of a purpose.
type Key struct {
	purpose  string
	id       uint32
	material []byte
	created  time.Time
}

// Created returns when the key was made by Rotate, or the zero time for a
// key from a keyring sealed before dates were recorded.
func (k Key) Created() time.Time { return k.created }

// Purpose returns the purpose the key belongs to.
func (k Key) Purpose() string { return k.purpose }

// ID returns the key id, unique within its purpose. Stored ciphertexts carry
// it so they can be decrypted after a rotation.
func (k Key) ID() uint32 { return k.id }

// Bytes returns a copy of the key material.
func (k Key) Bytes() []byte { return append([]byte(nil), k.material...) }

// Derive returns n bytes derived from the key with HKDF-SHA256, bound to the
// key purpose and to info. Use it to get independent subkeys from one data
// key (e.g. one for encryption and one for a blind index).
func (k Key) Derive(info string, n int) ([]byte, error) {
	return hkdf.Key(sha256.New, k.material, nil, k.purpose+"|"+info, n)
}

type purposeKeys struct {
	active  uint32
	keys    map[uint32][]byte
	created map[uint32]int64 // Unix seconds; absent = unknown
}

func (pk *purposeKeys) createdAt(id uint32) time.Time {
	if s, ok := pk.created[id]; ok {
		return time.Unix(s, 0).UTC()
	}
	return time.Time{}
}

// clone copies pk, keys and dates.
func (pk *purposeKeys) clone() *purposeKeys {
	cp := &purposeKeys{active: pk.active, keys: make(map[uint32][]byte, len(pk.keys)), created: make(map[uint32]int64, len(pk.created))}
	for id, material := range pk.keys {
		cp.keys[id] = append([]byte(nil), material...)
	}
	for id, s := range pk.created {
		cp.created[id] = s
	}
	return cp
}

// Keyring holds the data keys of every purpose. It is safe for concurrent use.
type Keyring struct {
	mu       sync.RWMutex
	purposes map[string]*purposeKeys
	opts     options
}

// New returns an empty keyring.
func New(opts ...Option) *Keyring {
	return &Keyring{purposes: map[string]*purposeKeys{}, opts: buildOptions(opts)}
}

// Rotate adds a new random key to purpose and makes it the active one. The
// first call for a purpose creates it.
func (r *Keyring) Rotate(purpose string) (key Key, err error) {
	defer func() { r.emit(Event{Kind: EventRotate, Purpose: purpose, KeyID: key.id, Err: err}) }()
	if !purposeSyntax.MatchString(purpose) {
		return Key{}, ErrInvalidPurpose
	}
	material := make([]byte, KeySize)
	if _, err := rand.Read(material); err != nil {
		return Key{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	pk := r.purposes[purpose]
	if pk == nil {
		pk = &purposeKeys{keys: map[uint32][]byte{}, created: map[uint32]int64{}}
		r.purposes[purpose] = pk
	}
	if pk.active == math.MaxUint32 {
		return Key{}, errors.New("keyring: key ids exhausted for purpose")
	}
	pk.active++
	pk.keys[pk.active] = material
	now := r.opts.now().UTC().Truncate(time.Second)
	if pk.created == nil {
		pk.created = map[uint32]int64{}
	}
	pk.created[pk.active] = now.Unix()
	return Key{purpose: purpose, id: pk.active, material: append([]byte(nil), material...), created: now}, nil
}

// Active returns the newest key of purpose, the one used to encrypt.
func (r *Keyring) Active(purpose string) (Key, error) {
	id, err := r.ActiveID(purpose)
	if err != nil {
		return Key{}, err
	}
	return r.Lookup(purpose, id)
}

// ActiveID returns the id of the active key of purpose without copying the
// key material. Use it on hot paths to detect a rotation.
func (r *Keyring) ActiveID(purpose string) (uint32, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	pk := r.purposes[purpose]
	if pk == nil {
		return 0, ErrUnknownPurpose
	}
	return pk.active, nil
}

// Retire removes the old key id from purpose (ARCHITECTURE D26), so data
// sealed with it can no longer be opened with this keyring. The active key
// cannot be retired. The keyring cannot know whether data still uses the
// key: check first (aeadvfs.KeyUsage, policy.DB.CheckRetire) and re-encrypt
// (aeadvfs.Rekey, policy.DB.Reencrypt). Copies made earlier (Share, old
// sealed files) keep the key. Seal the keyring again to persist it.
func (r *Keyring) Retire(purpose string, id uint32) (err error) {
	defer func() { r.emit(Event{Kind: EventRetire, Purpose: purpose, KeyID: id, Err: err}) }()
	r.mu.Lock()
	defer r.mu.Unlock()
	pk := r.purposes[purpose]
	switch {
	case pk == nil:
		return ErrUnknownPurpose
	case id == pk.active:
		return ErrActiveKey
	}
	material, ok := pk.keys[id]
	if !ok {
		return ErrUnknownKey
	}
	clear(material)
	delete(pk.keys, id)
	delete(pk.created, id)
	return nil
}

// Lookup returns the key of purpose with the given id, to decrypt data
// written before a rotation.
func (r *Keyring) Lookup(purpose string, id uint32) (Key, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	pk := r.purposes[purpose]
	if pk == nil {
		return Key{}, ErrUnknownPurpose
	}
	material, ok := pk.keys[id]
	if !ok {
		return Key{}, ErrUnknownKey
	}
	return Key{purpose: purpose, id: id, material: append([]byte(nil), material...), created: pk.createdAt(id)}, nil
}

// OlderThan lists, sorted, the purposes whose active key was made more than
// age ago (by the keyring's clock, WithClock), and those whose date is
// unknown: the keys an application should rotate. It changes nothing.
func (r *Keyring) OlderThan(age time.Duration) []string {
	limit := r.opts.now().Add(-age)
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []string
	for name, pk := range r.purposes {
		if at := pk.createdAt(pk.active); at.IsZero() || at.Before(limit) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Share returns a new keyring holding only the given purposes, with all their
// keys, for example the keyring of one user, holding the columns, tables and
// databases that user may access. Seal it under that user's passphrase or
// KEK. Every purpose shared (or refused) is reported to this keyring's
// observer as EventShare. Revoking access later means rotating the purpose
// and re-encrypting: a shared copy keeps the keys it received.
func (r *Keyring) Share(purposes []string, opts ...Option) (*Keyring, error) {
	out := New(opts...)
	events, err := r.copyPurposes(out, purposes)
	for _, e := range events { // emitted outside the lock, like Rotate
		r.emit(e)
	}
	if err != nil {
		out.Wipe()
		return nil, err
	}
	return out, nil
}

func (r *Keyring) copyPurposes(out *Keyring, purposes []string) ([]Event, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	events := make([]Event, 0, len(purposes))
	for _, p := range purposes {
		pk := r.purposes[p]
		if pk == nil {
			return append(events, Event{Kind: EventShare, Purpose: p, Err: ErrUnknownPurpose}), ErrUnknownPurpose
		}
		cp := pk.clone()
		out.purposes[p] = cp
		events = append(events, Event{Kind: EventShare, Purpose: p, KeyID: pk.active})
	}
	return events, nil
}

// Import copies the given purposes of src, with all their keys, into this
// keyring, for example keys kept elsewhere into an open keyring. It refuses
// a purpose this keyring already holds and changes nothing on any error.
// Every purpose imported (or refused) is reported to this keyring's
// observer as EventImport.
func (r *Keyring) Import(src *Keyring, purposes []string) (err error) {
	defer func() {
		for _, p := range purposes {
			r.emit(Event{Kind: EventImport, Purpose: p, Err: err})
		}
	}()
	if src == r {
		return ErrPurposeExists
	}
	tmp, err := src.Share(purposes)
	if err != nil {
		return err
	}
	defer tmp.Wipe()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range purposes {
		if r.purposes[p] != nil {
			return ErrPurposeExists
		}
	}
	for p, pk := range tmp.purposes {
		r.purposes[p] = pk
	}
	tmp.purposes = map[string]*purposeKeys{} // moved, not wiped
	return nil
}

// Merge copies the given purposes of src into this keyring, adding only the
// key ids it lacks: a purpose it does not hold arrives whole, and one it
// holds gains the newer keys, with the newest active. A key id present in
// both with different material is refused (ErrKeyConflict) and nothing
// changes. Every purpose merged (or refused) is reported to this keyring's
// observer as EventImport.
func (r *Keyring) Merge(src *Keyring, purposes []string) (err error) {
	defer func() {
		for _, p := range purposes {
			r.emit(Event{Kind: EventImport, Purpose: p, Err: err})
		}
	}()
	if src == r {
		return nil
	}
	tmp, err := src.Share(purposes)
	if err != nil {
		return err
	}
	defer tmp.Wipe()
	r.mu.Lock()
	defer r.mu.Unlock()
	for p, in := range tmp.purposes {
		if have := r.purposes[p]; have != nil && have.conflicts(in) {
			return ErrKeyConflict
		}
	}
	for p, in := range tmp.purposes {
		if have := r.purposes[p]; have != nil {
			have.add(in)
			continue
		}
		r.purposes[p] = in
		delete(tmp.purposes, p) // moved, not wiped
	}
	return nil
}

// conflicts reports a key id held by both with different material.
func (pk *purposeKeys) conflicts(in *purposeKeys) bool {
	for id, m := range in.keys {
		if old, ok := pk.keys[id]; ok && subtle.ConstantTimeCompare(old, m) != 1 {
			return true
		}
	}
	return false
}

// add copies the key ids of in that pk lacks, with their dates; the newest
// becomes active.
func (pk *purposeKeys) add(in *purposeKeys) {
	if pk.created == nil {
		pk.created = map[uint32]int64{}
	}
	for id, m := range in.keys {
		if _, ok := pk.keys[id]; !ok {
			pk.keys[id] = append([]byte(nil), m...)
			if s, ok := in.created[id]; ok {
				pk.created[id] = s
			}
		}
	}
	pk.active = max(pk.active, in.active)
}

// Purposes returns the purposes of the keyring, sorted.
func (r *Keyring) Purposes() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.purposes))
	for name := range r.purposes {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Wipe overwrites the key material held by the keyring and empties it. Copies
// already returned by Active, Lookup or Bytes are not affected. The Go runtime
// may keep other copies; Wipe reduces exposure, it does not guarantee erasure.
func (r *Keyring) Wipe() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, pk := range r.purposes {
		for _, material := range pk.keys {
			clear(material)
		}
	}
	r.purposes = map[string]*purposeKeys{}
}

func (r *Keyring) emit(e Event) {
	if r.opts.observer != nil {
		r.opts.observer(e)
	}
}
