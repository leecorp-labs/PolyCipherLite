package keyring

import "time"

// EventKind names an auditable keyring action.
type EventKind string

// Auditable keyring actions.
const (
	EventRotate EventKind = "rotate" // a data key was added to a purpose
	EventSeal   EventKind = "seal"   // the keyring was sealed under a KEK
	EventOpen   EventKind = "open"   // a sealed keyring was opened
	EventShare  EventKind = "share"  // the keys of a purpose were copied into another keyring
	EventRetire EventKind = "retire" // an old data key was removed from a purpose
	EventImport EventKind = "import" // the keys of a purpose were copied in from another keyring
)

// Event describes one keyring action, successful or not. It never carries key
// material or passphrases.
type Event struct {
	Kind    EventKind
	Purpose string // EventRotate and EventRetire
	KeyID   uint32 // EventRotate (0 on failure) and EventRetire
	Err     error  // nil on success
}

// Option configures a keyring.
type Option func(*options)

type options struct {
	observer func(Event)
	argon2   Argon2Params
	pepper   []byte
	now      func() time.Time
}

// WithClock sets the clock that dates new keys and OlderThan (default
// time.Now), for tests.
func WithClock(now func() time.Time) Option {
	return func(o *options) { o.now = now }
}

// WithObserver registers fn to receive an Event for every rotate, seal and
// open, including failed ones (e.g. a wrong passphrase). Use it to write
// audit records. fn must not block for long.
func WithObserver(fn func(Event)) Option {
	return func(o *options) { o.observer = fn }
}

// WithArgon2Params sets the Argon2id cost used by SealWithPassphrase. The
// default is DefaultArgon2Params. Invalid values make SealWithPassphrase fail.
func WithArgon2Params(p Argon2Params) Option {
	return func(o *options) { o.argon2 = p }
}

// MinPepperSize is the smallest pepper accepted by WithPepper.
const MinPepperSize = 32

// WithPepper makes SealWithPassphrase and OpenWithPassphrase also depend on
// pepper, a secret kept outside the keyring file (e.g. derived from the
// server keyring). A copy of the sealed keyring is then useless for guessing
// passphrases without the pepper. Keyrings sealed with a pepper need it to
// open (ErrPepperRequired), and a caller with a pepper refuses keyrings
// sealed without one. A pepper shorter than MinPepperSize makes sealing and
// opening fail with ErrFormat. The pepper is copied.
func WithPepper(pepper []byte) Option {
	return func(o *options) { o.pepper = append(make([]byte, 0, len(pepper)), pepper...) }
}

func buildOptions(opts []Option) options {
	o := options{argon2: DefaultArgon2Params, now: time.Now}
	for _, fn := range opts {
		fn(&o)
	}
	if o.now == nil {
		o.now = time.Now
	}
	return o
}
