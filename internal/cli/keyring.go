package cli

import (
	"context"
	"crypto/subtle"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/leecorp-labs/PolyCipherLite/internal/passrule"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// passphrase reads one passphrase.
func (o *opts) passphrase(prompt string) ([]byte, error) {
	p, err := o.env.ReadPass(prompt, o.passFD)
	if err != nil {
		return nil, err
	}
	if len(p) == 0 {
		return nil, errors.New(o.env.Msg.T("err.passphrase_empty"))
	}
	return p, nil
}

// newPassphrase reads a new passphrase twice, checks both match and checks
// its length (passrule.MinServer for the server's secrets, passrule.MinUser
// for users).
func (o *opts) newPassphrase(minimum int) ([]byte, error) {
	p, err := o.passphrase(o.env.Msg.T("prompt.new_passphrase", minimum))
	if err != nil {
		return nil, err
	}
	if err := passrule.Check(p, minimum); err != nil {
		clear(p)
		return nil, err
	}
	again, err := o.passphrase(o.env.Msg.T("prompt.repeat_passphrase"))
	if err != nil {
		clear(p)
		return nil, err
	}
	defer clear(again)
	if subtle.ConstantTimeCompare(p, again) != 1 {
		clear(p)
		return nil, errors.New(o.env.Msg.T("err.passphrase_mismatch"))
	}
	return p, nil
}

// openKeyring reads and opens a keyring file; the passphrase is returned so
// the caller can seal it again (and must clear it).
func (o *opts) openKeyring(path, prompt string) (*keyring.Keyring, []byte, error) {
	sealed, err := os.ReadFile(path) // #nosec G304 -- path is the keyring file chosen by the operator
	if err != nil {
		return nil, nil, err
	}
	pass, err := o.passphrase(prompt)
	if err != nil {
		return nil, nil, err
	}
	r, err := keyring.OpenWithPassphrase(sealed, pass, keyring.WithObserver(o.audit.keyring))
	if err != nil {
		clear(pass)
		return nil, nil, err
	}
	return r, pass, nil
}

// refuseExisting fails when path exists. Commands call it early, before
// asking for a passphrase, and writeNew calls it again before writing.
func refuseExisting(path string) error {
	if _, err := os.Stat(path); err == nil {
		return &os.PathError{Op: "create", Path: path, Err: os.ErrExist}
	}
	return nil
}

// writeNew writes data to a file that must not exist, readable only by the
// owner, through a temporary file renamed into place.
func writeNew(path string, data []byte) error {
	if err := refuseExisting(path); err != nil {
		return err
	}
	return replace(path, data)
}

// replace atomically replaces path with data (mode 0600).
func replace(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pclite-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

func keyringInit(_ context.Context, o *opts) error {
	if err := o.require("keyring", o.keyring); err != nil {
		return err
	}
	if err := refuseExisting(o.keyring); err != nil {
		return err
	}
	pass, err := o.newPassphrase(passrule.MinServer)
	if err != nil {
		return err
	}
	defer clear(pass)
	sealed, err := keyring.New(keyring.WithObserver(o.audit.keyring)).SealWithPassphrase(pass)
	if err != nil {
		return err
	}
	if err := writeNew(o.keyring, sealed); err != nil {
		return err
	}
	o.say("ok.keyring_created", o.keyring)
	return nil
}

func keyringRotate(_ context.Context, o *opts) error {
	if err := o.require("keyring", o.keyring, "purpose", o.purpose); err != nil {
		return err
	}
	r, pass, err := o.openKeyring(o.keyring, o.env.Msg.T("prompt.passphrase"))
	if err != nil {
		return err
	}
	defer clear(pass)
	defer r.Wipe()
	k, err := r.Rotate(o.purpose)
	if err != nil {
		return err
	}
	sealed, err := r.SealWithPassphrase(pass)
	if err != nil {
		return err
	}
	if err := replace(o.keyring, sealed); err != nil {
		return err
	}
	o.say("ok.rotated", o.purpose, k.ID())
	return nil
}

func keyringShare(_ context.Context, o *opts) error {
	if err := o.require("keyring", o.keyring, "purpose", o.purpose, "out", o.out); err != nil {
		return err
	}
	r, pass, err := o.openKeyring(o.keyring, o.env.Msg.T("prompt.passphrase"))
	if err != nil {
		return err
	}
	clear(pass)
	defer r.Wipe()
	purposes := strings.Split(o.purpose, ",")
	user, err := r.Share(purposes, keyring.WithObserver(o.audit.keyring))
	if err != nil {
		return err
	}
	defer user.Wipe()
	userPass, err := o.newPassphrase(passrule.MinUser)
	if err != nil {
		return err
	}
	defer clear(userPass)
	sealed, err := user.SealWithPassphrase(userPass)
	if err != nil {
		return err
	}
	if err := writeNew(o.out, sealed); err != nil {
		return err
	}
	o.say("ok.shared", o.out, len(purposes))
	return nil
}

// passfileCmd writes a passphrase to a file readable only by its owner, for
// a service that opens its keyring without the seal (pclited). Storing a
// passphrase on disk is the unsealed mode; it is audited.
func passfileCmd(_ context.Context, o *opts) error {
	if err := o.require("out", o.out); err != nil {
		return err
	}
	if err := refuseExisting(o.out); err != nil {
		return err
	}
	pass, err := o.newPassphrase(passrule.MinServer)
	if err != nil {
		return err
	}
	defer clear(pass)
	err = writeNew(o.out, pass)
	o.audit.op("passfile", o.out, err)
	if err != nil {
		return err
	}
	o.say("ok.passfile", o.out)
	return nil
}
