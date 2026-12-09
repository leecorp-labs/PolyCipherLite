package cli

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/policy"
)

// Key retirement (ARCHITECTURE D26): rekey moves the data to the active keys;
// keyring retire removes an old key once nothing uses it.

var (
	errAnchorRoot = errors.New("pclite: key 1 of a file purpose derives the anchor and cannot be retired")
	errUnprovable = errors.New("pclite: only file:, column: and table: keys can be proven unused")
	errFileInUse  = errors.New("pclite: database pages still use this key; run pclite rekey")
)

// rekeyCmd rewrites the pages with the active file key (new anchor) and,
// with --policy, re-encrypts the sealed values with the active value keys.
func rekeyCmd(ctx context.Context, o *opts) error {
	s, err := o.openSession()
	if err != nil {
		return err
	}
	defer s.close()
	a, err := aeadvfs.Rekey(ctx, s.db)
	o.audit.op("rekey", o.db, err)
	if err != nil {
		return err
	}
	if err := writeAnchor(o.dbAnchorPath(), a, false); err != nil {
		return err
	}
	cells := 0
	if o.policy != "" {
		d, err := o.policyDB(s)
		if err != nil {
			return err
		}
		cells, err = d.Reencrypt(ctx)
		o.audit.op("reencrypt", o.db, err)
		if err != nil {
			return err
		}
		if a, err = aeadvfs.ComputeAnchor(ctx, s.db); err != nil {
			return err
		}
		if err := writeAnchor(o.dbAnchorPath(), a, false); err != nil {
			return err
		}
	}
	o.say("ok.rekeyed", cells, o.dbAnchorPath())
	return nil
}

// policyDB opens the policy file over the session database.
func (o *opts) policyDB(s *session) (*policy.DB, error) {
	raw, err := os.ReadFile(o.policy) // #nosec G304 -- policy file chosen by the operator
	if err != nil {
		return nil, err
	}
	p, err := policy.ParseJSON(raw)
	if err != nil {
		return nil, err
	}
	return policy.New(s.db, p, s.ring)
}

// keyringRetire removes key --id of --purpose after proving that nothing
// in --db uses it (file purpose: the pages; column or table purpose: the
// sealed values listed by --policy, the file opened with --db-purpose).
func keyringRetire(ctx context.Context, o *opts) error {
	target, isFile, err := o.retireTarget()
	if err != nil {
		return err
	}
	s, err := o.openSession()
	if err != nil {
		return err
	}
	defer s.close()
	err = o.checkUnused(ctx, s, target, isFile)
	if err == nil {
		err = s.ring.Retire(target, uint32(o.id)) // #nosec G115 -- checked against math.MaxUint32 in keyringRetire
	}
	if err == nil {
		err = o.resealKeyring(s)
	}
	o.audit.op("keyring.retire", fmt.Sprintf("%s#%d", target, o.id), err)
	if err != nil {
		return err
	}
	o.say("ok.retired", target, o.id)
	return nil
}

// retireTarget validates the options and points o.purpose at the file
// purpose used to open the database.
func (o *opts) retireTarget() (target string, isFile bool, err error) {
	if err := o.require("keyring", o.keyring, "purpose", o.purpose, "db", o.db); err != nil {
		return "", false, err
	}
	if o.id == 0 || o.id > math.MaxUint32 {
		return "", false, usageError{o.env.Msg.T("err.missing_option", "id")}
	}
	target = o.purpose
	isFile = strings.HasPrefix(target, "file:")
	switch {
	case isFile && o.id == 1:
		return "", false, errAnchorRoot
	case isFile:
		return target, true, nil
	case !strings.HasPrefix(target, "column:") && !strings.HasPrefix(target, "table:"):
		return "", false, errUnprovable
	}
	if err := o.require("policy", o.policy, "db-purpose", o.dbPurpose); err != nil {
		return "", false, err
	}
	o.purpose = o.dbPurpose
	return target, false, nil
}

func (o *opts) checkUnused(ctx context.Context, s *session, target string, isFile bool) error {
	if !isFile {
		d, err := o.policyDB(s)
		if err != nil {
			return err
		}
		return d.CheckRetire(ctx, target, uint32(o.id)) // #nosec G115 -- checked against math.MaxUint32 in keyringRetire
	}
	usage, err := aeadvfs.KeyUsage(ctx, s.db)
	if err != nil {
		return err
	}
	if usage[uint32(o.id)] > 0 { // #nosec G115 -- checked against math.MaxUint32 in keyringRetire
		return errFileInUse
	}
	return nil
}

// resealKeyring writes the session keyring back under its passphrase.
func (o *opts) resealKeyring(s *session) error {
	sealed, err := s.ring.SealWithPassphrase(s.pass)
	if err != nil {
		return err
	}
	return replace(o.keyring, sealed)
}
