package cli

import (
	"context"
	"errors"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
)

// checkSide validates the target (export) or source (import) options:
// either another purpose, or plaintext, never both.
func (o *opts) checkSide(purposeFlag, plaintextFlag string) error {
	switch {
	case o.plaintext && (o.otherPurpose != "" || o.otherKeyring != ""):
		return usageError{o.env.Msg.T("err.conflicting_options", plaintextFlag, purposeFlag)}
	case !o.plaintext && o.otherPurpose == "":
		return usageError{o.env.Msg.T("err.missing_option", purposeFlag)}
	}
	return nil
}

// errPlaintextSealed: with the seal enabled nothing leaves in plaintext
// (ARCHITECTURE D25).
var errPlaintextSealed = errors.New("pclite: the seal is enabled; plaintext export refused")

func exportCmd(ctx context.Context, o *opts) error {
	if err := o.require("out", o.out); err != nil {
		return err
	}
	if err := o.checkSide("to-purpose", "insecure-plaintext"); err != nil {
		return err
	}
	s, err := o.openSession()
	if err != nil {
		return err
	}
	defer s.close()
	eo, err := o.exportTarget(s)
	if err != nil {
		return err
	}
	a, err := aeadvfs.Export(ctx, s.db, o.out, eo)
	if err != nil {
		return err
	}
	if !o.plaintext {
		if err := writeAnchor(o.out+".anchor", a, true); err != nil {
			return err
		}
	}
	o.say("ok.exported", o.out)
	return nil
}

// exportTarget is the other purpose, or plaintext after the two warnings
// (refused while the seal is enabled).
func (o *opts) exportTarget(s *session) (aeadvfs.ExportOptions, error) {
	eo := aeadvfs.ExportOptions{Audit: o.audit.file}
	if !o.plaintext {
		var err error
		eo.To, err = o.otherVFS(s)
		return eo, err
	}
	if s.sealed() {
		o.audit.op("export.refused", o.out, errPlaintextSealed)
		return eo, errPlaintextSealed
	}
	o.warn("warn.no_seal")
	o.warn("warn.no_key")
	eo.AllowPlaintext = true
	return eo, nil
}

func importCmd(ctx context.Context, o *opts) error {
	if err := o.require("from", o.from); err != nil {
		return err
	}
	if err := o.checkSide("from-purpose", "from-plaintext"); err != nil {
		return err
	}
	s, err := o.openSession()
	if err != nil {
		return err
	}
	defer s.close()
	from := ""
	if !o.plaintext {
		if from, err = o.otherVFS(s); err != nil {
			return err
		}
	}
	a, err := aeadvfs.Import(ctx, s.db, o.from, from, o.audit.file)
	if err != nil {
		return err
	}
	if err := writeAnchor(o.dbAnchorPath(), a, false); err != nil {
		return err
	}
	o.say("ok.imported", o.dbAnchorPath())
	return nil
}
