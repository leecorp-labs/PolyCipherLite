// Package cli implements the pclite command-line tool. Every command maps
// to one library call; texts come from the locales catalog; passphrases come
// from Env.ReadPass, never from arguments or environment values.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/internal/passrule"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/locales"
	"github.com/leecorp-labs/PolyCipherLite/policy"
)

// Env is what the tool needs from the outside world.
type Env struct {
	Out, Err io.Writer
	Msg      locales.Catalog
	// ReadPass reads one passphrase, showing prompt; a negative fd means the
	// terminal, otherwise a file descriptor (0 = stdin, for automation).
	ReadPass func(prompt string, fd int) ([]byte, error)
	// OpenAudit opens the audit destination ("" means Err).
	OpenAudit func(path string) (io.WriteCloser, error)
}

// ErrNoTerminal is returned by ReadPass implementations without a terminal.
var ErrNoTerminal = errors.New("cli: no terminal")

// usageError is shown with the usage text.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// Run executes args (without the program name) and returns the exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(env.Err, env.Msg.T("usage"))
		return 2
	}
	name, rest := args[0], args[1:]
	if (name == "keyring" || name == "user") && len(rest) > 0 {
		name, rest = name+" "+rest[0], rest[1:]
	}
	cmd, ok := commands[name]
	if !ok {
		_, _ = fmt.Fprintln(env.Err, env.Msg.T("err.unknown_command", name))
		_, _ = fmt.Fprint(env.Err, env.Msg.T("usage"))
		return 2
	}
	o, err := parse(name, rest, env)
	if err == nil {
		defer o.close()
		err = cmd(ctx, o)
	}
	if err == nil {
		return 0
	}
	_, _ = fmt.Fprintln(env.Err, describe(env.Msg, err))
	var u usageError
	if errors.As(err, &u) {
		_, _ = fmt.Fprint(env.Err, env.Msg.T("usage"))
		return 2
	}
	return 1
}

// knownErrors maps library errors to message keys.
var knownErrors = []struct {
	err error
	key string
}{
	{keyring.ErrWrongKey, "err.wrong_key"},
	{keyring.ErrUnknownPurpose, "err.unknown_purpose"},
	{aeadvfs.ErrRestoreInterrupted, "err.restore_interrupted"},
	{aeadvfs.ErrAnchorMismatch, "err.anchor_mismatch"},
	{aeadvfs.ErrAnchorBusy, "err.anchor_busy"},
	{aeadvfs.ErrBackupMismatch, "err.backup_mismatch"},
	{aeadvfs.ErrPlaintextRefused, "err.plaintext_refused"},
	{ErrNoTerminal, "err.no_terminal"},
	{errNeedsSeal, "err.backup_needs_seal"},
	{errPlaintextSealed, "err.plaintext_sealed"},
	{errAnchorRoot, "err.anchor_root"},
	{errRestoreInPlace, "err.restore_in_place"},
	{passrule.ErrTooShort, "err.passphrase_short"},
	{passrule.ErrTooLong, "err.passphrase_long"},
	{errUnprovable, "err.unprovable"},
	{errFileInUse, "err.file_key_in_use"},
	{policy.ErrKeyInUse, "err.value_key_in_use"},
	{policy.ErrIndexKey, "err.index_key"},
	{keyring.ErrActiveKey, "err.active_key"},
	{keyring.ErrUnknownKey, "err.unknown_key"},
}

// describe translates the errors the user can act on.
func describe(msg locales.Catalog, err error) string {
	var u usageError
	if errors.As(err, &u) {
		return u.msg
	}
	if key, ok := socketMessage(err); ok {
		return msg.T(key)
	}
	for _, k := range knownErrors {
		if errors.Is(err, k.err) {
			return msg.T(k.key)
		}
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		switch {
		case errors.Is(err, os.ErrExist):
			return msg.T("err.exists", pathErr.Path)
		case errors.Is(err, os.ErrNotExist):
			return msg.T("err.not_found", pathErr.Path)
		}
	}
	return msg.T("err.failed", err)
}

// opts holds the parsed options of one command.
type opts struct {
	env          Env
	audit        *auditLog
	keyring      string
	purpose      string
	db           string
	out          string
	from         string
	anchor       string
	otherKeyring string
	otherPurpose string
	plaintext    bool
	passFD       int
	name         string
	users        string
	grant        string
	server       string
	ca           string
	user         string
	query        string
	limit        int
	socket       string
	enable       bool
	id           uint64
	policy       string
	dbPurpose    string
	database     string // pclite sql --database: a database of the instance (default: the main one)
	replace      bool   // pclite restore --replace: set a damaged database aside
}

func parse(name string, args []string, env Env) (*opts, error) {
	o := &opts{env: env}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var auditPath string
	fs.StringVar(&auditPath, "audit", "", "")
	fs.IntVar(&o.passFD, "passphrase-fd", -1, "")
	fs.StringVar(&o.keyring, "keyring", "", "")
	fs.StringVar(&o.purpose, "purpose", "", "")
	fs.StringVar(&o.db, "db", "", "")
	fs.StringVar(&o.out, "out", "", "")
	fs.StringVar(&o.from, "from", "", "")
	fs.StringVar(&o.anchor, "anchor", "", "")
	fs.StringVar(&o.otherKeyring, "to-keyring", "", "")
	fs.StringVar(&o.otherPurpose, "to-purpose", "", "")
	fs.StringVar(&o.otherKeyring, "from-keyring", "", "")
	fs.StringVar(&o.otherPurpose, "from-purpose", "", "")
	fs.BoolVar(&o.plaintext, "insecure-plaintext", false, "")
	fs.BoolVar(&o.plaintext, "from-plaintext", false, "")
	fs.StringVar(&o.name, "name", "", "")
	fs.StringVar(&o.users, "users", "", "")
	fs.StringVar(&o.grant, "grant", "", "")
	fs.StringVar(&o.server, "server", "", "")
	fs.StringVar(&o.ca, "ca", "", "")
	fs.StringVar(&o.user, "user", "", "")
	fs.StringVar(&o.query, "query", "", "")
	fs.IntVar(&o.limit, "limit", 0, "")
	fs.StringVar(&o.socket, "socket", "", "")
	fs.BoolVar(&o.enable, "enable", false, "")
	fs.Uint64Var(&o.id, "id", 0, "")
	fs.StringVar(&o.policy, "policy", "", "")
	fs.StringVar(&o.dbPurpose, "db-purpose", "", "")
	fs.StringVar(&o.database, "database", "", "")
	fs.BoolVar(&o.replace, "replace", false, "")
	if err := fs.Parse(args); err != nil {
		return nil, usageError{env.Msg.T("err.bad_options", err)}
	}
	w, err := env.OpenAudit(auditPath)
	if err != nil {
		return nil, err
	}
	o.audit = &auditLog{w: w, command: name}
	return o, nil
}

func (o *opts) close() { _ = o.audit.w.Close() }

// require returns a usage error for the first empty option.
func (o *opts) require(pairs ...string) error {
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] == "" {
			return usageError{o.env.Msg.T("err.missing_option", pairs[i])}
		}
	}
	return nil
}

func (o *opts) say(key string, args ...any) {
	_, _ = fmt.Fprintln(o.env.Out, o.env.Msg.T(key, args...))
}

func (o *opts) warn(key string, args ...any) {
	_, _ = fmt.Fprintln(o.env.Err, o.env.Msg.T(key, args...))
}

type command func(context.Context, *opts) error

var commands = map[string]command{
	"keyring init":   keyringInit,
	"keyring rotate": keyringRotate,
	"keyring share":  keyringShare,
	"keyring retire": keyringRetire,
	"rekey":          rekeyCmd,
	"passfile":       passfileCmd,
	"user add":       userAdd,
	"user unblock":   userUnblock,
	"user revoke":    userRevoke,
	"sql":            sqlCmd,
	"unseal":         unsealCmd,
	"seal":           sealCmd,
	"anchor":         anchorCmd,
	"verify":         verifyCmd,
	"backup":         backupCmd,
	"restore":        restoreCmd,
	"export":         exportCmd,
	"import":         importCmd,
}
