package cli

import (
	"context"
	"os"
	"strings"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// userAdd creates a user of pclited: a keyring holding only the granted
// purposes of the server keyring, sealed with the user's passphrase and the
// instance pepper, written to <users>/<name>.keyring.
func userAdd(_ context.Context, o *opts) error {
	if err := o.require("keyring", o.keyring, "purpose", o.purpose, "name", o.name, "users", o.users); err != nil {
		return err
	}
	path, err := serverkeys.UserFile(o.users, o.name)
	if err != nil {
		return usageError{o.env.Msg.T("err.user_name", o.name)}
	}
	grantsPath, _ := serverkeys.GrantsFile(o.users, o.name)
	g, err := o.parseGrants()
	if err != nil {
		return err
	}
	if err := refuseExisting(path); err != nil {
		return err
	}
	if err := refuseExisting(grantsPath); err != nil {
		return err
	}
	g.User = o.name
	sealed, grants, err := o.sealUserKeyring(g)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(o.users, 0o700); err != nil {
		return err
	}
	err = writeNew(path, sealed)
	if err == nil {
		err = writeNew(grantsPath, grants)
	}
	o.audit.op("user.add", path, err)
	if err != nil {
		return err
	}
	o.say("ok.user_added", o.name, path)
	return nil
}

// parseGrants reads --grant table:role,...,sql,queries,query:<name>: "sql"
// opens the read-only SQL console (limited to the tables with read),
// "queries" makes the user an administrator of named queries, and
// "query:<name>" (or "query:<db>.<name>") lets the user run one.
func (o *opts) parseGrants() (serverkeys.Grants, error) {
	g := serverkeys.Grants{Tables: map[string]string{}}
	if o.grant == "" {
		return g, nil
	}
	for _, item := range strings.Split(o.grant, ",") {
		switch name, isQuery := strings.CutPrefix(item, "query:"); {
		case item == "sql":
			g.SQL = true
		case item == "queries":
			g.QueryAdmin = true
		case isQuery && name != "":
			g.Queries = append(g.Queries, name)
		default:
			if err := o.tableGrant(g.Tables, item); err != nil {
				return g, err
			}
		}
	}
	return g, nil
}

// tableGrant adds "table:role" to tables.
func (o *opts) tableGrant(tables map[string]string, item string) error {
	table, role, ok := strings.Cut(item, ":")
	if !ok || table == "" || serverkeys.CheckRole(role) != nil {
		return usageError{o.env.Msg.T("err.grant", item)}
	}
	tables[table] = role
	return nil
}

// sealUserKeyring shares the granted purposes of the server keyring, seals
// them with the new user's passphrase and the instance pepper, and returns
// the user's grants file, authenticated by the server keyring, with a new
// access id (PROPOSALS P9). Grants name tables of other databases as
// "<db>.<table>".
func (o *opts) sealUserKeyring(g serverkeys.Grants) (keyringFile, grantsFile []byte, err error) {
	if g.ID, err = serverkeys.NewAccessID(); err != nil {
		return nil, nil, err
	}
	server, pass, err := o.openKeyring(o.keyring, o.env.Msg.T("prompt.passphrase"))
	if err != nil {
		return nil, nil, err
	}
	clear(pass)
	defer server.Wipe()
	pepper, err := serverkeys.Pepper(server)
	if err != nil {
		return nil, nil, err
	}
	defer clear(pepper)
	gkey, err := serverkeys.GrantsKey(server)
	if err != nil {
		return nil, nil, err
	}
	defer clear(gkey)
	if grantsFile, err = serverkeys.SealGrants(gkey, g); err != nil {
		return nil, nil, err
	}
	user, err := server.Share(strings.Split(o.purpose, ","), keyring.WithObserver(o.audit.keyring), keyring.WithPepper(pepper))
	if err != nil {
		return nil, nil, err
	}
	defer user.Wipe()
	userPass, err := o.newPassphrase()
	if err != nil {
		return nil, nil, err
	}
	defer clear(userPass)
	keyringFile, err = user.SealWithPassphrase(userPass)
	return keyringFile, grantsFile, err
}
