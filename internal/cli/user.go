package cli

import (
	"context"
	"strings"

	"github.com/leecorp-labs/PolyCipherLite/internal/passrule"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// userAdd creates a user of pclited (ARCHITECTURE D37): <users>/<name>.keyring
// holds only the user's private key, sealed with the user's passphrase and
// the instance pepper; <name>.grants holds the grants and the public key;
// <name>.envelope holds the keys of the tables granted with decrypt:.
func userAdd(_ context.Context, o *opts) error {
	if err := o.require("keyring", o.keyring, "name", o.name, "users", o.users); err != nil {
		return err
	}
	path, err := serverkeys.UserFile(o.users, o.name)
	if err != nil {
		return usageError{o.env.Msg.T("err.user_name", o.name)}
	}
	g, err := o.parseGrants()
	if err != nil {
		return err
	}
	if err := refuseExisting(path); err != nil {
		return err
	}
	g.User = o.name
	sealed, grants, envelope, err := o.sealUserKeyring(g)
	if err != nil {
		return err
	}
	err = serverkeys.WriteUser(o.users, o.name, sealed, grants, envelope)
	o.audit.op("user.add", path, err)
	if err != nil {
		return err
	}
	o.say("ok.user_added", o.name, path)
	return nil
}

// parseGrants reads --grant table:role,...,sql,queries,query:<name>,
// decrypt:<table>,tables,admin: "sql" opens the read-only SQL console
// (limited to the tables with read), "queries" makes the user an
// administrator of named queries, "query:<name>" (or "query:<db>.<name>")
// lets the user run one, "decrypt:<table>" gives the keys of the table's
// encrypted columns, and "tables" lets the user create tables.
func (o *opts) parseGrants() (serverkeys.Grants, error) {
	g := serverkeys.Grants{Tables: map[string]string{}}
	if o.grant == "" {
		return g, nil
	}
	for _, item := range strings.Split(o.grant, ",") {
		name, isQuery := strings.CutPrefix(item, "query:")
		table, isDecrypt := strings.CutPrefix(item, "decrypt:")
		switch {
		case o.flagGrant(&g, item):
		case isQuery && name != "":
			g.Queries = append(g.Queries, name)
		case isDecrypt && table != "":
			g.Decrypt = append(g.Decrypt, table)
		default:
			if err := o.tableGrant(g.Tables, item); err != nil {
				return g, err
			}
		}
	}
	return g, nil
}

// flagGrant sets the grant named by item, if it is one without a value.
func (o *opts) flagGrant(g *serverkeys.Grants, item string) bool {
	flags := map[string]*bool{"sql": &g.SQL, "queries": &g.QueryAdmin, "admin": &g.Admin, "tables": &g.CreateTables}
	f, ok := flags[item]
	if ok {
		*f = true
	}
	return ok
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

// sealUserKeyring builds the files of the new user from the server keyring
// (serverkeys.NewUser), with a new access id (ARCHITECTURE D29). Grants name
// tables of other databases as "<db>.<table>". The keys of tables created
// at run time live in the databases, not in the keyring file: give them
// later through the API (D37).
func (o *opts) sealUserKeyring(g serverkeys.Grants) (keyringFile, grantsFile, envelopeFile []byte, err error) {
	server, pass, err := o.openKeyring(o.keyring, o.env.Msg.T("prompt.passphrase"))
	if err != nil {
		return nil, nil, nil, err
	}
	clear(pass)
	defer server.Wipe()
	userPass, err := o.newPassphrase(passrule.MinUser)
	if err != nil {
		return nil, nil, nil, err
	}
	defer clear(userPass)
	return serverkeys.NewUser(server, g, userPass, keyring.WithObserver(o.audit.keyring))
}
