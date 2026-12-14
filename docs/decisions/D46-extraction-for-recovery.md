# D46. Extraction for recovery and analysis

- **Stage:** 28 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted (was PROPOSALS P13)

`pclited extract` writes every value of every database of the instance in
clear, for disaster recovery and offline analysis. Before, `pclite` opened
only the file layer and no command decrypted sealed column values.

- **Three values at once.** The server keyring passphrase (the unseal
  passphrase of a web setup), and the name and passphrase of an
  administrator (grant `admin`). A wrong one of the three refuses with the
  same message, without telling which. An administrator called `admin` is
  refused: the name is one of the three values and must not be guessable;
  extract with an administrator whose name is not obvious.
- **Works sealed.** It is the recovery path of a sealed instance too: the
  keyring passphrase is what the unseal page asks for.
- **Server stopped.** It refuses while a pclited answers on the unseal
  socket. It opens the instance as pclited does (stored keys, tables created
  at run time, databases of the file and created at run time).
- **Confirmed.** It needs `--insecure-plaintext`, prints a warning, and
  writes into a new or empty folder: `<database>/<table>.jsonl` (one row per
  line, values that would not open named in `_unreadable`) and
  `manifest.json` (tables, rows, unreadable values, who, when). Files 0600,
  folders 0700.
- **Audited.** Every attempt is an `extract` record of severity
  `insecure`, refusals too, in `PCLITE_AUDIT_FILE`.
- **Library.** `policy.DB.Scan` reads every row of a table in batches, with
  what the keyring opens, naming the values it cannot open instead of
  stopping.

Risk kept (the reason P13 waited): whoever copies the keyring file, the
users folder and the database can try passphrases offline, with no server
limits or audit in the way. The command does not add that possibility (the
library already allowed it); it makes it simpler. What slows guessing is
the Argon2id cost of the keyring and of the user keyrings, the length rules
(24 characters for the server, 16 for users, D34) and the administrator
name as a third value. Keep the keyring file, the users folder and the
database apart from each other in backups.
