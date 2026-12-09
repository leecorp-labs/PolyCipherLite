# D16. Instance opening

- **Stage:** 9b ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- `pclited` opens the instance before serving: the server keyring (purposes
  `file:<db>` and `server:pepper`), the database through `aeadvfs` (WAL,
  `temp_store=memory`) and, if `PCLITE_DB_ANCHOR` is set, `VerifyAnchor`;
  any failure stops the server and is audited as a security event. `/readyz`
  answers 200 only once the instance is open.
- Without the seal, the server keyring passphrase comes from a file that must
  not be readable by group or others (`pclite passfile` writes it with mode
  0600); the seal ([D20](D20-sealed-start-and-local-unseal.md)) replaces the file by typing.
- The pepper of user keyrings is derived from the `server:pepper` key; it
  exists only in the memory of an open instance and is wiped on close.
