# D14. Command-line tool `pclite`

- **Stage:** 7b ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- `cmd/pclite` (entry) and `internal/cli` (commands, testable): `keyring
  init | rotate | share`, `anchor`, `verify`, `backup`, `restore`, `export`,
  `import`, each one library call. Keyrings, anchors (`<file>.anchor`) and
  backups are files written atomically with mode 0600; existing targets are
  never overwritten (except the database anchor, replaced by design).
- Passphrases: terminal without echo by default, or `--passphrase-fd N`, one
  per line (0 = stdin, for automation). Never arguments or environment.
- Audit: JSON lines (`--audit FILE`, default stderr); failed and insecure
  operations have severity `security`. Plaintext export prints "no seal" then
  "no key" warnings first ([D25](D25-backup-modes-by-seal.md)).
- Texts in `locales/en.json` and `locales/pt-BR.json`, embedded; language
  from `PCLITE_LANG` or `LANG`.
- Final image (last Dockerfile stage): `scratch` with the static binary, the
  UBI 10 micro release files (`os-release`, `redhat-release`, product
  certificate, pinned tag), user 65532, entrypoint `/pclite`, data in the
  `/data` volume. No shell or package manager: `docker exec ... sh` fails.
  13 MB. UBI micro itself was not used: it ships bash and coreutils.
