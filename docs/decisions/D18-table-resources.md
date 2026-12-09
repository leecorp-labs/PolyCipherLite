# D18. Table resources

- **Stage:** 9d ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- Routes (`/v1/tables/{table}/...`): `GET rows/{key}?columns=`, `POST rows`,
  `PATCH rows/{key}`, `DELETE rows/{key}`, `POST find` (`column`, `value`,
  `columns`, `limit` up to 200, `cursor`; answer `{"items", "next"}`). The
  tables and their encryption come from `PCLITE_POLICY_FILE` (a JSON
  `policy.Policy`), created when the instance opens. Never generic SQL.
- Fine-grained access: the **grant** says what a user may do
  on a table (`read` < `write` < `delete`, each includes the previous), the
  **keyring** says which encrypted columns the user can decrypt. Grants live
  in `<user>.grants`, authenticated with an HMAC key derived from the server
  keyring (`pclite user add --grant table:role`); an edited, foreign or
  other-server file refuses the login (`auth.grants` audit event).
- Errors: `{"error": {"code", "message"}}`, stable codes (`unknown_table`
  404, `forbidden` 403 for a missing role, `no_key` 403 for a missing key,
  `not_found`, `bad_value`, `unknown_column`, `integrity` 500...) and a
  message in the client's language. 403 only for access actually denied.
- Values: JSON strings, whole numbers (int64), other numbers (float64),
  booleans and null; bytes answer as base64, times as RFC 3339. Row keys in
  the URL are integers for `AutoIncrement` tables, text otherwise.
- Every data access is audited (user, address, table, key or column, never
  values); refusals are security events.
