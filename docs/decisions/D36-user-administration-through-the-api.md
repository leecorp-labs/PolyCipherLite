# D36. User administration through the API

- **Stage:** 22 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted; keys replaced by
  [D37](D37-keys-the-server-manages.md) (envelopes, grant `decrypt`, no `/v1/keys`)

- The grant `admin` (`pclite user add --grant admin`, or the Users tab)
  administers the instance: tables ([D35](D35-tables-created-at-run-time.md))
  and users. It is separate from `queries` (named queries) and `sql`.
- Routes, all audited (`admin.*`, refusals included; refusals are
  strikes): `GET /v1/users` (names, roles, other grants, blocked, revoked;
  never keys), `GET /v1/keys` (the column and table purposes a user can
  receive), `POST /v1/users` (create), `PUT /v1/users/{name}` (change the
  grants), `POST /v1/users/{name}/unblock` and `/revoke`, and
  `GET /v1/routes` (every route, for any session).
- (Replaced by D37.) Creating a user shared the chosen keys from the server keyring of the
  open instance and seals them with the user's first passphrase (16
  characters or more) and the instance pepper, as `pclite user add` does
  (one shared function, `serverkeys.NewUser`). Server purposes and file
  purposes cannot be given. The passphrase travels like the server
  passphrase of D35 (bound to `user:<name>`).
- Changing grants keeps the access id and ends the user's sessions, so the
  new grants apply at the next login. Since D37 the keys change with them.
- The web console shows the Tables and Users tabs only to administrators;
  the server checks every action again.
