# D47. API keys

- **Stage:** 28 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

Programs call the API with an API key instead of a user's passphrase, so a
small client needs neither the login exchange nor the plain login.

- **Who.** Every user creates and revokes their own keys (console tab API
  keys, or `POST`/`GET /v1/api-keys`, `DELETE /v1/api-keys/{id}`); an
  administrator also lists (`?user=<name>`, `?all=1`) and revokes anyone's.
  A session opened by an API key cannot create keys (403 `key_session`).
  At most 20 active keys per user; a name of 1 to 64 characters; an
  optional expiry in days (0 = never, at most 3650).
- **What it opens.** Exactly the grants of its owner (tables, roles,
  encrypted columns, SQL, named queries, administration) and nothing else,
  through the same gates. It follows the owner: a change of grants or a
  key rotation rewrites the key's envelope; a blocked or revoked owner
  stops every key.
- **Token.** `pclk_<id>_<secret>`, shown once; the server never stores the
  secret. A program sends `Authorization: Bearer <token>`.
- **Keys of the key.** Each key has its own X25519 pair. The private key is
  sealed with a key derived from the secret (HKDF-SHA256, XChaCha20-Poly1305)
  in `<users>/apikeys/<id>.key`; `<id>.envelope` holds the table keys sealed
  to its public key; `<id>.json` (owner, name, dates, revoked) is
  authenticated with the grants key. A wrong secret opens nothing.
- **Sessions.** The first request opens the key and keeps a session under
  the token until it idles out (`session_ttl_s`); revoking the key ends its
  sessions at once. Failures count against the key in the login limits.
- **Revoke.** Marks the key revoked and removes its private key and
  envelope: nothing opens with the secret afterwards; the description stays
  listed as revoked.
- Audited: `apikey.create`, `apikey.list`, `apikey.revoke`, and
  `auth.apikey` for every refused use.

Also from D46: the web setup refuses an administrator called `admin`, and
the setup page no longer fills that name in.
