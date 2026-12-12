# D21. Remote unseal

- **Stage:** 10b ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- In sealed mode only: `POST /v1/unseal/start` returns a session id and a
  one-time X25519 public key (60 s, at most 16 pending); `POST /v1/unseal`
  takes `id`, the client public key, a nonce and the AES-256-GCM ciphertext
  of the passphrase. Key = HKDF-SHA-256(X25519 secret, salt = id, info
  `pclited/unseal/1`); AAD = id (`internal/unsealx`, reproducible with
  WebCrypto for the future portal). The passphrase never travels in
  plaintext inside TLS, so a TLS-terminating proxy does not see it.
- A session is consumed by its first use, even a failed one (no replay);
  the gate's growing delay and audit apply as for the socket
  (`seal.exchange` for invalid messages). `pclite unseal --server URL`
  speaks the same protocol.
- Errors: `already_open` 409, `wait` 429, `bad_passphrase` 401,
  `bad_exchange` 400, `busy` 503.
- Added 2026-12-12: the console page `/console/unseal.html` speaks the same
  exchange from a browser (WebCrypto X25519, use `pclited/unseal/1`, no
  binding). It has no plain fallback: a browser without X25519 is told to
  use `pclite unseal`. The sign-in page links to it while sealed.
