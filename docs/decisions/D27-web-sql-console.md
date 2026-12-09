# D27. Web SQL console

- **Stage:** 14 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- `pclited` serves `/console/` (`PCLITE_WEB_CONSOLE`, default on): one page,
  `console.js`, `exchange.js` and `console.css`, written for the project and
  embedded in the binary (`server/internal/web`); no library, no CDN, no
  inline script or style. CSP: only this server for scripts, styles and
  API calls; no frames, no forms posting elsewhere.
- The page is just another API client: login, `/v1/session`, `/v1/sql`,
  `/v1/logout`, with the same grants, limits, strikes and audit. The session
  token lives only in the page's memory (no cookie, no storage); every value
  is written with `textContent`. Sealed cells the user cannot open show the
  `[encrypted]` marker.
- Login uses the one-time exchange of [D23](D23-login-exchange.md) in the browser (WebCrypto X25519,
  HKDF-SHA-256, AES-256-GCM). A browser without X25519 falls back to the
  plain login, which works only while `PCLITE_LOGIN_PLAINTEXT=on`.
- Texts come from the `web.*` keys of the server locales
  (`/console/texts.json`, in the client's language).
- The Compose service `webtest` (Node) checks `exchange.js` against a vector
  sealed by the Go code (`testdata/vector.json`, written with
  `PCLITE_WRITE_VECTOR=1`), so both sides keep one protocol.
- Table structure (2026-12-09): `GET /v1/[db/{db}/]tables` lists the tables
  the session has a role on, each column's kind (row key, plain,
  encrypted), its blind index and whether the session holds its key; never
  data. The console shows it when a table is clicked, with the role in words
  ("read, write and delete"). Declaring tables stays in the policy file;
  a table designer is stage 22.
