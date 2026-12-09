# D5. Library errors are part of the API

- **Stage:** — ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

The library exports sentinel errors (e.g. `ErrTampered`, `ErrWrongKey`) and
does not log. Translated user-facing messages belong to the application or to
the API server (`server/locales/`).
