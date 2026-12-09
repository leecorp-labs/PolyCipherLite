# D6. Keyring: envelope encryption with versioned data keys

- **Stage:** 2 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- One list of random 256-bit data keys per purpose (`file:main`,
  `column:users.email`...). `Rotate` appends a key and makes it active; old
  keys stay for decryption. Ciphertexts must store the key id.
- Sealed format (JSON v1): a random data key encrypts the key list with
  XChaCha20-Poly1305; the KEK wraps that data key. The header (format,
  version, KEK kind and Argon2id parameters/salt) is associated data of both
  steps, so any change fails with `ErrWrongKey`.
- KEK sources: passphrase (Argon2id, RFC 9106 defaults, bounded parameters so
  a crafted file cannot force an expensive derivation) or any `Wrapper`
  (KMS/HSM). KEK rotation = open with the old KEK, seal with the new one.
- Data keys are always random, never derived from the passphrase: the same
  passphrase on two keyrings gives different keys and salts. `Open` rejects a
  payload that repeats key material under two ids or purposes (`ErrFormat`).
- Subkeys per use come from `Key.Derive` (HKDF-SHA256 bound to the purpose).
- Audit: `WithObserver` receives every rotate, seal and open, including
  failures. Events never carry key material.
- `WithPepper` (stage 9b): the passphrase KEK becomes HMAC-SHA-256(pepper,
  Argon2id(passphrase)); the header records (authenticated) that a pepper is
  needed. Without it opening fails with `ErrPepperRequired`; a caller with a
  pepper refuses keyrings sealed without one, so whoever writes the keyring
  store cannot plant a keyring under a passphrase of their choice.
- Storage of the sealed bytes is the application's choice.
