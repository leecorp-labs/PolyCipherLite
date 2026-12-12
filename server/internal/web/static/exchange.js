// One-time login exchange of pclited (ARCHITECTURE D23), with WebCrypto:
// X25519, then HKDF-SHA-256 (salt = exchange id, info = use), then
// AES-256-GCM with AAD = id, a zero byte and the bound user name. It mirrors
// internal/unsealx (SealFor / OpenFor) of the Go server.

export const LOGIN_INFO = "pclited/login/1";
export const ADMIN_INFO = "pclited/admin/1"; // server or new user passphrase sent by an administrator
export const UNSEAL_INFO = "pclited/unseal/1"; // server keyring passphrase that opens a sealed instance (no binding)
export const SETUP_INFO = "pclited/setup/1"; // first setup: unseal and administrator passphrases (bound to the administrator name)

const utf8 = new TextEncoder();

export function toBase64(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
}

export function fromBase64(text) {
  return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
}

// aad binds the message to its exchange id and, when set, the user name.
export function aad(id, bind) {
  return utf8.encode(bind ? id + "\u0000" + bind : id);
}

// deriveKey turns the X25519 shared secret into the AES-GCM key.
export async function deriveKey(secret, id, info) {
  const base = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: utf8.encode(id), info: utf8.encode(info) },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

// sealFor encrypts passphrase for the server public key of exchange id,
// for the use info, bound to bind. It returns the fields of the request.
export async function sealFor(serverPublicKey, id, info, bind, passphrase) {
  const pair = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const server = await crypto.subtle.importKey("raw", fromBase64(serverPublicKey), { name: "X25519" }, false, []);
  const secret = await crypto.subtle.deriveBits({ name: "X25519", public: server }, pair.privateKey, 256);
  const key = await deriveKey(secret, id, info);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad(id, bind) }, key, utf8.encode(passphrase));
  const publicKey = await crypto.subtle.exportKey("raw", pair.publicKey);
  return { id, public_key: toBase64(publicKey), nonce: toBase64(nonce), ciphertext: toBase64(ciphertext) };
}
