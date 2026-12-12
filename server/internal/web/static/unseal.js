// Unseal page of pclited (ARCHITECTURE D20, D22): opens a sealed instance
// with the server keyring passphrase, sealed in the browser for a one-time
// key of POST /v1/unseal/start (same exchange as the login, use
// "pclited/unseal/1"), so it never travels in plain, not even through a
// proxy that ends TLS. A browser without X25519 cannot unseal here: there
// is no plain fallback. Every value is written with textContent.

import { UNSEAL_INFO, sealFor } from "./exchange.js";

const $ = (id) => document.getElementById(id);
const lang = navigator.language || "en";
let texts = {};
const t = (key) => texts[key] || key;

function say(text) { $("message").textContent = text || ""; }

async function call(method, path, body) {
  const headers = { "Accept-Language": lang };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const resp = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), cache: "no-store", credentials: "omit" });
  const data = resp.status === 204 ? null : await resp.json().catch(() => null);
  if (!resp.ok) {
    const e = (data && data.error) || {};
    const err = new Error(e.message || t("web.error"));
    err.code = e.code || "http_" + resp.status;
    throw err;
  }
  return data;
}

// showState shows the form while sealed, a link to the console once open.
async function showState() {
  const open = await fetch("/readyz", { cache: "no-store" }).then((r) => r.ok, () => false);
  const setup = await fetch("/v1/setup", { cache: "no-store" }).then((r) => (r.ok ? r.json() : {}), () => ({}));
  if (setup.needed) location.replace("setup.html"); // a new instance is set up first
  $("new").hidden = !setup.needed;
  $("unseal").hidden = open || Boolean(setup.needed);
  $("open").hidden = !open;
}

async function unseal(passphrase) {
  let sealed;
  try {
    const start = await call("POST", "/v1/unseal/start", {});
    sealed = await sealFor(start.public_key, start.id, UNSEAL_INFO, "", passphrase);
  } catch (e) {
    if (e.code) throw e;
    throw new Error(t("web.unseal_no_exchange"));
  }
  await call("POST", "/v1/unseal", sealed);
}

$("unseal").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const field = $("passphrase");
  const passphrase = field.value;
  field.value = ""; // never kept in the page
  say(t("web.unseal_wait"));
  try {
    await unseal(passphrase);
    say(t("web.unseal_done"));
    await showState();
    setTimeout(() => location.replace("./"), 1500); // on to the sign-in
  } catch (e) {
    say(e.message);
    await showState();
  }
});

async function start() {
  texts = await call("GET", "texts.json");
  document.documentElement.lang = texts["web.lang"] || "en";
  for (const el of document.querySelectorAll("[data-t]")) el.textContent = t(el.dataset.t);
  await showState();
}

start().catch((e) => say(e.message));
