// First setup of a new pclited instance from the web (ARCHITECTURE D40),
// only with PCLITE_WEB_SETUP on: the unseal passphrase of the server keyring
// and the first administrator. Both passphrases travel sealed for a one-time
// key of POST /v1/setup/start (use "pclited/setup/1", bound to the
// administrator name); there is no plain fallback. Every value is written
// with textContent.

import { SETUP_INFO, sealFor } from "./exchange.js";

const $ = (id) => document.getElementById(id);
const lang = navigator.language || "en";
let texts = {};
const t = (key) => texts[key] || key;
const chars = (s) => [...s].length;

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

// showState shows the form while the instance is to be set up.
async function showState() {
  const needed = await call("GET", "/v1/setup").then((r) => r.needed, () => false);
  $("setup").hidden = !needed;
  $("done").hidden = needed;
}

// userName is the rule of the server for user names (they name files).
const userName = /^[a-z][a-z0-9._-]{0,62}$/;

// check refuses, before anything is sent, what the server would refuse.
function check(admin, unseal, unseal2, pass, pass2) {
  if (!userName.test(admin)) return t("web.user_name_rule");
  if (unseal !== unseal2 || pass !== pass2) return t("web.mismatch");
  if (chars(unseal) < 24) return t("web.setup_unseal_short");
  if (chars(pass) < 16) return t("web.setup_admin_short");
  return "";
}

async function create(admin, unseal, pass) {
  let sealed;
  try {
    const start = await call("POST", "/v1/setup/start", {});
    sealed = await sealFor(start.public_key, start.id, SETUP_INFO, admin, JSON.stringify({ unseal, admin: pass }));
  } catch (e) {
    if (e.code) throw e;
    throw new Error(t("web.unseal_no_exchange"));
  }
  await call("POST", "/v1/setup", { admin, ...sealed });
}

$("setup").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const fields = ["unseal", "unseal2", "adminpass", "adminpass2"].map((id) => $(id));
  const [unseal, unseal2, pass, pass2] = fields.map((f) => f.value);
  const admin = $("admin").value.trim();
  const problem = check(admin, unseal, unseal2, pass, pass2);
  if (problem) { say(problem); return; }
  for (const f of fields) f.value = ""; // never kept in the page
  say(t("web.setup_wait"));
  try {
    await create(admin, unseal, pass);
    say(t("web.setup_done"));
    setTimeout(() => location.replace("./"), 1500); // on to the sign-in
  } catch (e) {
    say(e.message);
  }
  await showState();
});

async function start() {
  texts = await call("GET", "texts.json");
  document.documentElement.lang = texts["web.lang"] || "en";
  for (const el of document.querySelectorAll("[data-t]")) el.textContent = t(el.dataset.t);
  await showState();
}

start().catch((e) => say(e.message));
