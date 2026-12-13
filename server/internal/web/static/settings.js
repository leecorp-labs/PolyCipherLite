// Settings pane of the web console (ARCHITECTURE D41, D42), for
// administrators: the writes (background checkpoints of the WAL, its soft
// and hard limits, the queue of writers), key rotation and re-encryption,
// sessions, strikes and the plain login, each saved on its own; how the WAL
// of each database keeps up; and the emergency seal. Saved groups are kept
// in the main database, win over the PCLITE_* settings and apply at once.
// The server checks every value again.

let ctx; // { api, t, say, handle }
const $ = (id) => document.getElementById(id);

// Each field: the input id, the key in its group, and how the form shows the
// value (a factor from the API's unit to the form's).
const GROUPS = {
  writes: [
    ["st-checkpoint", "checkpoint_ms", 1], ["st-soft", "wal_soft_limit_mb", 1], ["st-hard", "wal_hard_limit_mb", 1],
    ["st-queue", "write_queue", "bool"],
  ],
  rotation: [
    ["st-rot-age", "key_rotation_hours", 1], ["st-rot-auto", "reencrypt_auto", "auto"],
    ["st-rot-interval", "reencrypt_interval_s", 60], ["st-rot-budget", "reencrypt_budget_s", 1],
    ["st-rot-batch", "reencrypt_batch", 1], ["st-rot-window", "reencrypt_window", "text"],
  ],
  access: [
    ["st-ttl", "session_ttl_s", 60], ["st-strikes", "strike_limit", 1], ["st-strike-window", "strike_window_s", 60],
    ["st-plain", "login_plaintext", "bool"],
  ],
};

function show(group, values) {
  for (const [id, key, unit] of GROUPS[group]) {
    const input = $(id);
    if (unit === "bool") input.checked = values[key];
    else if (unit === "auto") input.value = values[key] ? "auto" : "manual";
    else if (unit === "text") input.value = values[key];
    else input.value = String(Math.round((values[key] / unit) * 100) / 100);
  }
}

function read(group) {
  const out = {};
  for (const [id, key, unit] of GROUPS[group]) {
    const input = $(id);
    if (unit === "bool") out[key] = input.checked;
    else if (unit === "auto") out[key] = input.value === "auto";
    else if (unit === "text") out[key] = input.value.trim();
    else out[key] = Math.round(Number(input.value) * unit);
  }
  return out;
}

function mb(bytes) { return (bytes / 1048576).toFixed(1) + " MB"; }

function fill(res) {
  for (const group of Object.keys(GROUPS)) {
    show(group, res[group]);
    $("st-source-" + group).textContent = ctx.t(res.saved.includes(group) ? "web.settings_saved" : "web.settings_from_env");
  }
  const tb = $("st-wal");
  tb.replaceChildren();
  const head = document.createElement("tr");
  for (const key of ["web.database", "web.wal_size", "web.wal_lag", "web.wal_checkpoints", "web.wal_truncates", "web.wal_forced"]) {
    const th = document.createElement("th");
    th.textContent = ctx.t(key);
    head.append(th);
  }
  tb.append(head);
  for (const w of res.wal) {
    const tr = document.createElement("tr");
    for (const v of [w.database, mb(w.wal_bytes), w.lag_frames, w.checkpoints, w.truncates, w.forced]) {
      const td = document.createElement("td");
      td.textContent = String(v);
      tr.append(td);
    }
    tb.append(tr);
  }
}

export async function loadSettings() {
  fill(await ctx.api("GET", "/v1/settings"));
}

async function save(group) {
  fill(await ctx.api("PUT", "/v1/settings", { [group]: read(group) }));
  ctx.say(ctx.t("web.settings_applied"));
}

// sealNow closes the instance at once; only the unseal passphrase opens it
// again (D42).
async function sealNow() {
  if (!window.confirm(ctx.t("web.seal_confirm"))) return;
  await ctx.api("POST", "/v1/seal");
  window.location.assign("/");
}

export function initSettings(context) {
  ctx = context;
  for (const group of Object.keys(GROUPS)) {
    $("st-save-" + group).addEventListener("click", () => save(group).catch(ctx.handle));
  }
  $("st-reload").addEventListener("click", () => loadSettings().catch(ctx.handle));
  $("st-seal").addEventListener("click", () => sealNow().catch(ctx.handle));
}
