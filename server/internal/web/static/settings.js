// Settings pane of the web console (ARCHITECTURE D41), for administrators:
// the tuning of the writes (background checkpoints of the WAL, its soft and
// hard limits, the queue of writers) and how the WAL of each database keeps
// up. Saved values are kept in the main database, win over PCLITE_WAL_* and
// PCLITE_WRITE_QUEUE, and apply at once. The server checks every value again.

let ctx; // { api, t, say, handle }
const $ = (id) => document.getElementById(id);
const FIELDS = { checkpoint_ms: "st-checkpoint", wal_soft_limit_mb: "st-soft", wal_hard_limit_mb: "st-hard" };

function mb(bytes) { return (bytes / 1048576).toFixed(1) + " MB"; }

function fill(res) {
  for (const [k, id] of Object.entries(FIELDS)) $(id).value = res.writes[k];
  $("st-queue").checked = res.writes.write_queue;
  $("st-source").textContent = ctx.t(res.saved ? "web.settings_saved" : "web.settings_from_env");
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

async function save() {
  const writes = { write_queue: $("st-queue").checked };
  for (const [k, id] of Object.entries(FIELDS)) writes[k] = Number($(id).value);
  fill(await ctx.api("PUT", "/v1/settings", { writes }));
  ctx.say(ctx.t("web.settings_applied"));
}

export function initSettings(context) {
  ctx = context;
  $("st-save").addEventListener("click", () => save().catch(ctx.handle));
  $("st-reload").addEventListener("click", () => loadSettings().catch(ctx.handle));
}
