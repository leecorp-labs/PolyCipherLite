// Monitoring pane of the web console (ARCHITECTURE D49), for
// administrators: what the instance costs (CPU, memory, disk, open files)
// and how it is used (requests and latency by route, logins and refusals,
// strikes, sessions, the size and WAL of each database). It reads
// GET /v1/status every 5 seconds while the pane is open; CPU and requests
// per second come from the difference between two readings. Every value is
// written as text.

let ctx; // { api, t, say, handle }
let timer = null;
let last = null; // previous reading, for the rates
const $ = (id) => document.getElementById(id);
const EVERY = 5000;

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

function row(cells, head) {
  const tr = document.createElement("tr");
  for (const c of cells) tr.append(el(head ? "th" : "td", String(c)));
  return tr;
}

function bytes(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return (i ? v.toFixed(1) : String(v)) + " " + units[i];
}

function duration(s) {
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return (d ? d + "d " : "") + (d || h ? h + "h " : "") + m + "min";
}

function card(label, value, note) {
  const c = el("div", undefined, "stat");
  c.append(el("span", label, "stat-label"), el("strong", value, "stat-value"));
  if (note) c.append(el("span", note, "stat-note"));
  return c;
}

// rate is how much a counter grew per second since the last reading.
function rate(now, before, pick) {
  if (!before) return null;
  const dt = now.uptime_seconds - before.uptime_seconds;
  return dt > 0 ? (pick(now) - pick(before)) / dt : null;
}

function show(s) {
  const cpu = rate(s, last, (x) => x.process.cpu_seconds);
  const rps = rate(s, last, (x) => x.requests.total);
  const dbBytes = s.databases.reduce((n, d) => n + d.file_bytes + d.wal_bytes, 0);
  const t = ctx.t;
  $("mon-cards").replaceChildren(
    card(t("web.mon_uptime"), duration(s.uptime_seconds)),
    card(t("web.mon_cpu"), cpu === null ? "…" : (cpu * 100).toFixed(1) + "%", t("web.mon_cpu_total") + " " + s.process.cpu_seconds.toFixed(1) + " s"),
    card(t("web.mon_memory"), bytes(s.process.rss_bytes), t("web.mon_heap") + " " + bytes(s.heap_bytes)),
    card(t("web.mon_disk"), bytes(dbBytes), s.disk.total_bytes ? t("web.mon_free") + " " + bytes(s.disk.free_bytes) + " / " + bytes(s.disk.total_bytes) : ""),
    card(t("web.mon_sessions"), String(s.sessions)),
    card(t("web.mon_requests"), String(s.requests.total), rps === null ? "" : rps.toFixed(1) + " " + t("web.mon_per_second")),
    card(t("web.mon_errors"), s.requests.client_errors + " / " + s.requests.server_errors, t("web.mon_errors_note")),
    card(t("web.mon_logins"), String(s.events.logins), t("web.mon_refused") + " " + s.events.logins_refused),
    card(t("web.mon_strikes"), String(s.events.strikes), t("web.mon_blocks") + " " + s.events.blocks),
    card(t("web.mon_reencrypt"), String(s.events.reencrypted_values), t("web.mon_unreadable") + " " + s.events.unreadable_values),
    card(t("web.mon_runtime"), s.goroutines + " " + t("web.mon_goroutines"), s.process.open_files + " " + t("web.mon_files") + " · GC " + s.gc_cycles),
  );
  const routes = $("mon-routes");
  routes.replaceChildren(row([t("web.mon_route"), t("web.mon_method"), t("web.mon_count"), t("web.mon_avg"), t("web.mon_p95")], true));
  for (const r of s.routes) routes.append(row([r.route, r.method, r.count, r.avg_ms.toFixed(1) + " ms", "≤ " + r.p95_ms + " ms"]));
  $("mon-routes-empty").hidden = s.routes.length > 0;
  const dbs = $("mon-dbs");
  dbs.replaceChildren(row([t("web.database"), t("web.mon_file"), t("web.wal_size"), t("web.wal_lag"), t("web.wal_checkpoints"), t("web.wal_truncates"), t("web.wal_forced")], true));
  for (const d of s.databases) dbs.append(row([d.database, bytes(d.file_bytes), bytes(d.wal_bytes), d.lag_frames, d.checkpoints, d.truncates, d.forced]));
  $("mon-updated").textContent = t("web.mon_updated") + " " + new Date().toLocaleTimeString();
  last = s;
}

async function refresh() {
  show(await ctx.api("GET", "/v1/status"));
}

// startMonitor reads now and every 5 seconds until stopMonitor.
export async function startMonitor() {
  stopMonitor();
  last = null;
  await refresh();
  timer = setInterval(() => refresh().catch((e) => { stopMonitor(); ctx.handle(e); }), EVERY);
}

export function stopMonitor() {
  if (timer) clearInterval(timer);
  timer = null;
}

export function initMonitor(context) {
  ctx = context;
  $("mon-refresh").addEventListener("click", () => refresh().catch(ctx.handle));
}
