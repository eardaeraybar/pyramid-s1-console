"use strict";
/* Pyramid UI — no framework, no build step. */

const SRC = {
  sentinelone: { label: "SentinelOne", ab: "S1", noun: "threat", nouns: "threats" },
};
const SEV = ["Info", "Low", "Medium", "High", "Critical"];
const KT = { h: "Host", i: "IP address", u: "User" };
const INTERVALS = [5, 10, 15, 30, 60, 120, 300, 600];
const RANGES = [[0, "Any time"], [1, "Last hour"], [4, "Last 4 hours"], [24, "Last 24 hours"], [168, "Last 7 days"]];
const PAGE_SIZES = [50, 100, 250, 500, 1000];
const POLL_MS = 3000;
const LOCALE = "en-GB";

const COLS = [
  // key, header, default on, sort key, class
  ["sev", "Severity", true, "sev_rank", ""],
  ["last", "Last seen", true, "last_seen", ""],
  ["first", "First seen", false, "first_seen", ""],
  ["src", "Source", true, "source", ""],
  ["title", "Title", true, "title", ""],
  ["cat", "Category", true, "category", ""],
  ["hostname", "Hostname", true, "host", "mono"],
  ["srcip", "Source IP", true, "src_ip", "mono"],
  ["dstip", "Destination IP", true, "dst_ip", "mono"],
  ["user", "User", true, "user", ""],
  ["score", "Score", false, "score", "mono"],
  ["status", "Status", true, "status", ""],
  ["mit", "Mitigation", true, "mitigation", ""],
  ["site", "Site", true, "site", ""],
  ["owner", "Owner", true, "_owner", ""],
  ["sla", "SLA", true, "_due", ""],
  ["count", "Events", false, "count", "num"],
  ["id", "ID", false, "id", "mono"],
];
const COLW = { sev: 104, last: 116, first: 150, src: 122, title: null, cat: 150, hostname: 150, srcip: 168, dstip: 168, user: 150, score: 150, status: 110, mit: 124, site: 120, owner: 110, sla: 120, count: 80, id: 90 };

// Columns that widen to fit the longest value on the current page (up to FIT_MAX px).
const FIT = new Set(["site", "hostname", "srcip", "dstip", "user", "owner", "sla"]);
const FIT_MAX = 360;

// every view but "All open" and "Test sites" leaves out test-site records (config test_sites)
const VIEWS = [
  ["all", "All open", () => true],
  // not mitigated on the endpoint, or critical/high with nobody on it (overdue records: "SLA breached")
  ["action", "Needs action", (a) => !a.test && (a.mitigation === "Not mitigated" || (!a.owner && a.sev_rank >= 3))],
  ["high", "Critical & high", (a) => !a.test && a.sev_rank >= 3],
  ["mine", "Mine", (a) => isMine(a)],
  ["unowned", "Unassigned", (a) => !a.test && !a.owner],
  ["sla", "SLA breached", (a) => !a.test && slaLeft(a) < 0],
  ["fresh", "New arrivals", (a) => !a.test && st.fresh.has(a.uid)],
  ["day", "Seen in last 24h", (a) => !a.test && (ts(a.last_seen) || 0) >= Date.now() - 864e5],
  ["test", "Test sites", (a) => a.test],
];

const ls = localStorage;
// Saved column choices are kept, but a default-on column added in a later version is shown once.
function loadCols() {
  const def = COLS.filter((c) => c[2]).map((c) => c[0]), all = COLS.map((c) => c[0]);
  const saved = JSON.parse(ls.getItem("soc-cols") || "null");
  if (!saved) { ls.setItem("soc-cols-known", JSON.stringify(all)); return new Set(def); }
  const known = new Set(JSON.parse(ls.getItem("soc-cols-known") || "null") || all.filter((k) => k !== "owner" && k !== "sla"));
  const cols = new Set([...saved, ...def.filter((k) => !known.has(k))]);
  ls.setItem("soc-cols", JSON.stringify([...cols])); ls.setItem("soc-cols-known", JSON.stringify(all));
  return cols;
}
const me = () => (ls.getItem("soc-analyst") || "").trim();
const slaLeft = (a) => (a.sla ? ts(a.sla.due) - Date.now() : Infinity);
function slaHTML(a, long) {
  if (!a.sla) return '<span class="dim">–</span>';
  const left = slaLeft(a), win = a.sla.window * 60e3, verb = a.sla.stage === "take" ? "Take" : "Close";
  const tip = `${verb} within ${dur(win)} of first seen · due ${fmt(a.sla.due)}`;
  // in the grid the stage is implied by the Owner column (no owner: take, else close)
  const stage = long ? `<span class="stg">${verb.toLowerCase()}</span>` : "", due = long ? ` <span class="dim">(due ${esc(fmt(a.sla.due))})</span>` : "";
  if (left < 0) return `<span class="sla br" title="${esc(tip)}">${stage}${dur(-left)} late${due}</span>`;
  return `<span class="sla ${left < win * 0.25 ? "wa" : ""}" title="${esc(tip)}">${stage}${dur(left)} left${due}</span>`;
}
// normName: names compared without case and accents ("Gulsen" from SentinelOne = "Gülşen")
const normName = (x) => (x || "").normalize("NFD").replace(/\p{M}/gu, "").replace(/ı/g, "i").toLowerCase().replace(/\s+/g, " ").trim();
const isMine = (a) => !!(a.owner && me() && normName(a.owner.who) === normName(me()));
const st = {
  page: "alerts", ver: -1, sources: [], interval: 30, demo: false, alerts: [], by: new Map(), ents: new Map(),
  view: "all",
  f: { src: new Set(), sev: new Set(), status: new Set(), cat: new Set(), site: new Set(), mit: new Set(), range: 0, q: "", ent: null },
  sort: { k: "last_seen", d: -1 },
  cols: loadCols(),
  pg: 0, ps: +ls.getItem("soc-ps") || 100, timeFmt: ls.getItem("soc-time") || "rel",
  sel: new Set(), seen: new Set(), ready: new Set(), fresh: new Map(),
  open: null, openCopy: null, tab: "overview", dq: "", hideEmpty: true,
  detail: new Map(), events: new Map(), modal: null, unseen: 0, lastFull: 0, rows: [],
  group: ls.getItem("soc-group") !== "0", exp: new Set(), grpOf: new Map(), meta: null,
  pop: null, eq: "", audit: null, aq: "", acols: null, af: { action: "", analyst: "", source: "", ok: "", range: 0 }, apg: 0, aps: PAGE_SIZES.includes(+ls.getItem("soc-aps")) ? +ls.getItem("soc-aps") : 50, info: null, lastOk: 0, auditAt: 0,
};

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const trunc = (s, n) => (s.length > n ? s.slice(0, n) + "…" : s);
const ts = (s) => (s ? Date.parse(s) : NaN);
const fmt = (s) => { const t = ts(s); return isNaN(t) ? (s || "–") : new Date(t).toLocaleString(LOCALE, { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }); };
const fmtShort = (s) => { const t = ts(s); return isNaN(t) ? "–" : new Date(t).toLocaleString(LOCALE, { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }); };
// SentinelOne sends "undefined" when no analyst verdict is set; show readable words instead of its codes
const verdictText = (v) => { v = String(v ?? "").toLowerCase(); return !v || v === "undefined" ? "Not set" : v.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase()); };
const isIP = (s) => /^(\d{1,3}\.){3}\d{1,3}$/.test(s) || /^[0-9a-f]*:[0-9a-f:]+$/i.test(s);
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + "s"}`;
function rel(s) {
  const t = ts(s); if (isNaN(t)) return "–";
  const d = (Date.now() - t) / 1000;
  if (d < 45) return "just now";
  if (d < 3600) return Math.round(d / 60) + " min ago";
  if (d < 86400) return Math.floor(d / 3600) + " h ago";
  return Math.floor(d / 86400) + " d ago";
}
const when = (s) => (st.timeFmt === "abs" ? fmtShort(s) : rel(s));
function safeLink(l) { try { const u = new URL(l); return /^https?:$/.test(u.protocol) ? u.href : null; } catch { return null; } }
function hl(text, q) {
  const s = esc(text); if (!q) return s;
  const i = s.toLowerCase().indexOf(esc(q).toLowerCase());
  return i < 0 ? s : s.slice(0, i) + "<mark>" + s.slice(i, i + esc(q).length) + "</mark>" + s.slice(i + esc(q).length);
}
const icon = {
  caret: '<svg class="caret" viewBox="0 0 24 24"><path d="m6 9 6 6 6-6"/></svg>',
  check: '<svg viewBox="0 0 24 24"><path d="M20 6 9 17l-5-5"/></svg>',
  x: '<svg viewBox="0 0 24 24"><path d="M18 6 6 18M6 6l12 12"/></svg>',
  ext: '<svg viewBox="0 0 24 24"><path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></svg>',
};

async function api(path, body) {
  const opt = { cache: "no-store", headers: {} };
  if (body !== undefined) {
    opt.method = "POST";
    opt.headers = { "Content-Type": "application/json", "X-SOC": "1" };
    opt.body = JSON.stringify(body);
  }
  const r = await fetch(path, opt);
  const t = await r.text();
  let j = null; try { j = t ? JSON.parse(t) : null; } catch { /* plain text */ }
  if (!r.ok) throw new Error((j && j.error) || t || "HTTP " + r.status);
  return j;
}

/* ---------- entity normalisation ---------- */
const SKIPU = new Set(["system", "root", "n/a", "local service", "network service", "unknown", "-", "", "administrator"]);
const nHost = (h) => { if (!h) return null; h = String(h).trim().toLowerCase(); return !h || isIP(h) ? null : h.split(".")[0] || null; };
const nIP = (i) => { if (!i) return null; i = String(i).trim(); return !i || i === "0.0.0.0" || i.startsWith("127.") || i === "::1" ? null : i; };
const nUser = (u) => { if (!u) return null; u = String(u).trim().toLowerCase().split("\\").pop().split("@")[0]; return SKIPU.has(u) ? null : u; };
function keysOf(a) {
  const k = [];
  const h = nHost(a.host); if (h) k.push("h:" + h);
  const i = nIP(a.ip) || (a.host && isIP(a.host) ? nIP(a.host) : null); if (i) k.push("i:" + i);
  const u = nUser(a.user); if (u) k.push("u:" + u);
  return k;
}
function buildEnts() {
  const m = new Map();
  for (const a of st.alerts) {
    a._k = keysOf(a);
    for (const k of a._k) {
      let e = m.get(k);
      if (!e) m.set(k, (e = { k, t: k[0], v: k.slice(2), disp: k[0] === "u" ? a.user : k[0] === "h" ? a.host : k.slice(2), src: new Set(), n: 0, max: 0, last: 0 }));
      e.src.add(a.source); e.n++; e.max = Math.max(e.max, a.sev_rank); e.last = Math.max(e.last, ts(a.last_seen) || 0);
    }
  }
  st.ents = m;
}

/* ---------- data loop ---------- */
async function poll(force) {
  try {
    const d = await api("/api/alerts?since=" + (force ? -1 : st.ver));
    st.sources = d.sources; st.interval = d.interval; st.demo = d.demo; st.lastOk = Date.now();
    if (!d.unchanged) { st.ver = d.version; ingest(d.alerts || []); renderAll(); }
    else { renderChrome(); if (Date.now() - st.lastFull > 30000) renderAll(); }
    syncInterval();
  } catch (e) {
    banner("Cannot reach the local Pyramid service: " + e.message, "err");
  }
}
function ingest(list) {
  const now = Date.now(), minSev = notifySev(), arrived = [];
  st.alerts = list;
  st.by = new Map(list.map((a) => [a.uid, a]));
  for (const a of list) {
    a._owner = a.owner ? a.owner.who : "";
    a._due = a.sla ? ts(a.sla.due) : Infinity;
    if (st.seen.has(a.uid)) continue;
    st.seen.add(a.uid);
    // records from a source's first successful poll are not "new"
    if (st.ready.has(a.source)) {
      st.fresh.set(a.uid, now);
      if (a.sev_rank >= minSev) { arrived.push(a); if (document.hidden) st.unseen++; }
    }
  }
  if (arrived.length) notifyNew(arrived);
  for (const s of st.sources) if (s.ok) st.ready.add(s.key);
  for (const [u, t] of st.fresh) if (now - t > 15 * 60e3) st.fresh.delete(u);
  for (const u of st.sel) if (!st.by.has(u)) st.sel.delete(u);
  buildEnts();
  if (st.open) { const a = st.by.get(st.open); if (a) st.openCopy = a; renderDetailHead(); }
}

function base(skip) {
  const f = st.f;
  const words = f.q.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const min = f.range ? Date.now() - f.range * 3600e3 : 0;
  return st.alerts.filter((a) => {
    if (skip !== "src" && f.src.size && !f.src.has(a.source)) return false;
    if (skip !== "sev" && f.sev.size && !f.sev.has(a.sev_rank)) return false;
    if (skip !== "status" && f.status.size && !f.status.has(a.status || "—")) return false;
    if (skip !== "cat" && f.cat.size && !f.cat.has(a.category || "—")) return false;
    if (skip !== "site" && f.site.size && !f.site.has(a.site || "—")) return false;
    if (skip !== "mit" && f.mit.size && !f.mit.has(a.mitigation || "—")) return false;
    if (skip !== "range" && min && !((ts(a.last_seen) || 0) >= min)) return false;
    if (f.ent && !a._k.includes(f.ent)) return false;
    if (words.length) {
      const hay = (a._hay ??= [a.title, a.category, a.host, a.ip, a.src_ip, a.dst_ip, a.user, a.status, a.mitigation, a.site, a.score, a.id, a.source_label, a._owner, agentWord(a),
        ...Object.values(a.extra || {}).map((v) => (typeof v === "object" ? JSON.stringify(v) : v))].join(" ").toLowerCase());
      if (!words.every((w) => hay.includes(w))) return false;
    }
    return true;
  });
}
const viewFn = (k) => (VIEWS.find((v) => v[0] === k) || VIEWS[0])[2];
function filtered() { const fn = viewFn(st.view); return base().filter(fn); }
function sorted(rows) {
  const { k, d } = st.sort;
  const val = (a) => k === "last_seen" || k === "first_seen" ? ts(a[k]) || 0
    : k === "sev_rank" ? a.sev_rank * 1e13 + (ts(a.last_seen) || 0)
    : k === "count" ? +a.count || 0
    : String(a[k] ?? "").toLowerCase();
  return rows.sort((x, y) => { const a = val(x), b = val(y); return (a < b ? -1 : a > b ? 1 : 0) * d; });
}

/* ---------- render: chrome ---------- */
function banner(msg, kind) { const b = $("banner"); b.hidden = !msg; b.textContent = msg || ""; b.className = "banner " + (kind || ""); }
function setTitle() { document.title = `${st.unseen ? `(${st.unseen}) ` : ""}${PAGES[st.page]} - Pyramid`; }
function renderAll() {
  st.lastFull = Date.now();
  renderChrome();
  if (st.page === "alerts") renderAlertsPage();
  if (st.page === "dashboard") renderDashboard();
  if (st.page === "entities") renderEntities();
  if (st.page === "sources") renderSources();
  setTitle();
}
function renderChrome() {
  $("health").innerHTML = st.sources.map((s) => {
    const cls = s.ok === true ? "ok" : s.ok === false ? "err" : "";
    const tr = s.truncated?.length ? "\nLimit reached, records may be missing:\n" + s.truncated.join("\n") : "";
    const tip = (s.ok === false ? "Error: " + s.error : s.last_poll ? `Last poll ${fmt(s.last_poll)} · ${s.duration_ms} ms` : "Waiting for first poll") + tr;
    return `<button class="hpill ${cls} ${tr ? "trunc" : ""}" data-act="goto-src" data-v="${s.key}" title="${esc(tip)}"><span class="st"></span>${esc(s.label)}<span class="n">${s.count}${tr ? "+" : ""}</span></button>`;
  }).join("");
  const errs = st.sources.filter((s) => s.ok === false);
  const trunc = st.sources.filter((s) => s.truncated?.length);
  navCount();
  $("nbSrc").textContent = errs.length || "";
  $("env").hidden = !st.demo;
  if (errs.length) banner(errs.map((s) => `${s.label}: ${s.error}`).join("  •  ") + "  — showing last successful data", "err");
  else if (trunc.length) banner("Not every open record is shown: " + trunc.map((s) => `${s.label} ${s.truncated.join(", ")}`).join("  •  ") + "  — raise “limit” for this source in config.json", "warn");
  else if (st.demo) banner("Demo mode — no sources are configured and all data is synthetic. Every action, including close, is safe to try.", "demo");
  else banner(null);
  const ok = st.sources.filter((s) => s.ok).length;
  $("railFoot").innerHTML = `<b>${ok}/${st.sources.length}</b> sources healthy<br>${st.info ? `<span class="ver">v${esc(st.info.version)}</span>` : ""}`;
  if (st.page === "sources") renderSources();
}

/* ---------- render: alerts page ---------- */
function renderAlertsPage() { renderOverview(); renderViews(); renderFacets(); renderChips(); renderGrid(); navCount(); }
// the Alerts count in the left menu follows the filters (site, severity, search...): "3 of 500" when filtered
function navCount() {
  const n = base().length, all = st.alerts.length, el = $("nbAlerts");
  el.textContent = n || (all ? "0" : "");
  el.title = n === all ? `${all} open records` : `${n} of ${all} open records match the filters`;
  el.classList.toggle("filt", n !== all);
}

function renderOverview() {
  const rows = base("sev");
  const c = [0, 0, 0, 0, 0], per = [{}, {}, {}, {}, {}];
  for (const a of rows) { c[a.sev_rank]++; per[a.sev_rank][a.source] = (per[a.sev_rank][a.source] || 0) + 1; }
  const keys = Object.keys(SRC).filter((k) => st.sources.some((s) => s.key === k));
  $("sevstrip").innerHTML = [4, 3, 2, 1, 0].map((i) => `
    <div class="k s${i} ${st.f.sev.has(i) ? "on" : ""}" data-act="sev-only" data-v="${i}" title="Filter by ${SEV[i].toLowerCase()} severity">
      <div class="l">${SEV[i]}</div><div class="n">${c[i]}</div>
      <div class="by">${keys.map((k) => `<span><i class="src-${k}"></i>${SRC[k].ab} ${per[i][k] || 0}</span>`).join("")}</div>
    </div>`).join("");
  // 24 h activity, hourly buckets stacked by severity
  const now = Date.now(), H = 3600e3, end = Math.ceil(now / H) * H, start = end - 24 * H;
  const b = Array.from({ length: 24 }, () => [0, 0, 0, 0, 0]);
  for (const a of rows) { const t = ts(a.last_seen); if (t >= start && t < end) b[Math.floor((t - start) / H)][a.sev_rank]++; }
  const max = Math.max(1, ...b.map((x) => x.reduce((p, q) => p + q, 0)));
  $("histo").innerHTML = b.map((x, i) => {
    const tot = x.reduce((p, q) => p + q, 0);
    const from = new Date(start + i * H).toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" });
    const tip = `${from} – ${plural(tot, "record")}` + (tot ? "\n" + [4, 3, 2, 1, 0].filter((s) => x[s]).map((s) => `${SEV[s]}: ${x[s]}`).join("\n") : "");
    return `<div class="c" title="${esc(tip)}">${[4, 3, 2, 1, 0].reverse().map((s) => x[s] ? `<i class="s${s}" data-h="${(100 * x[s]) / max}"></i>` : "").join("")}</div>`;
  }).join("");
  $("histo").querySelectorAll("[data-h]").forEach((el) => { el.style.height = el.dataset.h + "%"; });
  const lab = (h) => new Date(start + h * H).toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" });
  $("histoX").innerHTML = [0, 6, 12, 18].map((h) => `<span>${lab(h)}</span>`).join("") + "<span>now</span>";
}

function renderViews() {
  const b = base();
  $("views").innerHTML = VIEWS.filter(([k, , fn]) => k !== "test" || st.view === k || b.some(fn)).map(([k, l, fn]) => `<button role="tab" class="${st.view === k ? "on" : ""}" data-act="view" data-v="${k}">${l}<span class="n">${b.filter(fn).length}</span></button>`).join("");
}

const FACETS = [
  ["sev", "Severity"], ["src", "Source"], ["status", "Status"], ["cat", "Category"], ["site", "Site"], ["mit", "Mitigation"], ["range", "Last seen"],
];
function facetLabel(k) {
  const f = st.f;
  if (k === "range") return f.range ? RANGES.find((r) => r[0] === f.range)[1] : "Last seen";
  const set = f[k]; const name = FACETS.find((x) => x[0] === k)[1];
  if (!set.size) return name;
  if (set.size === 1) { const v = [...set][0]; return `${name}: ${k === "sev" ? SEV[v] : k === "src" ? SRC[v]?.label : v}`; }
  return `${name}`;
}
function renderFacets() {
  // Site and Mitigation exist only for SentinelOne: hide them while no record has a value
  const has = { site: st.alerts.some((a) => a.site) || st.sources.some((s) => s.sites?.length), mit: st.alerts.some((a) => a.mitigation) };
  $("facets").innerHTML = FACETS.filter(([k]) => !(k in has) || has[k] || st.f[k].size).map(([k]) => {
    const active = k === "range" ? !!st.f.range : st.f[k].size > 0;
    const n = k !== "range" && st.f[k].size > 1 ? `<span class="cnt">${st.f[k].size}</span>` : "";
    return `<button class="btn ${active ? "sel" : ""}" data-act="facet" data-v="${k}">${esc(facetLabel(k))}${n}${icon.caret}</button>`;
  }).join("");
}
function renderChips() {
  const f = st.f, chips = [];
  if (f.ent) chips.push(["ent", `${KT[f.ent[0]]}: ${st.ents.get(f.ent)?.disp || f.ent.slice(2)}`]);
  const entN = f.ent ? entUids(f.ent).length : 0;
  if (f.q) chips.push(["q-clear", `Search: “${trunc(f.q, 30)}”`]);
  const any = f.ent || f.q || f.src.size || f.sev.size || f.status.size || f.cat.size || f.site.size || f.mit.size || f.range;
  $("chips").innerHTML = chips.map(([a, l]) => `<button class="chip" data-act="${a}">${esc(l)}<i>✕</i></button>`).join("")
    + (entN ? `<button class="btn sm" data-act="ent-take" data-v="${esc(f.ent)}">Take all ${entN}</button><button class="btn sm danger" data-act="ent-close" data-v="${esc(f.ent)}">Close all ${entN}…</button>` : "")
    + (any ? `<button class="chip plain" data-act="clear-all">Reset filters</button>` : "");
  $("bulk").hidden = st.sel.size === 0;
  $("selN").textContent = st.sel.size;
}

// agent online dot: SentinelOne threats carry agentIsActive; other records have no agent state
const agentWord = (a) => (a.agent_online === true ? "online" : a.agent_online === false ? "offline" : "");
function agentDot(a) {
  const w = agentWord(a);
  return w ? `<i class="ag ag-${w}" title="Agent ${w}${w === "offline" ? ": actions on the endpoint (fetch file, mitigation) wait until it reconnects" : ""}"></i>` : "";
}
function colHTML(c, a, q) {
  switch (c) {
    case "sev": return `<span class="sev s${a.sev_rank}">${SEV[a.sev_rank]}</span>`;
    case "last": return `<span title="${esc(fmt(a.last_seen))}">${esc(when(a.last_seen))}</span>`;
    case "first": return esc(fmtShort(a.first_seen));
    case "src": return `<span class="src src-${a.source}">${esc(a.source_label)}</span>`;
    case "title": return `<div class="tt"><span class="t">${hl(a.title, q)}</span></div>`;
    case "cat": return a.category ? hl(a.category, q) : '<span class="dim">–</span>';
    case "hostname": return a.host ? agentDot(a) + hl(a.host, q) : '<span class="dim">–</span>';
    case "srcip": return ipsHTML(a.src_ip, q, a);
    case "dstip": return ipsHTML(a.dst_ip, q, a);
    case "user": return a.user ? hl(a.user, q) : '<span class="dim">–</span>';
    case "score": return esc(a.score || "");
    case "status": return a.status ? `<span class="status">${esc(a.status)}</span>` : "";
    case "mit": return mitHTML(a);
    case "site": return a.site ? hl(a.site, q) + (a.test ? ' <span class="tbadge" title="Test site: no SLA, notifications or reports">test</span>' : "") : '<span class="dim">–</span>';
    case "owner": return ownerHTML(a, q);
    case "sla": return slaHTML(a);
    case "count": return a.count ? Number(a.count).toLocaleString(LOCALE) : "";
    case "id": return esc(a.id);
  }
  return "";
}
// SentinelOne mitigation state: not mitigated is the one that needs action
function mitHTML(a) {
  const m = a.mitigation;
  if (!m) return '<span class="dim">–</span>';
  const k = m.toLowerCase().replace(/[^a-z]+/g, "_");
  const cls = k === "not_mitigated" || k === "active" ? "bad" : k === "mitigated" || k === "marked_as_benign" ? "ok" : "";
  return `<span class="mit ${cls}">${esc(m)}</span>`;
}
function ownerHTML(a, q) {
  const o = a.owner; if (!o) return '<span class="dim">–</span>';
  const tip = o.external ? `Assigned in ${a.source_label}` : `Taken in Pyramid${o.at ? " · " + fmt(o.at) : ""}`;
  return `<span class="owner ${isMine(a) ? "me" : ""}" title="${esc(tip)}">${hl(o.who, q)}${o.external ? ` <span class="dim">(${esc(SRC[a.source]?.ab || "")})</span>` : ""}</span>`;
}
function ipsHTML(v, q, a) {
  if (!v) return '<span class="dim">–</span>';
  const l = v.split(/,\s*/);
  return `<span title="${esc(l.join("\n"))}">${hl(l[0], q)}${l.length > 1 ? ` <span class="dim">+${l.length - 1}</span>` : ""}</span>`;
}
// several IPs (detail panel)
function ipsFull(v) {
  if (!v) return "";
  return v.split(/,\s*/).map((ip) => `<span class="ipf">${esc(ip)}</span>`).join(" ");
}
function cellText(k, a) {
  return k === "hostname" ? a.host || "" : a.user || "";
}
function fitCols() {
  const need = {};
  $("rows").querySelectorAll("td[data-col]").forEach((td) => {
    const k = td.dataset.col;
    if (k !== "title") need[k] = Math.max(need[k] || 0, td.scrollWidth + 2);
  });
  // The widths are only preferences in an auto-layout table: when the columns do not fit, the browser
  // squeezes every column and cuts values. So no column goes below its content (up to FIT_MAX); the
  // title column takes up the difference, and past that the grid scrolls sideways.
  $("thead").querySelectorAll("th[data-col]").forEach((th) => {
    const k = th.dataset.col;
    if (!need[k]) return;
    const min = Math.min(FIT_MAX, need[k]);
    th.style.minWidth = min + "px";
    if (FIT.has(k)) th.style.width = Math.min(FIT_MAX, Math.max(COLW[k] || 0, need[k])) + "px";
  });
}
// Repeats: records with the same source, title, host and status. Grouped, the newest (in the current
// sort order) stands for the group; ×N expands it. Selecting a collapsed group selects every record.
const grpKey = (a) => [a.source, a.title, a.host || "", a.status || ""].join("|");
function flatRows(rows) {
  st.grpOf = new Map();
  if (!st.group) return rows.map((a) => ({ a }));
  const by = new Map(), groups = [];
  for (const a of rows) {
    const k = grpKey(a); let g = by.get(k);
    if (!g) { g = { k, m: [] }; by.set(k, g); groups.push(g); }
    g.m.push(a);
  }
  const out = [];
  for (const g of groups) {
    const n = g.m.length, open = n > 1 && st.exp.has(g.k);
    out.push({ a: g.m[0], n: n > 1 ? n : 0, k: g.k, open });
    if (n > 1 && !open) st.grpOf.set(g.m[0].uid, g.m.map((x) => x.uid));
    if (open) for (const a of g.m.slice(1)) out.push({ a, sub: true });
  }
  return out;
}
const grpUids = (uid) => st.grpOf.get(uid) || [uid];
function renderGrid() {
  const recs = sorted(filtered());
  const flat = flatRows(recs), rows = flat.map((x) => x.a);
  st.rows = rows;
  $("grpBtn")?.classList.toggle("sel", st.group);
  const pages = Math.max(1, Math.ceil(rows.length / st.ps));
  if (st.pg >= pages) st.pg = pages - 1;
  const visF = flat.slice(st.pg * st.ps, st.pg * st.ps + st.ps), vis = visF.map((x) => x.a);
  const chkd = (a) => grpUids(a.uid).every((u) => st.sel.has(u));
  const cols = COLS.filter((c) => st.cols.has(c[0]) || c[0] === "title");
  const allChk = vis.length > 0 && vis.every(chkd);
  const someChk = !allChk && vis.some((a) => grpUids(a.uid).some((u) => st.sel.has(u)));
  $("thead").innerHTML = `<tr><th class="cb"><input type="checkbox" id="chkAll" data-act="chk-all" ${allChk ? "checked" : ""} aria-label="Select page"></th>
    ${cols.map(([k, l, , sk, cls]) => {
      const on = st.sort.k === sk;
      return `<th data-sort="${sk}" data-col="${k}" class="${on ? "sorted" : ""} ${cls === "num" ? "num" : ""}">${l}<span class="ar">${on && st.sort.d === 1 ? "▲" : "▼"}</span></th>`;
    }).join("")}<th class="act"></th></tr>`;
  $("thead").querySelectorAll("th[data-col]").forEach((th) => { const w = COLW[th.dataset.col]; if (w) th.style.width = w + "px"; });
  $("chkAll").indeterminate = someChk;
  const q = st.f.q.trim().split(/\s+/)[0] || "";
  const e = $("empty");
  e.hidden = rows.length > 0;
  if (!rows.length) e.innerHTML = st.alerts.length ? "<b>No records match the current filters</b>Clear a filter or switch to another view." : "<b>No open records</b>Sources are being polled, or everything is closed.";
  $("rows").innerHTML = visF.map(({ a, n, k: gk, open, sub }) => {
    const canClose = st.sources.find((s) => s.key === a.source)?.actions && permOf(a.source, "close") !== false;
    const on = chkd(a);
    const badge = n ? `<button class="gcount ${open ? "open" : ""}" data-act="grp-toggle" data-v="${esc(gk)}" title="${open ? "Collapse" : `${n} records with the same title, host and status — show them`}">×${n}</button>` : "";
    return `<tr class="s${a.sev_rank} ${st.fresh.has(a.uid) ? "new" : ""} ${st.open === a.uid ? "open" : ""} ${on ? "chk" : ""} ${sub ? "sub" : ""}" data-uid="${esc(a.uid)}">
      <td class="cb"><input type="checkbox" data-act="chk" ${on ? "checked" : ""} aria-label="${n && !open ? `Select all ${n}` : "Select"}"></td>
      ${cols.map(([k, , , , cls]) => `<td class="${cls}" data-col="${k}" ${k === "title" ? `title="${esc(a.title)}"` : k === "hostname" || k === "user" ? `title="${esc(cellText(k, a))}"` : ""}>${k === "title" && badge ? colHTML(k, a, q).replace('<span class="t">', badge + '<span class="t">') : colHTML(k, a, q)}</td>`).join("")}
      <td class="act">${safeLink(a.link) ? `<a class="ibtn ext" href="${esc(safeLink(a.link))}" target="_blank" rel="noopener noreferrer" title="Open in ${esc(a.source_label)} (O)" aria-label="Open in ${esc(a.source_label)}">${icon.ext}</a>` : ""}${canClose ? `<button class="ibtn" data-act="close-one" title="Close…">${icon.check}</button>` : ""}</td>
    </tr>`;
  }).join("");
  fitCols();
  const from = rows.length ? st.pg * st.ps + 1 : 0, to = Math.min(rows.length, (st.pg + 1) * st.ps);
  $("pager").innerHTML = `<span><b>${from.toLocaleString(LOCALE)}–${to.toLocaleString(LOCALE)}</b> of <b>${rows.length.toLocaleString(LOCALE)}</b>${rows.length !== recs.length ? ` rows · ${recs.length.toLocaleString(LOCALE)} records` : ""}${recs.length !== st.alerts.length ? ` (filtered from ${st.alerts.length.toLocaleString(LOCALE)})` : ""}</span>
    <span class="sp"></span><span>Rows per page</span>
    <select id="ps" aria-label="Rows per page">${PAGE_SIZES.map((n) => `<option ${n === st.ps ? "selected" : ""}>${n}</option>`).join("")}</select>
    <span>Page <b>${st.pg + 1}</b> of <b>${pages}</b></span>
    <button class="btn icon" data-act="pg" data-v="-1" ${st.pg === 0 ? "disabled" : ""} title="Previous page"><svg viewBox="0 0 24 24"><path d="m15 18-6-6 6-6"/></svg></button>
    <button class="btn icon" data-act="pg" data-v="1" ${st.pg >= pages - 1 ? "disabled" : ""} title="Next page"><svg viewBox="0 0 24 24"><path d="m9 18 6-6-6-6"/></svg></button>`;
  $("upd").textContent = st.lastOk ? "Updated " + new Date(st.lastOk).toLocaleTimeString(LOCALE) : "";
  renderChips();
}

/* ---------- popovers ---------- */
function openPop(kind, anchor) {
  if (st.pop?.kind === kind) return closePop();
  st.pop = { kind, anchor };
  renderPop();
}
function closePop() { st.pop = null; $("pop").hidden = true; }
function renderPop() {
  const p = st.pop; if (!p) return;
  const el = $("pop"); const f = st.f;
  const opt = (act, v, on, label, n, extra = "", radio = false) =>
    `<button class="opt ${on ? "on" : ""} ${radio ? "radio" : ""}" data-act="${act}" data-v="${esc(v)}"><span class="bx"></span>${extra}<span class="nm">${label}</span>${n !== undefined ? `<span class="n">${n}</span>` : ""}</button>`;
  let h = "";
  if (p.kind === "acols") {
    h = `<h6>Columns</h6>` + AUDIT_COLS.filter((c) => c[0] !== "record").map(([k, l]) => opt("acol", k, st.acols.has(k), l)).join("")
      + `<div class="foot"><button data-act="acols-reset">Reset to default</button></div>`;
  } else if (p.kind === "cols") {
    h = `<h6>Columns</h6>` + COLS.filter((c) => c[0] !== "title").map(([k, l]) => opt("col", k, st.cols.has(k), l)).join("")
      + `<div class="foot"><button data-act="cols-reset">Reset to default</button></div>`;
  } else if (p.kind === "range") {
    const rows = base("range");
    h = `<h6>Last seen</h6>` + RANGES.map(([hh, l]) => opt("set-range", hh, f.range === hh, l,
      hh ? rows.filter((a) => (ts(a.last_seen) || 0) >= Date.now() - hh * 3600e3).length : rows.length, "", true)).join("");
  } else {
    const rows = base(p.kind), cnt = new Map();
    const keyOf = (a) => p.kind === "sev" ? a.sev_rank : p.kind === "src" ? a.source : p.kind === "status" ? a.status || "—"
      : p.kind === "site" ? a.site || "—" : p.kind === "mit" ? a.mitigation || "—" : a.category || "—";
    for (const a of rows) { const k = keyOf(a); cnt.set(k, (cnt.get(k) || 0) + 1); }
    let vals;
    if (p.kind === "sev") vals = [4, 3, 2, 1, 0];
    else if (p.kind === "src") vals = Object.keys(SRC).filter((k) => st.sources.some((s) => s.key === k));
    else vals = [...new Set([...cnt.keys(), ...f[p.kind], ...(p.kind === "site" ? st.sources.flatMap((s) => s.sites || []) : [])])].sort((a, b) => (cnt.get(b) || 0) - (cnt.get(a) || 0) || String(a).localeCompare(b));
    const name = FACETS.find((x) => x[0] === p.kind)[1];
    h = `<h6>${name}</h6>` + vals.slice(0, 200).map((v) => {
      const sw = p.kind === "sev" ? `<span class="sw s${v}"></span>` : p.kind === "src" ? `<span class="sw src-${v}"></span>` : "";
      const label = p.kind === "sev" ? SEV[v] : p.kind === "src" ? SRC[v].label : esc(v);
      return opt("facet-opt", v, f[p.kind].has(v), label, cnt.get(v) || 0, sw);
    }).join("") + `<div class="foot"><button data-act="facet-clear">Clear</button><button data-act="pop-close">Done</button></div>`;
  }
  el.innerHTML = h; el.hidden = false;
  // the filter bar is redrawn on every pick: find the button again, or the popover jumps to 0,0
  if (!p.anchor?.isConnected) p.anchor = document.querySelector(p.kind === "cols" || p.kind === "acols" ? `[data-act="${p.kind}"]` : `[data-act="facet"][data-v="${p.kind}"]`);
  if (!p.anchor) return closePop();
  const r = p.anchor.getBoundingClientRect();
  el.style.top = r.bottom + 4 + "px";
  el.style.left = Math.min(r.left, innerWidth - el.offsetWidth - 12) + "px";
}

/* ---------- detail panel ---------- */
function openDetail(uid, tab) {
  const a = st.by.get(uid); if (!a) return;
  if (st.page !== "alerts") go("alerts");
  st.open = uid; st.openCopy = a; st.tab = tab || st.tab || "overview"; st.dq = "";
  $("detail").hidden = false;
  renderDetail(); renderGrid();
  loadDetail(uid);
}
function closeDetail() { st.open = null; st.openCopy = null; $("detail").hidden = true; renderGrid(); }
async function loadDetail(uid, force) {
  if (!force && st.detail.get(uid)?.data) return;
  st.detail.set(uid, { loading: true });
  if (st.open === uid) renderDetail();
  try { st.detail.set(uid, { data: await api("/api/detail?uid=" + encodeURIComponent(uid)) }); }
  catch (e) { st.detail.set(uid, { error: e.message }); }
  if (st.open === uid) renderDetail();
}
async function loadEvents(uid, force) {
  if (!force && (st.events.get(uid)?.data || st.events.get(uid)?.loading)) return;
  st.events.set(uid, { loading: true });
  if (st.open === uid && st.tab === "events") renderDetailBody();
  try { st.events.set(uid, { data: await api("/api/events?uid=" + encodeURIComponent(uid)) }); }
  catch (e) { st.events.set(uid, { error: e.message }); }
  if (st.open === uid) { renderDetailHead(); if (st.tab === "events") renderDetailBody(); }
}
const secs = (uid, tab) => (st.detail.get(uid)?.data?.sections || []).filter((s) => s.tab === tab);
// detail sections plus those from the events query (the storyline query returns events-tab sections)
const allSecs = (uid, tab) => [...secs(uid, tab), ...(st.events.get(uid)?.data?.sections || []).filter((s) => (s.tab || "events") === tab)];
function related(a) {
  return a._k?.length ? st.alerts.filter((b) => b.uid !== a.uid && b._k.some((k) => a._k.includes(k)))
    .sort((x, y) => y.sev_rank - x.sev_rank || (ts(y.last_seen) || 0) - (ts(x.last_seen) || 0)) : [];
}
function renderDetail() {
  $("detail").innerHTML = `<div class="d-head" id="dhead"></div><div class="d-body" id="dbody"></div>`;
  renderDetailHead(); renderDetailBody();
}
function renderDetailHead() {
  const a = st.openCopy; if (!a || !$("dhead")) return;
  const gone = !st.by.has(a.uid);
  const link = safeLink(a.link);
  const canClose = !gone && st.sources.find((s) => s.key === a.source)?.actions && permOf(a.source, "close") !== false;
  const nNotes = secs(a.uid, "notes").reduce((n, s) => n + (s.data?.length || 0), 0);
  const nRel = related(a).length;
  const tabs = detailTabs(a, nNotes, nRel);
  if (!tabs.some((t) => t[0] === st.tab)) st.tab = "overview";
  $("dhead").innerHTML = `
    <div class="d-line">
      <span class="sev pill s${a.sev_rank}">${SEV[a.sev_rank]}</span>
      <span class="src src-${a.source}">${esc(a.source_label)} ${SRC[a.source]?.noun || ""}</span>
      <span class="dim mono d-id" title="#${esc(a.id)}">#${esc(a.id)}</span>
      <span class="d-btns">
      ${link ? `<a class="btn icon" href="${esc(link)}" target="_blank" rel="noopener noreferrer" title="Open in ${esc(a.source_label)}" aria-label="Open in ${esc(a.source_label)}">${icon.ext}</a>` : ""}
      ${!gone ? `<button class="btn" data-act="assign-open" title="Assign to yourself (take) or to a SentinelOne user (A)">Assign…</button>` : ""}
      ${!gone && canStatus(a) ? `<button class="btn" data-act="status-open" title="New, In progress, or Resolved (close with verdict) (C)">Status…</button>` : ""}
      ${!gone && canFetch(a) ? `<button class="btn" data-act="fetch-open" title="Pull the threat's file from the endpoint as a password-protected zip, then download it">Fetch file…</button>` : ""}
      ${!gone && canMitigate(a) ? `<button class="btn danger" data-act="mitigate-open" title="Kill, quarantine, remediate or un-quarantine on the endpoint">Mitigate…</button>` : ""}
      <button class="btn icon ghost" data-act="detail-close" title="Close panel (Esc)">${icon.x}</button></span>
    </div>
    <h2>${esc(a.title)}</h2>
    <div class="d-meta">
      ${a.status ? `<span>Status <b>${esc(a.status)}</b></span>` : ""}
      <span>Owner <b>${a.owner ? esc(a.owner.who) + (a.owner.external ? " (" + esc(a.source_label) + ")" : "") : "unassigned"}</b></span>
      ${a.host ? `<span>Host <b>${agentDot(a)}${esc(a.host)}</b></span>` : ""}${a.ip ? `<span>IP <b class="mono">${esc(a.ip)}</b></span>` : ""}
      ${a.user ? `<span>User <b>${esc(a.user)}</b></span>` : ""}<span>Last seen <b>${esc(fmt(a.last_seen))}</b></span>
    </div>
    ${gone ? `<div class="d-warn">This record is no longer in the open list (it was closed or filtered out at the source). Showing the last known state.</div>` : ""}
    <nav class="tabs" role="tablist">${tabs.map(([k, l, n]) => `<button role="tab" class="${st.tab === k ? "on" : ""}" data-act="tab" data-v="${k}">${l}${n ? `<span class="bd">${n}</span>` : ""}</button>`).join("")}</nav>`;
}
// Analysis first: what happened (storyline / events, timeline), then what it means (analysis), then the rest.
// Timeline and Analysis are shown when the source returned something for them (or while details load).
function detailTabs(a, nNotes, nRel) {
  const det = st.detail.get(a.uid) || {}, ev = st.events.get(a.uid)?.data;
  const rows = (tab) => allSecs(a.uid, tab).reduce((n, x) => n + (x.kind === "table" ? x.data?.length || 0 : 0), 0);
  const has = (tab) => allSecs(a.uid, tab).length > 0 || (det.loading && a.source === "sentinelone");
  const nEv = ev ? rows("events") : 0;
  return [["overview", "Overview"], ["events", a.source === "sentinelone" ? "Storyline" : "Events", nEv],
    ...(has("timeline") ? [["timeline", "Timeline", rows("timeline")]] : []),
    ...(has("analysis") || det.loading ? [["analysis", "Analysis", rows("analysis")]] : []),
    ["notes", "Notes", nNotes], ["related", "Related", nRel], ["fields", "All fields"], ["json", "Raw JSON"]];
}
const TAB_SEC = { fields: "detail", events: "events", timeline: "timeline", analysis: "analysis" };
function loadingHTML(msg) { return `<div class="loading"><span class="spin"></span>${esc(msg)}</div>`; }
function errsHTML(list) { return list?.length ? `<div class="errs">${list.map((e) => `<div>${esc(e)}</div>`).join("")}</div>` : ""; }

function renderDetailBody() {
  const a = st.openCopy, body = $("dbody"); if (!a || !body) return;
  const det = st.detail.get(a.uid) || {};
  const wait = det.loading ? loadingHTML("Fetching live details from " + a.source_label + "…") : det.error ? errsHTML([det.error]) : "";
  let h = "";
  switch (st.tab) {
    case "overview": {
      const f = [["Severity", `<span class="sev s${a.sev_rank}">${SEV[a.sev_rank]}</span>`, 1], ["Score", a.score], ["Status", a.status], ["Mitigation", a.mitigation ? mitHTML(a) : "", 1], ["Site", a.site],
        ["SLA", a.sla ? slaHTML(a, true) : "", 1],
        ["Owner", a.owner ? `${a.owner.who}${a.owner.external ? " (assigned in " + a.source_label + ")" : a.owner.at ? " · since " + fmt(a.owner.at) : ""}` : ""], ["Category", a.category],
        ["Host", a.host], ["Agent", agentWord(a) ? agentDot(a) + (a.agent_online ? "Online" : "Offline") : "", 1], ["IP address", ipsFull(a.ip), 1], ["Source IP", ipsFull(a.src_ip), 1], ["Destination IP", ipsFull(a.dst_ip), 1], ["User", a.user], ["First seen", a.first_seen && fmt(a.first_seen)], ["Last seen", a.last_seen && fmt(a.last_seen)],
        ["Event count", a.count], ["Record ID", a.id]];
      for (const [k, v] of Object.entries(a.extra || {})) f.push([k.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase()), k === "analyst_verdict" ? verdictText(v) : typeof v === "object" ? (Array.isArray(v) ? v.join(", ") : JSON.stringify(v)) : v]);
      h += `<div class="props">${f.filter(([, v]) => v !== undefined && v !== null && v !== "").map(([k, v, raw]) => `<div class="k">${esc(k)}</div><div>${raw ? v : esc(v)}</div>`).join("")}</div>`;
      h += det.data ? errsHTML(det.data.errors) : wait;
      const all = related(a), rl = all.slice(0, 6);
      if (rl.length) h += `<div class="sec"><h4>Other open records on the same entity <span>${all.length} total</span></h4><div class="rel">${relHTML(rl)}</div></div>`;
      const mitre = allSecs(a.uid, "analysis").find((x) => x.title === "MITRE ATT&CK");
      if (mitre?.data?.length) h += `<div class="sec"><h4>MITRE ATT&amp;CK <span>${plural(mitre.data.length, "technique")}</span></h4><div class="mitre">${mitre.data.slice(0, 12).map((m) =>
        `<span class="mchip" title="${esc(m.tactic || "")}">${esc(m.technique || m.tactic || "")}</span>`).join("")}</div></div>`;
      const tl = allSecs(a.uid, "timeline").find((x) => x.kind === "table" && x.data?.length && x.title !== "Mitigation history" && x.title !== "Threat timeline");
      if (tl) h += `<div class="sec"><h4>${esc(tl.title)} <span>latest 3 of ${tl.data.length}</span></h4>${tableHTML(tl.data.slice(0, 3), "", tl.cols)}</div>`;
      const notes = secs(a.uid, "notes").flatMap((s) => s.data || []);
      if (notes.length) h += `<div class="sec"><h4>Latest note</h4><div class="notes" style="padding:10px">${notesHTML(notes.slice(0, 1))}</div></div>`;
      break;
    }
    case "fields":
      h += `<div class="dtool"><div class="search"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
        <input id="dq" placeholder="Search field names and values…" value="${esc(st.dq)}" autocomplete="off" spellcheck="false"></div>
        <label><input type="checkbox" data-act="hide-empty" ${st.hideEmpty ? "checked" : ""}> Hide empty fields</label></div><div id="dsec"></div>`;
      break;
    case "notes": {
      const notes = secs(a.uid, "notes").flatMap((s) => s.data || []);
      h += det.data ? errsHTML(det.data.errors?.filter((e) => /^Note/.test(e))) : wait;
      if (canNote(a)) h += `<div class="noteform">${me() ? "" : `<input id="nName" maxlength="64" placeholder="Your name" autocomplete="off" spellcheck="false">`}
        <textarea id="nText" maxlength="7900" placeholder="Add a note to ${esc(a.source_label)}… (Ctrl+Enter to save)">${esc(st.noteDraft || "")}</textarea>
        <div class="nf"><span class="dim">Saved in ${esc(a.source_label)} as “[Pyramid] ${esc(me() || "your name")}: …”</span><button class="btn primary" id="nBtn" data-act="note-add">Add note</button></div></div>`;
      if (det.data) h += notes.length ? `<div class="notes">${notesHTML(notes)}</div>` : `<div class="empty"><b>No notes</b>A note you add when closing is written here as well.</div>`;
      break;
    }
    case "events": {
      const ev = st.events.get(a.uid) || {};
      const inline = secs(a.uid, "events"), extra = (ev.data?.sections || []).filter((x) => (x.tab || "events") === "events");
      h += `<div class="dtool"><div class="search"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
        <input id="dq" placeholder="Search ${a.source === "sentinelone" ? "storyline events" : "events"}…" value="${esc(st.dq)}" autocomplete="off" spellcheck="false"></div>
        <button class="btn" data-act="reload-events">Run query again</button></div>`;
      if (det.loading) h += wait;
      if (ev.loading) h += loadingHTML("Fetching events…");
      if (ev.error) h += errsHTML([ev.error]);
      if (ev.data) h += errsHTML(ev.data.errors);
      h += `<div id="dsec" style="display:flex;flex-direction:column;gap:12px"></div>`;
      if (!det.loading && !ev.loading && !inline.length && !extra.length) h += `<div class="empty"><b>No event data</b>The source returned no events for this record.</div>`;
      break;
    }
    case "timeline":
    case "analysis": {
      const what = st.tab === "timeline" ? "timeline" : "analysis data";
      h += `<div class="dtool"><div class="search"><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
        <input id="dq" placeholder="Search ${what}…" value="${esc(st.dq)}" autocomplete="off" spellcheck="false"></div></div>`;
      h += det.loading ? wait : det.data ? errsHTML(det.data.errors) : wait;
      h += `<div id="dsec" style="display:flex;flex-direction:column;gap:12px"></div>`;
      if (!det.loading && !allSecs(a.uid, st.tab).length) h += `<div class="empty"><b>No ${what}</b>${esc(a.source_label)} returned none for this record.</div>`;
      break;
    }
    case "related": {
      const rl = related(a);
      h += rl.length ? `<div class="sec"><div class="rel">${relHTML(rl)}</div></div>` : `<div class="empty"><b>No related records</b>No other open record shares this host, IP address or user.</div>`;
      break;
    }
    case "json":
      h += `<div class="dtool"><span class="muted" style="flex:1">Raw data returned by the source</span><button class="btn" data-act="copy-json">Copy</button></div>`;
      h += det.loading ? wait : `<pre class="code">${esc(JSON.stringify(det.data || { list_record: a }, null, 2))}</pre>`;
      break;
  }
  body.innerHTML = h;
  if (TAB_SEC[st.tab]) renderSections();
  if (st.tab === "events") loadEvents(a.uid);
}
function renderSections() {
  const a = st.openCopy, box = $("dsec"); if (!a || !box) return;
  const q = st.dq.trim().toLowerCase();
  const list = allSecs(a.uid, TAB_SEC[st.tab]);
  if (st.tab === "fields" && st.detail.get(a.uid)?.loading) { box.innerHTML = loadingHTML("Fetching live details…"); return; }
  box.innerHTML = st.tab === "fields" && st.detail.get(a.uid)?.data ? errsHTML(st.detail.get(a.uid).data.errors) : "";
  box.innerHTML += list.map((s) => {
    if (s.kind === "object") {
      const rows = flat(s.data).filter(([p, v]) => (!st.hideEmpty || (v !== "" && v !== "[]" && v !== "{}")) && (!q || p.toLowerCase().includes(q) || v.toLowerCase().includes(q)));
      if (q && !rows.length) return "";
      return `<div class="sec"><h4>${esc(s.title)} <span>${plural(rows.length, "field")}</span></h4><div class="kv">${rows.map(([p, v]) => `<div class="path">${hl(p, q)}</div><div>${hl(trunc(v, 4000), q)}</div>`).join("")}</div></div>`;
    }
    if (s.kind === "table") {
      let rows = (s.data || []).map((r) => (r && typeof r === "object" && !Array.isArray(r) ? r : { value: r }));
      if (q) rows = rows.filter((r) => JSON.stringify(r).toLowerCase().includes(q));
      if (q && !rows.length) return "";
      return `<div class="sec"><h4>${esc(s.title)} <span>${plural(rows.length, "row")}</span></h4>${tableHTML(rows, q, s.cols)}</div>`;
    }
    if (s.kind === "notes") return "";
    return `<div class="sec"><h4>${esc(s.title)}</h4><pre class="code" style="border:0;border-radius:0">${esc(typeof s.data === "string" ? s.data : JSON.stringify(s.data, null, 2))}</pre></div>`;
  }).join("") || (q ? `<div class="empty"><b>No match for “${esc(st.dq)}”</b></div>` : "");
}
function flat(v, p = "", out = [], d = 0) {
  if (out.length > 5000) return out;
  if (v === null || v === undefined) { out.push([p || "(value)", ""]); return out; }
  if (Array.isArray(v)) {
    if (!v.length) { out.push([p, "[]"]); return out; }
    if (v.every((x) => x === null || typeof x !== "object")) { out.push([p, v.join(", ")]); return out; }
    v.forEach((x, i) => flat(x, `${p}[${i}]`, out, d + 1)); return out;
  }
  if (typeof v === "object") {
    const ks = Object.keys(v);
    if (!ks.length) { out.push([p, "{}"]); return out; }
    if (d > 12) { out.push([p, JSON.stringify(v)]); return out; }
    for (const k of ks.sort()) flat(v[k], p ? p + "." + k : k, out, d + 1);
    return out;
  }
  out.push([p || "(value)", String(v)]);
  return out;
}
function cellHTML(v, q) {
  if (v === null || v === undefined || v === "") return '<span class="dim">–</span>';
  if (typeof v === "object") { const s = JSON.stringify(v); return `<code class="j" title="${esc(trunc(s, 3000))}">${hl(trunc(s, 200), q)}</code>`; }
  const s = String(v);
  if (s.length > 260) return `<details><summary>${hl(s.slice(0, 140), q)}…</summary><pre class="cellpre">${esc(s)}</pre></details>`;
  return hl(s, q);
}
function tableHTML(rows, q, order) {
  if (!rows.length) return `<div class="empty">No rows</div>`;
  const cols = [];
  for (const r of rows.slice(0, 300)) for (const k of Object.keys(r)) if (!cols.includes(k)) cols.push(k);
  if (order?.length) {
    // the source's order; columns it does not name (or that are empty everywhere) follow / drop out
    const pos = (c) => { const i = order.indexOf(c); return i < 0 ? order.length : i; };
    cols.sort((a, b) => pos(a) - pos(b));
  } else {
    // time first, then name/description, long fields (payload) last
    const rank = (c) => /time|date|seen|created/i.test(c) ? 0 : /^(name|event_name|type|description|id)$/i.test(c) ? 1 : /payload|detail$/i.test(c) ? 3 : 2;
    cols.sort((a, b) => rank(a) - rank(b));
  }
  const shown = rows.slice(0, 1000);
  return `<div class="dtwrap"><table class="dt"><thead><tr>${cols.map((c) => `<th>${esc(c)}</th>`).join("")}</tr></thead>
    <tbody>${shown.map((r) => `<tr>${cols.map((c) => `<td>${cellHTML(r[c], q)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>
    ${rows.length > shown.length ? `<div class="muted" style="padding:8px 12px">Showing the first ${shown.length} rows</div>` : ""}`;
}
function notesHTML(list) {
  return list.map((n) => `<div class="note"><div class="h"><b>${esc(n.author || "—")}</b><span>${esc(fmt(n.time))}</span></div><div class="tx">${esc(n.text)}</div></div>`).join("");
}
function relHTML(list) {
  return list.map((b) => `<div class="it" data-act="open" data-v="${esc(b.uid)}"><span class="sev s${b.sev_rank}">${SEV[b.sev_rank]}</span>
    <span class="src src-${b.source}">${esc(b.source_label)}</span><span class="t">${esc(b.title)}</span><span class="muted" style="white-space:nowrap">${esc(rel(b.last_seen))}</span></div>`).join("");
}

/* ---------- reports page ---------- */
st.repDays = +(ls.getItem("soc-rep-days") || 7);
async function loadReport() {
  const box = $("rep");
  if (!st.rep || st.rep.days !== st.repDays) box.innerHTML = loadingHTML("Building the report…");
  try { st.rep = await api("/api/report?days=" + st.repDays); renderReport(); }
  catch (e) { box.innerHTML = errsHTML(["Report failed: " + e.message]); }
}
function renderReport() {
  const r = st.rep, box = $("rep"); if (!r) return;
  document.querySelectorAll("#repDays button").forEach((b) => b.classList.toggle("on", +b.dataset.v === st.repDays));
  $("repCsv").href = `/api/report.csv?days=${st.repDays}`;
  $("repRec").href = `/api/report.csv?days=${st.repDays}&records=1`;
  const fmtD = (iso) => new Date(iso).toLocaleDateString(LOCALE, { day: "numeric", month: "short", year: "numeric" });
  $("repRange").textContent = `${fmtD(r.from)} – ${fmtD(r.to)}`;
  const m = (v) => (v === undefined || v === null ? "–" : dur(v * 60e3));
  const pc = (x) => (x.sla_known ? Math.round((100 * x.sla_met) / x.sla_known) + "%" : "–");
  const T = r.total;
  const kpi = (label, n, sub, cls = "") => `<div class="kpi ${cls}"><span class="l">${label}</span><span class="n">${n}</span><span class="sub">${sub}</span></div>`;
  const kpis = [
    kpi("Closed", T.closed.toLocaleString(LOCALE), `${T.via_console} in the console · ${T.closed - T.via_console} in the source`),
    kpi("SLA met", pc(T), T.sla_known ? `${T.sla_met} of ${T.sla_known} with a close deadline` : "no closes with a close deadline", T.sla_known && T.sla_met / T.sla_known < 0.9 ? "s3" : ""),
    kpi("MTTA (median)", m(T.mtta), "first seen → taken"),
    kpi("MTTR (median)", m(T.mttr), `90th percentile ${m(T.mttr_p90)}`),
    kpi("Open now", r.open_now.toLocaleString(LOCALE), "at the time of the report"),
    kpi("SLA breached now", r.breached_now, r.breached_now ? "open records past a deadline" : "no open record is overdue", r.breached_now ? "s4" : ""),
  ].join("");
  const mx = Math.max(1, ...r.daily.map((d) => d.closed));
  const dayLab = (d) => new Date(d + "T12:00:00").toLocaleDateString(LOCALE, { day: "numeric", month: "short" });
  const step = Math.ceil(r.daily.length / 7);
  const daily = `<span class="yax">max ${mx} / day</span><div class="vbars">${r.daily.map((d) => `<div class="c" data-tip="${esc(`${dayLab(d.date)} · ${d.closed} closed\n${d.console} in the console · ${d.closed - d.console} in the source`)}">${d.closed ? `<i data-h="${(100 * d.closed) / mx}"></i>` : ""}</div>`).join("")}</div>
    <div class="histo-x rep-x">${r.daily.map((d, i) => `<span>${i % step === 0 ? dayLab(d.date) : ""}</span>`).join("")}</div>`;
  const table = (rows, head, lab) => rows.length ? `<table class="grid mini rep-t"><thead><tr><th>${head}</th><th class="num">Closed</th><th class="num">In console</th><th class="num">SLA met</th><th class="num">MTTA</th><th class="num">MTTR</th><th class="num">MTTR p90</th></tr></thead><tbody>
    ${rows.map((x) => `<tr><td>${lab(x)}</td><td class="num">${x.closed}</td><td class="num">${x.via_console}</td><td class="num">${pc(x)}</td><td class="num">${m(x.mtta)}</td><td class="num">${m(x.mttr)}</td><td class="num">${m(x.mttr_p90)}</td></tr>`).join("")}</tbody></table>`
    : `<div class="muted small pad">No closed records in this period.</div>`;
  const card = (title, sub, body) => `<div class="card dcard"><div class="card-h"><b>${title}</b><span class="muted">${sub}</span></div><div class="dbody">${body}</div></div>`;
  const gen = new Date().toLocaleString(LOCALE, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
  const logo = logoSVG();
  box.innerHTML = `<div class="print-only rep-ph"><div class="t">${logo}Pyramid — Closing performance report</div>
      <div class="m"><span>Period: <b>${esc(fmtD(r.from))} – ${esc(fmtD(r.to))}</b> (${r.days} days)</span><span>Generated: ${esc(gen)}</span>${me() ? `<span>By: ${esc(me())}</span>` : ""}<span>Sources: ${esc(r.by_source.map((x) => x.label).join(", ") || "–")}</span>${st.info?.demo ? '<span class="demo">DEMO DATA — synthetic, not real records</span>' : ""}</div></div>
    <div class="kpis">${kpis}</div>
    ${card("Closed per day", "records that left the open list, in the console or in the source", daily)}
    <div class="drow">
      ${card("By severity", "", table(r.by_severity, "Severity", (x) => `<span class="sev s${x.key}">${esc(x.label)}</span>`))}
      ${card("By source", "", table(r.by_source, "Source", (x) => `<span class="src src-${esc(x.key)}">${esc(x.label)}</span>`))}
    </div>
    ${card("By analyst", "who closed it in the console, or owned it when it was closed in the source", table(r.by_analyst, "Analyst", (x) => esc(x.label)))}
    <p class="muted small rep-note">MTTA: first seen → taken in the console; a close without a take counts as the acknowledgement, source closes without a take are left out.
      MTTR: first seen → closed. Closes in the source are accurate to one polling interval; those from a time the console was not running are read from SentinelOne at the next start. History is kept for 30 days.</p>`;
  box.querySelectorAll("[data-h]").forEach((el) => { el.style.height = el.dataset.h + "%"; });
}

/* ---------- dashboard page ---------- */
const AGES = [["< 1 h", 0, 1], ["1–4 h", 1, 4], ["4–24 h", 4, 24], ["1–3 d", 24, 72], ["3–7 d", 72, 168], ["> 7 d", 168, Infinity]];
const sum = (a) => a.reduce((p, q) => p + q, 0);
function dur(ms) {
  if (!(ms >= 0)) return "–";
  const m = ms / 60e3;
  return m < 60 ? Math.max(1, Math.round(m)) + " min" : m < 1440 ? (m / 60).toFixed(m < 600 ? 1 : 0) + " h" : (m / 1440).toFixed(1) + " d";
}
function median(v) { if (!v.length) return NaN; v = [...v].sort((a, b) => a - b); const i = v.length >> 1; return v.length % 2 ? v[i] : (v[i - 1] + v[i]) / 2; }
const sevLegend = () => `<div class="legend">${[4, 3, 2, 1, 0].map((i) => `<span class="sev s${i}">${SEV[i]}</span>`).join("")}</div>`;

// one horizontal bar stacked by severity; c = counts per severity rank
function sevBar(c, max, label, act) {
  const t = sum(c);
  return `<div class="hbar">${[4, 3, 2, 1, 0].filter((i) => c[i]).map((i) =>
    `<i class="s${i}" data-w="${(100 * c[i]) / max}" data-tip="${esc(`${label} · ${SEV[i]}: ${c[i]}`)}" ${act ? `data-act="${act}" data-v="${i}"` : ""}></i>`).join("")}</div><span class="hv">${t}</span>`;
}
function oneBar(n, max, tip) { return `<div class="hbar"><i class="one" data-w="${(100 * n) / max}" data-tip="${esc(tip)}"></i></div><span class="hv">${n}</span>`; }

async function loadResolved() {
  st.resLoading = true;
  try { st.res = (await api("/api/resolved?days=7")).records; } catch { st.res = st.res || []; }
  st.resLoading = false; st.resAt = Date.now();
  if (st.page === "dashboard") renderDashboard();
}
function renderDashboard() {
  // the dashboard is about real work: test-site records are left out
  const A = st.alerts.filter((a) => !a.test), now = Date.now(), H = 3600e3, D = 24 * H;
  if ((!st.res || now - st.resAt > 30e3) && !st.resLoading) loadResolved();
  // closes: records that left the open list (closed here or in the source) while the console ran
  const closes = (st.res || []).map((r) => ({ ...r, time: r.closed_at, analyst: r.by }));
  const hi = A.filter((a) => a.sev_rank >= 3), hiUn = hi.filter((a) => !a.owner);
  const closed24 = closes.filter((r) => ts(r.time) >= now - D);
  const brk = A.filter((a) => slaLeft(a) < 0), brkTake = brk.filter((a) => a.sla.stage === "take").length;
  const slaRes = closes.filter((r) => ts(r.time) >= now - 7 * D && r.sla_met !== undefined && r.sla_met !== null);
  const ttc = closes.filter((r) => ts(r.time) >= now - 7 * D && ts(r.first_seen)).map((r) => ts(r.time) - ts(r.first_seen));
  const oldest = hiUn.reduce((o, a) => { const t = ts(a.first_seen) || ts(a.last_seen); return t && (!o || t < o.t) ? { a, t } : o; }, null);
  const auditNote = st.res ? "" : " (loading…)";
  const loaded = !!st.res;

  const kpi = (act, v, label, n, sub, cls = "") => `<button class="kpi ${cls}" data-act="${act}" data-v="${esc(v)}"><span class="l">${label}</span><span class="n">${n}</span><span class="sub">${sub}</span></button>`;
  const kpis = [
    kpi("dash-go", "all", "Open records", A.length.toLocaleString(LOCALE), plural(st.sources.length, "source") + (st.sources.some((s) => s.truncated?.length) ? " · limit reached, may be more" : "")),
    kpi("dash-go", "high", "Critical & high", hi.length, `${A.filter((a) => a.sev_rank === 4).length} critical · ${A.filter((a) => a.sev_rank === 3).length} high`, "s4"),
    kpi("dash-go", "high-unowned", "Critical & high, unassigned", hiUn.length, oldest ? `oldest first seen ${rel(new Date(oldest.t).toISOString())}` : "every one has an owner", hiUn.length ? "s3" : ""),
    kpi("dash-go", "sla", "SLA breached", brk.length, brk.length ? `${brkTake} not taken · ${brk.length - brkTake} not closed in time` : slaRes.length ? `${Math.round((100 * slaRes.filter((r) => r.sla_met).length) / slaRes.length)}% of closes in 7 d met the SLA` : "no open record is overdue", brk.length ? "s4" : ""),
    kpi("dash-none", "", "Closed in 24 h", loaded ? closed24.length : "…", loaded ? `${closed24.filter((r) => r.via === "console").length} in the console · ${closed24.filter((r) => r.via === "source").length} in the source` : "loading…"),
    kpi("dash-none", "", "Median time to close", loaded ? dur(median(ttc)) : "…", ttc.length ? `first seen → closed · ${plural(ttc.length, "record")} in 7 d` : "no closes with a first-seen time in 7 d"),
  ].join("");

  // open by source x severity
  const keys = Object.keys(SRC).filter((k) => st.sources.some((s) => s.key === k));
  const bySrc = keys.map((k) => { const c = [0, 0, 0, 0, 0]; for (const a of A) if (a.source === k) c[a.sev_rank]++; return { k, c }; });
  const mSrc = Math.max(1, ...bySrc.map((x) => sum(x.c)));
  const srcRows = bySrc.map(({ k, c }) => `<div class="hrow" data-act="dash-src" data-v="${k}"><span class="hl"><span class="src src-${k}">${SRC[k].label}</span></span>${sevBar(c, mSrc, SRC[k].label, "dash-srcsev")}</div>`).join("");

  // age since first seen
  const byAge = AGES.map(([l, lo, hiH]) => { const c = [0, 0, 0, 0, 0]; for (const a of A) { const t = ts(a.first_seen) || ts(a.last_seen); if (!t) continue; const h = (now - t) / H; if (h >= lo && h < hiH) c[a.sev_rank]++; } return { l, c }; });
  const mAge = Math.max(1, ...byAge.map((x) => sum(x.c)));
  const ageRows = byAge.map(({ l, c }) => `<div class="hrow"><span class="hl">${l}</span>${sevBar(c, mAge, "Open " + l)}</div>`).join("");

  // last 24 h: first seen vs closed, hourly, same scale
  const end = Math.ceil(now / H) * H, start = end - D;
  const nNew = Array(24).fill(0), nClosed = Array(24).fill(0), counted = new Set();
  const bucket = (t) => (t >= start && t < end ? Math.floor((t - start) / H) : -1);
  for (const a of A) { const b = bucket(ts(a.first_seen)); if (b >= 0) { nNew[b]++; counted.add(a.source + ":" + a.id); } }
  const nClosedSrc = Array(24).fill(0);
  for (const r of closes) {
    const b = bucket(ts(r.first_seen)); if (b >= 0 && !counted.has(r.source + ":" + r.id)) { nNew[b]++; counted.add(r.source + ":" + r.id); }
    const c = bucket(ts(r.time)); if (c >= 0) { nClosed[c]++; if (r.via === "source") nClosedSrc[c]++; }
  }
  const mH = Math.max(1, ...nNew, ...nClosed);
  const hourLab = (i) => new Date(start + i * H).toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" });
  const cols = (v, word, split) => `<div class="vbars">${v.map((n, i) => `<div class="c" data-tip="${esc(`${hourLab(i)}–${hourLab(i + 1)} · ${n} ${word}` + (split && n ? `\n${n - split[i]} in the console · ${split[i]} in the source` : ""))}">${n ? `<i data-h="${(100 * n) / mH}"></i>` : ""}</div>`).join("")}</div>
    <div class="histo-x"><span>${hourLab(0)}</span><span>${hourLab(6)}</span><span>${hourLab(12)}</span><span>${hourLab(18)}</span><span>now</span></div>`;
  const ax = `<span class="yax">max ${mH} / h</span>`;

  // top entities and detections
  const ents = [...st.ents.values()].sort((a, b) => b.max - a.max || b.n - a.n).slice(0, 8);
  const mEnt = Math.max(1, ...ents.map((e) => e.n));
  const entRows = ents.map((e) => `<div class="hrow" data-act="ent-open" data-v="${esc(e.k)}"><span class="hl" title="${esc(e.disp)}"><span class="sev s${e.max}" title="Highest: ${SEV[e.max]}"></span><span class="mono">${esc(e.disp)}</span>
    <span class="dim" title="${KT[e.t]}">${[...e.src].map((x) => SRC[x]?.ab || x).join(" ")}</span></span>${oneBar(e.n, mEnt, `${KT[e.t]} ${e.disp}: ${plural(e.n, "open record")} in ${[...e.src].map((x) => SRC[x]?.label || x).join(", ")}`)}</div>`).join("");
  const det = new Map();
  for (const a of A) { const k = a.source + "\u0000" + a.title; const d = det.get(k) || { a, n: 0, max: 0 }; d.n++; d.max = Math.max(d.max, a.sev_rank); det.set(k, d); }
  const dets = [...det.values()].sort((x, y) => y.n - x.n || y.max - x.max).slice(0, 8);
  const mDet = Math.max(1, ...dets.map((d) => d.n));
  const detRows = dets.map((d) => `<div class="hrow" data-act="dash-q" data-v="${esc(d.a.title)}"><span class="hl" title="${esc(d.a.title)}"><span class="sev s${d.max}" title="Highest: ${SEV[d.max]}"></span><span>${esc(d.a.title)}</span><span class="dim">${SRC[d.a.source]?.ab}</span></span>${oneBar(d.n, mDet, `${d.a.title} (${d.a.source_label}): ${d.n} open`)}</div>`).join("");

  // analyst workload
  const wl = new Map();
  // one row per person: "Gulsen" (SentinelOne) and "Gülşen" (Pyramid) are the same analyst
  const row = (w) => {
    const k = normName(w), disp = me() && k === normName(me()) ? me() : w;
    return wl.get(k) || (wl.set(k, { w: disp, open: 0, hi: 0, closed: 0 }), wl.get(k));
  };
  for (const a of A) if (a.owner) { const r = row(a.owner.who); r.open++; if (a.sev_rank >= 3) r.hi++; }
  for (const r of closed24) row(r.analyst || "(no owner)").closed++;
  const wlRows = [...wl.values()].sort((a, b) => b.open - a.open || b.closed - a.closed);
  const un = A.filter((a) => !a.owner);
  const wlHTML = `<table class="grid mini"><thead><tr><th>Analyst</th><th class="num">Open, taken</th><th class="num">Critical & high</th><th class="num" title="Closed here by this analyst, or closed in the source while this analyst owned it">Closed 24 h</th></tr></thead><tbody>
    <tr class="unrow" data-act="dash-go" data-v="unowned"><td><b>Unassigned</b></td><td class="num">${un.length}</td><td class="num">${un.filter((a) => a.sev_rank >= 3).length}</td><td class="num dim">–</td></tr>
    ${wlRows.map((r) => `<tr data-act="dash-q" data-v="${esc(r.w)}"><td>${esc(r.w)}${me() && normName(r.w) === normName(me()) ? ' <span class="dim">(you)</span>' : ""}</td><td class="num">${r.open}</td><td class="num">${r.hi}</td><td class="num">${loaded ? r.closed : "…"}</td></tr>`).join("")}
    </tbody></table>${wlRows.length ? "" : `<div class="muted small pad">Nobody has taken a record yet. Use Assign… → Me on a record or press <kbd>A</kbd>.</div>`}`;

  const card = (title, sub, body, cls = "") => `<div class="card dcard ${cls}"><div class="card-h"><b>${title}</b><span class="muted">${sub}</span></div><div class="dbody">${body}</div></div>`;
  const box = $("dash");
  box.innerHTML = `<div class="kpis">${kpis}</div>
    <div class="drow">
      ${card("Open by source", "click a source or a segment to filter", sevLegend() + srcRows)}
      ${card("Age of open records", "time since first seen", sevLegend() + ageRows)}
    </div>
    <div class="drow">
      ${card("Arrived per hour", `last 24 h · ${sum(nNew)} first seen (open now, or closed since)`, ax + cols(nNew, "first seen"))}
      ${card("Closed per hour", `last 24 h · ${sum(nClosed)} left the open list while the console ran${auditNote}`, ax + cols(nClosed, "closed", nClosedSrc))}
    </div>
    <div class="drow three">
      ${card("Top entities", "most severe first", entRows || `<div class="muted small pad">No host, IP or user on open records.</div>`)}
      ${card("Most frequent detections", "open records by title", detRows || `<div class="muted small pad">No open records.</div>`)}
      ${card("Analyst workload", "owners of open records", wlHTML)}
    </div>`;
  box.querySelectorAll("[data-w]").forEach((el) => { el.style.width = el.dataset.w + "%"; });
  box.querySelectorAll("[data-h]").forEach((el) => { el.style.height = el.dataset.h + "%"; });
  $("dUpd").textContent = st.lastOk ? "Updated " + new Date(st.lastOk).toLocaleTimeString(LOCALE) : "";
}
function dashGo(v) {
  resetFilters(); st.view = "all";
  if (v === "high") st.view = "high";
  else if (v === "unowned") st.view = "unowned";
  else if (v === "high-unowned") { st.view = "unowned"; st.f.sev = new Set([4, 3]); }
  else if (v === "hour") st.f.range = 1;
  else if (v === "sla") st.view = "sla";
  go("alerts");
}

/* ---------- entities page ---------- */
const entUids = (k) => st.alerts.filter((a) => a._k?.includes(k)).map((a) => a.uid);
function renderEntities() {
  const q = st.eq.trim().toLowerCase();
  const list = [...st.ents.values()].filter((e) => (!q || e.v.includes(q) || String(e.disp).toLowerCase().includes(q)))
    .sort((a, b) => b.max - a.max || b.n - a.n || b.last - a.last);
  $("eCount").textContent = plural(list.length, "entity", "entities");
  $("erows").innerHTML = list.slice(0, 2000).map((e) => `
    <tr data-act="ent-open" data-v="${esc(e.k)}" class="s${e.max}">
      <td class="mono" title="${esc(e.disp)}"><b>${esc(e.disp)}</b></td><td>${KT[e.t]}</td>
      <td>${[...e.src].map((s) => `<span class="src src-${s}" style="margin-right:12px">${SRC[s]?.label || s}</span>`).join("")}</td>
      <td class="num">${e.n}</td><td><span class="sev s${e.max}">${SEV[e.max]}</span></td>
      <td title="${esc(fmt(new Date(e.last).toISOString()))}">${esc(rel(new Date(e.last).toISOString()))}</td>
      <td class="num ebtn"><button class="btn sm" data-act="ent-take" data-v="${esc(e.k)}" title="Take every open record of this entity">Take all</button>
        <button class="btn sm danger" data-act="ent-close" data-v="${esc(e.k)}" title="Close every open record of this entity">Close all…</button></td></tr>`).join("")
    || `<tr><td colspan="7" class="wrap"><div class="empty"><b>No entities</b></div></td></tr>`;
}

/* ---------- sources page ---------- */
function renderNotify() {
  const box = $("nbox"); if (!box) return;
  const hooks = st.info?.notify || [];
  box.innerHTML = hooks.length ? `<table class="grid"><thead><tr><th>Channel</th><th>Format</th><th>Sends</th><th>Status</th><th class="num">Sent</th><th></th></tr></thead><tbody>
    ${hooks.map((h) => `<tr><td><b>${esc(h.name)}</b></td><td>${esc(h.format)}</td><td class="wrap">${esc(h.filter)}</td>
      <td class="wrap">${h.last_error ? `<span class="okb err">Error</span><div class="srcerr">${esc(h.last_error)} · ${esc(rel(h.error_at))}</div>` : h.last_ok ? `<span class="okb ok">Delivered</span> <span class="muted small">${esc(rel(h.last_ok))}</span>` : '<span class="okb">Nothing sent yet</span>'}</td>
      <td class="num">${h.sent}</td><td class="num"><button class="btn" data-act="hook-test" data-v="${esc(h.name)}">Send test</button></td></tr>`).join("")}</tbody></table>`
    : `<div class="empty"><b>No notification channels</b>Add a Teams or Slack webhook under “notify” in config.json to get new critical records and SLA breaches in chat, even when nobody has the console open.</div>`;
}
async function hookTest(name) {
  try { await api("/api/notify-test", { name }); toast(`Test message sent to ${name}`, "ok"); }
  catch (e) { toast(`${name}: ${e.message}`, "err"); }
  try { st.info = await api("/api/info"); } catch { /* keep */ }
  renderNotify();
}
function renderSources() {
  renderNotify();
  $("srows").innerHTML = st.sources.map((s) => `
    <tr class="src-${s.key}">
      <td><span class="src src-${s.key}"><b>${esc(s.label)}</b></span></td>
      <td class="mono">${esc(s.endpoint || "")}</td>
      <td class="wrap">${s.ok === true ? '<span class="okb ok">Connected</span>' : s.ok === false ? `<span class="okb err">Error</span><div class="srcerr">${esc(s.error)}</div>` : '<span class="okb">Waiting for first poll</span>'}
        ${s.truncated?.length ? `<div class="srcwarn">Limit reached, open records may be missing:<br>${s.truncated.map(esc).join("<br>")}<br>Raise “limit” in config.json.</div>` : ""}
        ${s.backlog?.length ? `<div class="srcinfo">Test sites, only the newest records are fetched (expected; hidden from the main views${s.auto_close ? ", auto-close is working through them" : ""}):<br>${s.backlog.map(esc).join("<br>")}</div>` : ""}</td>
      <td class="num">${s.count}${s.truncated?.length ? "+" : ""}</td>
      <td title="${esc(fmt(s.last_poll))}">${s.last_poll ? esc(rel(s.last_poll)) : "–"}</td>
      <td class="num">${s.duration_ms ? s.duration_ms.toLocaleString(LOCALE) + " ms" : "–"}</td>
      <td>${s.actions ? '<span class="okb ok">Enabled</span>' : '<span class="okb">Read-only</span>'}</td>
      <td class="num"><button class="btn" data-act="poll-src" data-v="${s.key}">Poll now</button></td>
    </tr>${permsRow(s)}`).join("") || `<tr><td colspan="8"><div class="empty"><b>No sources</b></div></td></tr>`;
}

/* ---------- audit page ---------- */
async function loadAudit() {
  st.auditLoading = true;
  try { st.audit = await api("/api/audit?limit=1000"); } catch (e) { st.audit = { error: e.message, records: [] }; }
  // older builds wrote "Pyramid (auto_close)": the file keeps it, the page shows one analyst
  for (const r of st.audit.records || []) if (r.analyst === "Pyramid (auto_close)") r.analyst = "Pyramid";
  st.auditLoading = false; st.auditAt = Date.now();
  if (st.page === "audit") renderAudit();
  if (st.page === "dashboard") renderDashboard();
}
function renderAudit() {
  const d = st.audit; if (!d) { $("arows").innerHTML = ""; return; }
  renderAuditFilters(d.records);
  const list = auditFiltered();
  $("aEmpty").hidden = list.length > 0;
  $("aEmpty").innerHTML = d.error ? errsHTML([d.error]) : "<b>No audit records</b>Take, release and close actions taken in this console are listed here.";
  const pages = Math.max(1, Math.ceil(list.length / st.aps));
  st.apg = Math.min(Math.max(st.apg, 0), pages - 1);
  const start = st.apg * st.aps;
  renderAuditPager(list.length, d.records.length, pages, start);
  const cols = AUDIT_COLS.filter((c) => st.acols.has(c[0]) || c[0] === "record");
  $("ahead").innerHTML = `<tr>${cols.map(([k, l]) => `<th data-col="${k}">${l}</th>`).join("")}</tr>`;
  $("arows").innerHTML = list.slice(start, start + st.aps).map((r) => `<tr>${cols.map((c) => c[3](r)).join("")}</tr>`).join("");
}

// Audit columns: key, header, default on, cell. "record" is always shown, like Title on the alerts grid.
const AUDIT_COLS = [
  ["time", "Time", true, (r) => `<td title="${esc(r.time)}">${esc(fmt(r.time))}</td>`],
  ["result", "Result", true, (r) => `<td>${r.ok ? '<span class="res-ok">Success</span>' : `<span class="res-no" title="${esc(r.error)}">Failed</span>`}</td>`],
  ["action", "Action", true, (r) => `<td>${esc(r.action)}</td>`],
  ["analyst", "Analyst", true, (r) => `<td>${esc(r.analyst || "–")}</td>`],
  ["source", "Source", true, (r) => `<td><span class="src src-${esc(r.source)}">${esc(SRC[r.source]?.label || r.source)}</span></td>`],
  ["record", "Record", true, (r) => `<td title="${esc(r.title)}">${r.id ? `<span class="mono dim">#${esc(r.id)}</span> ` : ""}${esc(r.title)}</td>`],
  ["host", "Host", false, (r) => `<td class="mono" title="${esc(r.host)}">${esc(r.host || "–")}</td>`],
  ["reason", "Reason / verdict", true, (r) => `<td>${esc(r.reason_id ? "Reason " + r.reason_id : r.verdict || "–")}</td>`],
  ["mitigation", "Mitigation", false, (r) => `<td>${esc(r.mitigation || "–")}</td>`],
  ["file", "File", false, (r) => `<td class="mono" title="${esc(r.file)}">${esc(r.file || "–")}</td>`],
  ["note", "Note", true, (r) => `<td title="${esc(r.note)}">${esc(r.note || "–")}${r.error ? `<div class="srcerr">${esc(r.error)}</div>` : ""}${r.warning ? `<div class="srcwarn">${esc(r.warning)}</div>` : ""}</td>`],
  ["client", "Client", true, (r) => `<td class="mono">${esc(r.client)}</td>`],
];
const auditColsDef = () => new Set(AUDIT_COLS.filter((c) => c[2]).map((c) => c[0]));
function loadAuditCols() {
  try { const v = JSON.parse(ls.getItem("soc-acols") || "null"); if (Array.isArray(v)) return new Set(v.filter((k) => AUDIT_COLS.some((c) => c[0] === k))); } catch {}
  return auditColsDef();
}
st.acols = loadAuditCols();
const AUDIT_RANGES = [[0, "Any time"], [1, "Last hour"], [24, "Last 24 hours"], [168, "Last 7 days"], [720, "Last 30 days"]];
function auditFiltered() {
  const q = st.aq.trim().toLowerCase(), f = st.af, since = f.range ? Date.now() - f.range * 3600e3 : 0;
  return (st.audit?.records || []).filter((r) => (!f.action || r.action === f.action) && (!f.analyst || (r.analyst || "") === f.analyst)
    && (!f.source || r.source === f.source) && (!f.ok || String(!!r.ok) === f.ok) && (!since || Date.parse(r.time) >= since)
    && (!q || JSON.stringify(r).toLowerCase().includes(q)));
}
function renderAuditFilters(recs) {
  const f = st.af, uniq = (k) => [...new Set(recs.map((r) => r[k] || "").filter(Boolean))].sort((a, b) => a.localeCompare(b));
  const sel = (k, all, opts) => { // keep a chosen value listed even if the reloaded data no longer has it
    if (f[k] !== "" && f[k] !== 0 && !opts.some(([v]) => String(v) === String(f[k]))) opts.push([f[k], f[k]]);
    return `<select class="afsel ${f[k] ? "on" : ""}" data-af="${k}" aria-label="${all}"><option value="">${all}</option>${opts.map(([v, l]) =>
      `<option value="${esc(v)}" ${String(v) === String(f[k]) ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>`;
  };
  const any = f.action || f.analyst || f.source || f.ok || f.range;
  $("afilters").innerHTML = sel("action", "All actions", uniq("action").map((v) => [v, v]))
    + sel("analyst", "All analysts", uniq("analyst").map((v) => [v, v]))
    + sel("source", "All sources", uniq("source").map((v) => [v, SRC[v]?.label || v]))
    + sel("ok", "Any result", [["true", "Success"], ["false", "Failed"]])
    + sel("range", "Any time", AUDIT_RANGES.slice(1).map(([v, l]) => [v, l]))
    + (any ? '<button class="btn ghost" data-act="audit-fclear">Clear filters</button>' : "");
}
function exportAuditCSV() {
  const rows = auditFiltered();
  const cols = ["time", "ok", "action", "analyst", "source", "id", "title", "host", "reason_id", "verdict", "mitigation", "file", "note", "error", "warning", "client"];
  const cell = (v) => { v = String(v ?? ""); if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; };
  const txt = [cols.join(","), ...rows.map((r) => cols.map((c) => cell(c === "ok" ? (r.ok ? "success" : "failed") : r[c])).join(","))].join("\r\n");
  const u = URL.createObjectURL(new Blob(["\ufeff" + txt], { type: "text/csv;charset=utf-8" }));
  const l = document.createElement("a");
  l.href = u; l.download = `soc-audit-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}.csv`; l.click();
  setTimeout(() => URL.revokeObjectURL(u), 2000);
  toast(`Exported ${plural(rows.length, "audit record")}`, "ok");
}
// Same pager as the alerts grid: range, rows per page, page x of y, previous / next.
function renderAuditPager(n, total, pages, start) {
  const from = n ? start + 1 : 0, to = Math.min(n, start + st.aps);
  $("apager").innerHTML = `<span><b>${from.toLocaleString(LOCALE)}–${to.toLocaleString(LOCALE)}</b> of <b>${n.toLocaleString(LOCALE)}</b>${n !== total ? ` (filtered from ${total.toLocaleString(LOCALE)})` : ""}</span>
    <span class="sp"></span><span>Rows per page</span>
    <select id="aps" aria-label="Rows per page">${PAGE_SIZES.map((x) => `<option ${x === st.aps ? "selected" : ""}>${x}</option>`).join("")}</select>
    <span>Page <b>${st.apg + 1}</b> of <b>${pages}</b></span>
    <button class="btn icon" data-act="apg" data-v="-1" ${st.apg === 0 ? "disabled" : ""} title="Previous page"><svg viewBox="0 0 24 24"><path d="m15 18-6-6 6-6"/></svg></button>
    <button class="btn icon" data-act="apg" data-v="1" ${st.apg >= pages - 1 ? "disabled" : ""} title="Next page"><svg viewBox="0 0 24 24"><path d="m9 18 6-6-6-6"/></svg></button>`;
}

/* ---------- settings page ---------- */
function setPref(k, v) { document.documentElement.dataset[k] = v; ls.setItem("soc-" + k, v); }
// The rail logo takes its colours from the theme; this renders it with resolved colours (favicon, printed report).
function logoSVG() {
  const el = document.querySelector(".rail-brand .logo"); if (!el) return "";
  const cs = getComputedStyle(document.documentElement);
  return el.outerHTML.replace(/var\(--accent\)/g, cs.getPropertyValue("--accent").trim()).replace(/var\(--on-accent\)/g, cs.getPropertyValue("--on-accent").trim());
}
function syncFavicon() {
  const svg = logoSVG().replace("<svg", '<svg xmlns="http://www.w3.org/2000/svg"'), link = document.querySelector('link[rel="icon"]');
  if (svg && link) link.href = "data:image/svg+xml," + encodeURIComponent(svg);
}
syncFavicon();
async function renderSettings() {
  if (!st.info) { try { st.info = await api("/api/info"); } catch { st.info = {}; } }
  const d = document.documentElement.dataset, i = st.info || {};
  const seg = (act, cur, opts) => `<div class="seg">${opts.map(([v, l]) => `<button class="${cur === v ? "on" : ""}" data-act="${act}" data-v="${v}">${l}</button>`).join("")}</div>`;
  $("settings").innerHTML = `
    <div class="card"><h3>Layout</h3><div class="sub">Tune the console for a desk monitor or a wall display.</div>
      <div class="row2"><label>Row density<small>Compact hides the overview to fit more rows</small></label>${seg("set-density", d.density, [["compact", "Compact"], ["normal", "Default"], ["comfy", "Comfortable"]])}</div>
      <div class="row2"><label>Text size<small>“Wall” is for screens read from a distance</small></label>${seg("set-fs", d.fs, [["s", "Small"], ["m", "Default"], ["l", "Large"], ["xl", "Wall"]])}</div>
      <div class="row2"><label>Time display</label>${seg("set-time", st.timeFmt, [["rel", "Relative (5 min ago)"], ["abs", "Absolute (12 Dec 14:05)"]])}</div>
      <div class="row2"><label>Colour-blind safe palette<small>Okabe-Ito colours plus severity shapes ◆ ▲ ■ ▼</small></label><button class="switch ${d.cb === "1" ? "on" : ""}" data-act="toggle-cb" aria-label="Colour-blind palette"></button></div></div>
    <div class="card"><h3>Analyst</h3><div class="sub">Your name is shown as the owner of records you take and is written to the audit log. Stored in this browser.</div>
      <div class="row2"><label>Your name<small>Use your SentinelOne name so Assign → Me also sets the S1 assignee</small></label><input class="txt" id="sName" maxlength="64" value="${esc(me())}" placeholder="e.g. j.smith" autocomplete="off" spellcheck="false"></div></div>
    <div class="card"><h3>Notifications</h3><div class="sub">Alert on records that arrive after the console is open. Records from a source's first poll never notify.</div>
      <div class="row2"><label>Minimum severity<small>Also used for the (n) counter in the tab title</small></label>${seg("set-nsev", String(notifySev()), [["4", "Critical"], ["3", "High and above"], ["2", "Medium and above"]])}</div>
      <div class="row2"><label>Desktop notification<small>${notifyNote()}</small></label><button class="switch ${notifyOn() ? "on" : ""}" data-act="toggle-notify" aria-label="Desktop notifications"></button></div>
      <div class="row2"><label>Sound<small>A short tone when a matching record arrives</small></label><button class="switch ${ls.getItem("soc-sound") === "1" ? "on" : ""}" data-act="toggle-sound" aria-label="Sound"></button></div>
      <div class="row2"><label>Try it</label><button class="btn" data-act="test-notify">Send a test notification</button></div></div>
    <div class="card"><h3>Data refresh</h3><div class="sub">How often the service polls SentinelOne. Applies to every open browser.</div>
      <div class="row2"><label>Polling interval</label>${seg("set-interval", String(st.interval), INTERVALS.map((s) => [String(s), s < 60 ? s + " s" : s / 60 + " min"]))}</div></div>
    <div class="card"><h3>SLA</h3><div class="sub">Deadlines from first seen, set under “sla” in config.json. A record must first be taken, then closed.</div>
      ${Object.keys(i.sla || {}).length ? `<div class="kvs">${[4, 3, 2, 1, 0].map((r) => SEV[r]).filter((n) => i.sla[n.toLowerCase()]).map((n) => { const x = i.sla[n.toLowerCase()];
        return `<span><span class="sev s${SEV.indexOf(n)}">${n}</span></span><span>${x.take ? "take within " + dur(x.take * 60e3) : "no take deadline"} · ${x.close ? "close within " + dur(x.close * 60e3) : "no close deadline"}</span>`; }).join("")}</div>` : '<div class="muted">SLAs are off.</div>'}</div>
    <div class="card"><h3>Keyboard shortcuts</h3><div class="sub">Shortcuts work when no text field is focused.</div>
      <div class="keys"><kbd>/</kbd><span>Focus search</span><kbd>J</kbd> <span>Next record</span><kbd>K</kbd><span>Previous record</span>
      <kbd>X</kbd><span>Select or unselect the open record</span><kbd>A</kbd><span>Assign selected records (or the open one) to me</span><kbd>C</kbd><span>Close selected records (or the open one)</span>
      <kbd>R</kbd><span>Poll all sources now</span><kbd>Esc</kbd><span>Close panel or dialog</span></div></div>
    <div class="card"><h3>About</h3><div class="sub">Service information.</div>
      <div class="kvs"><span>Version</span><span class="mono">${i.version ? "v" + esc(i.version) : "–"}</span><span>Configuration file</span><span class="mono">${esc(i.config || "–")}</span>
      <span>Audit log</span><span class="mono">${esc(i.audit_log || (i.demo ? "disabled in demo mode" : "–"))}</span><span>Listening on</span><span class="mono">${esc(i.listen || "–")}</span>
      <span>UI authentication</span><span>${i.auth ? "Password required" : "None (localhost only)"}</span></div></div>`;
}

/* ---------- notifications ---------- */
const notifySev = () => +(ls.getItem("soc-nsev") || 3);
const canNotify = () => "Notification" in window && window.isSecureContext;
const notifyOn = () => ls.getItem("soc-notify") === "1" && canNotify() && Notification.permission === "granted";
function notifyNote() {
  if (!canNotify()) return "Not available: the browser allows notifications only on https or localhost";
  if (Notification.permission === "denied") return "Blocked in the browser's site settings; allow notifications for this address there";
  return "Shown while the console is in the background";
}
let audioCtx = null;
function beep() {
  try {
    audioCtx ||= new AudioContext();
    const o = audioCtx.createOscillator(), g = audioCtx.createGain(), t = audioCtx.currentTime;
    o.type = "sine"; o.frequency.setValueAtTime(880, t); o.frequency.setValueAtTime(660, t + 0.12);
    g.gain.setValueAtTime(0.0001, t); g.gain.exponentialRampToValueAtTime(0.2, t + 0.02); g.gain.exponentialRampToValueAtTime(0.0001, t + 0.3);
    o.connect(g).connect(audioCtx.destination); o.start(t); o.stop(t + 0.32);
  } catch { /* audio unavailable */ }
}
function notifyNew(list) {
  list = [...list].sort((a, b) => b.sev_rank - a.sev_rank);
  if (ls.getItem("soc-sound") === "1") beep();
  if (!notifyOn() || (!document.hidden && document.hasFocus())) return;
  const a = list[0];
  const title = list.length === 1 ? `${SEV[a.sev_rank]} · ${a.source_label} ${SRC[a.source]?.noun || ""}` : `${list.length} new alerts (highest: ${SEV[a.sev_rank]})`;
  const body = list.slice(0, 3).map((x) => `${SEV[x.sev_rank]} · ${x.title}${x.host ? " · " + x.host : ""}`).join("\n") + (list.length > 3 ? `\n…and ${list.length - 3} more` : "");
  const n = new Notification(title, { body, tag: "soc-new", renotify: true, requireInteraction: a.sev_rank >= 4 });
  n.onclick = () => { window.focus(); if (list.length === 1) openDetail(a.uid); else { st.view = "fresh"; go("alerts"); } n.close(); };
}
async function toggleNotify() {
  if (notifyOn()) { ls.setItem("soc-notify", "0"); return renderSettings(); }
  if (!canNotify()) return toast("Notifications need https or localhost", "err");
  const p = await Notification.requestPermission();
  if (p === "granted") { ls.setItem("soc-notify", "1"); toast("Desktop notifications on", "ok"); }
  else toast("The browser did not allow notifications", "err");
  renderSettings();
}
function testNotify() {
  if (ls.getItem("soc-sound") === "1") beep();
  if (!notifyOn()) return toast(ls.getItem("soc-sound") === "1" ? "Sound played; desktop notifications are off" : "Turn on desktop notifications or sound first", ls.getItem("soc-sound") === "1" ? "ok" : "err");
  new Notification("Pyramid test", { body: "Notifications are working.", tag: "soc-test" });
}

function openInSource(uid) {
  const a = st.by.get(uid) || (st.openCopy?.uid === uid ? st.openCopy : null);
  const l = a && safeLink(a.link);
  if (!l) return toast("No console link for this record", "err");
  window.open(l, "_blank", "noopener,noreferrer");
}

/* ---------- close ---------- */
async function openClose(uids) {
  uids = uids.filter((u) => st.by.has(u));
  if (!uids.length) return toast("Nothing to close: no open records selected", "err");
  st.modal = { uids, meta: null, loading: true, busy: false, results: null, err: null };
  renderModal();
  try { st.modal.meta = (await api("/api/meta")).sources; } catch (e) { st.modal.err = e.message; }
  if (st.modal) { st.modal.loading = false; renderModal(); }
}
async function openTake(uids) {
  uids = uids.filter((u) => st.by.has(u));
  if (!uids.length) return toast("Nothing to take: no open records selected", "err");
  st.modal = { kind: "take", uids, meta: null, loading: true, busy: false, results: null, err: null };
  renderModal();
  try { st.modal.meta = (await api("/api/meta")).sources; } catch (e) { st.modal.err = e.message; }
  if (st.modal) { st.modal.loading = false; renderModal(); }
}
/* ---------- assign (SentinelOne unified alerts: the source's own assignee) ---------- */
// a record can be assigned when it is a unified alert or a threat that has one
const canAssign = (a) => !!(a?.extra?.unified || a?.extra?.uam_id) && permOf(a.source, "assign") !== false;
// permOf: true/false as the source reported for this token, null when unknown (then the UI allows it)
function permOf(src, id) {
  const it = st.sources.find((s) => s.key === src)?.perms?.items?.find((x) => x.id === id);
  return it ? it.ok : null;
}
// permsRow: the token's role and what the source allows it, as a full-width row under the source
function permsRow(s) {
  const p = s.perms;
  if (!p || (!p.items?.length && !p.error)) return "";
  // "Viewer (Acme, Örnek); Admin (X)" -> role name + its scopes
  const roles = (p.role || "").split("; ").filter(Boolean).map((r) => {
    const m = r.match(/^(.*?) \((.*)\)$/);
    return `<span class="prole"><b>${esc(m ? m[1] : r)}</b>${m ? `<span class="dim">${esc(m[2])}</span>` : ""}</span>`;
  }).join("");
  const why = (w) => /does not have permission/i.test(w || "") ? "The token's role has no permission for this" : w || "";
  const ok = (p.items || []).filter((x) => x.ok).length, all = (p.items || []).length;
  return `<tr class="permrow src-${s.key}"><td colspan="8"><div class="permbar">
    <span class="plabel">Permissions</span>
    ${roles ? `<span class="pcell">${roles}</span>` : ""}
    <span class="plist">${(p.items || []).map((x) => `<span class="pm ${x.ok ? "ok" : "no"}" ${x.ok ? "" : `title="${esc(why(x.why))}"`}><i>${x.ok ? "✓" : "✕"}</i>${esc(x.name)}</span>`).join("")}</span>
    <span class="sp"></span>
    <span class="dim pmeta" title="${esc(fmt(p.checked))}">${all ? `${ok} of ${all} allowed · ` : ""}checked ${esc(rel(p.checked))}</span>
    ${p.error ? `<div class="srcwarn">Permission check: ${esc(p.error)}</div>` : ""}</div></td></tr>`;
}
/* ---------- notes ---------- */
const canNote = (a) => !!st.meta?.[a.source]?.can_note && permOf(a.source, "note") !== false && st.by.has(a.uid);
async function submitNote() {
  const uid = st.open, ta = $("nText"); if (!uid || !ta) return;
  const text = ta.value.trim(), name = ($("nName")?.value ?? me()).trim();
  if (!text) return ta.focus();
  if (!name) return toast("Enter your name", "err"), $("nName")?.focus();
  ls.setItem("soc-analyst", name);
  $("nBtn").disabled = true;
  try {
    const r = await api("/api/note", { uids: [uid], text, analyst: name });
    const x = (r.results || [])[0];
    if (!x?.ok) throw new Error(x?.error || "failed");
    st.noteDraft = ""; toast("Note added", "ok"); st.audit = null;
    await loadDetail(uid, true);
  } catch (e) { toast("Note failed: " + e.message, "err"); if ($("nBtn")) $("nBtn").disabled = false; }
}
// Assign… also does what "Take" did: "Me" takes the records (In progress + a note with your name in
// the source) and, for SentinelOne unified alerts, sets you as the assignee when you are a S1 user.
async function openAssign(uids, preset = null) {
  const all = uids.map((u) => st.by.get(u)).filter(Boolean);
  if (!all.length) return toast("No open records selected", "err");
  const assignable = all.filter(canAssign);
  st.modal = { kind: "assign", uids: all.map((a) => a.uid), assignable: assignable.map((a) => a.uid), users: [], loading: !!assignable.length,
    busy: false, results: null, err: null, pick: preset, q: "", progress: true, note: "" };
  renderModal();
  if (assignable.length) {
    try { st.modal.users = (await api("/api/assignees?source=" + encodeURIComponent(assignable[0].source))).users || []; }
    catch (e) { if (st.modal) st.modal.err = "SentinelOne users could not be loaded: " + e.message; }
    if (st.modal) { st.modal.loading = false; renderModal(); }
  }
}
const meUser = (m, name = me()) => name ? (m.users || []).find((u) => normName(u.text) === normName(name)) : null;
function renderAssignModal(m, items) {
  const w = $("modal");
  if (m.results) {
    const ok = m.results.filter((r) => r.ok).length;
    w.innerHTML = `<div class="modal" role="dialog" aria-modal="true"><header><h3>${ok} of ${m.results.length} done</h3><p>Every result was written to the audit log.</p></header>
      <div class="mb">${resultsHTML(m.results, items)}</div><footer><button class="btn primary" data-act="modal-close">Done</button></footer></div>`;
    return;
  }
  let body = "";
  if (m.loading) body = loadingHTML("Loading SentinelOne users…");
  else {
    if (m.err) body += errsHTML([m.err]);
    const cur = [...new Set(items.map((a) => a.extra?.assigned_to || a.owner?.who || "Unassigned"))];
    body += `<div class="gd">Now: ${esc(cur.join(", "))}</div>`;
    const mine = meUser(m), q = m.q.trim().toLowerCase();
    const users = (m.users || []).filter((u) => u !== mine && (!q || u.text.toLowerCase().includes(q)));
    const opt = (id, label) => `<button class="opt radio ${m.pick === id ? "on" : ""}" role="radio" aria-checked="${m.pick === id}" data-act="assign-pick" data-v="${esc(id)}"><span class="bx"></span><span class="nm">${label}</span></button>`;
    body += `<div class="fld"><label>Assign to</label><div class="assignlist short" role="radiogroup">`
      + opt("me", `<b>Me</b>${me() ? ` <span class="dim">${esc(me())}</span>` : ""}`) + opt("", "<i>Unassigned</i>") + `</div></div>`;
    if (m.users.length) body += `<div class="fld"><label for="mUserQ">Or a SentinelOne user</label>
      <input id="mUserQ" placeholder="Search ${m.users.length} users" value="${esc(m.q)}" autocomplete="off" spellcheck="false">
      <div class="assignlist" role="radiogroup">${users.map((u) => opt(u.id, esc(u.text))).join("") || `<div class="dim pad">No user matches “${esc(m.q)}”</div>`}</div></div>`;
    const other = m.pick !== null && m.pick !== "me" && m.pick !== "";
    const left = other || m.pick === "" ? m.uids.length - m.assignable.length : 0;
    if (left) body += `<div class="warnbox">${plural(left, "record")} ${left === 1 ? "is not a SentinelOne alert with an assignee" : "are not SentinelOne alerts with an assignee"} and ${other ? "will be left out" : "only lose a Pyramid take"}.</div>`;
    if (m.pick === "me" && m.assignable.length && me() && !mine) body += `<div class="warnbox">“${esc(me())}” is not a SentinelOne user name, so the SentinelOne assignee is not changed. Use your SentinelOne name in Settings.</div>`;
    if (m.pick !== null && m.pick !== "") body += `<label class="chk"><input type="checkbox" id="mProg" ${m.progress ? "checked" : ""}> Set the status to In progress in the source</label>`;
    if (m.pick === "me" && m.progress) body += `<div class="fld"><label for="mNote">Note <span class="dim">(optional — added with your name to the record in the source)</span></label><textarea id="mNote" maxlength="8000" placeholder="e.g. Investigating; contacted the host owner.">${esc(m.note)}</textarea></div>`;
    body += `<div class="fld"><label for="mName">Your name <em>*</em> <span class="dim">(for the audit log)</span></label><input id="mName" maxlength="64" value="${esc(me())}" autocomplete="off" spellcheck="false"></div>`;
  }
  const keepQ = document.activeElement?.id === "mUserQ";
  const verb = m.pick === "me" ? "Assign to me" : m.pick === "" ? "Unassign" : "Assign";
  w.innerHTML = `<div class="modal" role="dialog" aria-modal="true">
    <header><h3>Assign ${plural(items.length, "record")}</h3><p>“Me” takes the records; other people come from SentinelOne's own user list</p></header>
    <div class="mb">${body}</div>
    <footer><button class="btn" data-act="modal-close">Cancel</button>
      <button class="btn primary" data-act="modal-submit" ${m.loading || m.busy || m.pick === null ? "disabled" : ""}>${m.busy ? "Saving…" : verb}</button></footer></div>`;
  const qi = $("mUserQ");
  if (qi) {
    qi.oninput = () => { m.q = qi.value; renderModal(); };
    if (keepQ) { qi.focus(); qi.setSelectionRange(qi.value.length, qi.value.length); }
  }
  if ($("mProg")) $("mProg").onchange = () => { m.note = $("mNote")?.value ?? m.note; m.progress = $("mProg").checked; renderModal(); };
  if ($("mNote")) $("mNote").oninput = () => { m.note = $("mNote").value; };
}
// mergeResults: one result per record from several calls (failed if any failed, messages joined)
function mergeResults(lists) {
  const by = new Map();
  for (const r of lists.flat()) {
    const x = by.get(r.uid);
    if (!x) { by.set(r.uid, { ...r }); continue; }
    x.ok = x.ok && r.ok;
    x.error = [x.error, r.error].filter(Boolean).join("; ") || undefined;
    x.warning = [x.warning, r.warning].filter(Boolean).join("; ") || undefined;
  }
  return [...by.values()];
}
async function submitAssign() {
  const m = st.modal; if (!m || m.busy || m.loading || m.results || m.pick === null) return;
  const name = ($("mName")?.value || "").trim();
  if (!name) return toast("Enter your name", "err"), $("mName").focus();
  ls.setItem("soc-analyst", name);
  m.note = $("mNote")?.value ?? m.note;
  m.busy = true; renderModal();
  const lists = [];
  try {
    if (m.pick === "me") {
      const mine = meUser(m, name);
      if (m.progress) lists.push((await api("/api/claim", { uids: m.uids, analyst: name, note: m.note })).results || []);
      else if (!mine) throw new Error("Without “In progress” there is nothing to do: your name is not a SentinelOne user");
      if (mine && m.assignable.length) lists.push((await api("/api/assign", { uids: m.assignable, user_id: mine.id, user_name: mine.text, analyst: name })).results || []);
    } else if (m.pick === "") {
      if (m.assignable.length) lists.push((await api("/api/assign", { uids: m.assignable, user_id: "", user_name: "", analyst: name })).results || []);
      const taken = m.uids.filter((u) => st.by.get(u)?.owner && !st.by.get(u).owner.external);
      if (taken.length) lists.push((await api("/api/claim", { uids: taken, release: true, analyst: name })).results || []);
    } else {
      if (!m.assignable.length) throw new Error("None of the selected records has a SentinelOne assignee");
      const user = (m.users || []).find((u) => u.id === m.pick);
      const r = (await api("/api/assign", { uids: m.assignable, user_id: m.pick, user_name: user?.text || "", analyst: name })).results || [];
      lists.push(r);
      const done = r.filter((x) => x.ok).map((x) => x.uid);
      if (m.progress && done.length) lists.push((await api("/api/status", { uids: done, status: "in_progress", analyst: name })).results || []);
    }
    m.results = mergeResults(lists);
    for (const x of m.results) if (x.ok) st.detail.delete(x.uid);
    const ok = m.results.filter((x) => x.ok && !x.warning).length;
    if (ok === m.results.length) { closeModal(); toast(`Done: ${plural(ok, "record")}`, "ok"); }
    st.audit = null; setTimeout(() => poll(true), 2500);
  } catch (e) { m.err = e.message; if (lists.length) m.results = mergeResults(lists); }
  if (st.modal === m) { m.busy = false; renderModal(); }
}
/* ---------- status (set New / In progress / Resolved in the source) ---------- */
// Status… also closes: "Resolved" opens the close form (verdict + note)
const canClose1 = (a) => !!st.sources.find((s) => s.key === a?.source)?.actions && permOf(a.source, "close") !== false;
const canStatus = (a) => canClose1(a) || (!!st.meta?.[a?.source]?.statuses?.length && !!st.sources.find((s) => s.key === a.source)?.actions && permOf(a.source, "status") !== false);
function openStatus(uids) {
  const all = uids.map((u) => st.by.get(u)).filter(Boolean);
  const ok = all.filter(canStatus);
  if (!ok.length) return toast(all.length ? "The status of the selected records cannot be changed from here" : "No open records selected", "err");
  const srcs = [...new Set(ok.map((a) => a.source))];
  // offer only the statuses every selected source knows; Resolved always goes through the close form
  const opts = (st.meta[srcs[0]]?.statuses || []).filter((o) => o.id !== "resolved" && srcs.every((k) => (st.meta[k]?.statuses || []).some((x) => x.id === o.id)));
  if (ok.some(canClose1)) opts.push({ id: "resolved", text: "Resolved — close with verdict and note…" });
  st.modal = { kind: "status", uids: ok.map((a) => a.uid), skipped: all.length - ok.length, opts, pick: null, busy: false, results: null, err: null };
  renderModal();
}
function renderStatusModal(m, items) {
  const w = $("modal");
  if (m.results) {
    const ok = m.results.filter((r) => r.ok).length;
    w.innerHTML = `<div class="modal" role="dialog" aria-modal="true"><header><h3>${ok} of ${m.results.length} changed</h3><p>Every result was written to the audit log.</p></header>
      <div class="mb">${resultsHTML(m.results, items)}</div><footer><button class="btn primary" data-act="modal-close">Done</button></footer></div>`;
    return;
  }
  let body = "";
  if (m.err) body += errsHTML([m.err]);
  if (m.skipped) body += `<div class="warnbox">${plural(m.skipped, "selected record")} cannot be changed and ${m.skipped === 1 ? "is" : "are"} left out.</div>`;
  const cur = [...new Set(items.map((a) => a.status || "?"))];
  body += `<div class="gd">Now: ${esc(cur.join(", "))}</div>`;
  body += `<div class="fld"><label>New status</label><div class="assignlist" role="radiogroup">${m.opts.map((o) =>
    `<button class="opt radio ${m.pick === o.id ? "on" : ""}" role="radio" aria-checked="${m.pick === o.id}" data-act="status-pick" data-v="${esc(o.id)}"><span class="bx"></span><span class="nm">${esc(o.text)}</span></button>`).join("")}</div></div>`;
  body += `<div class="fld"><label for="mName">Your name <em>*</em> <span class="dim">(for the audit log)</span></label><input id="mName" maxlength="64" value="${esc(me())}" autocomplete="off" spellcheck="false"></div>`;
  w.innerHTML = `<div class="modal" role="dialog" aria-modal="true">
    <header><h3>Set status of ${plural(items.length, "record")}</h3><p>New and In progress change only the status; Resolved continues to the close form</p></header>
    <div class="mb">${body}</div>
    <footer><button class="btn" data-act="modal-close">Cancel</button>
      <button class="btn primary" data-act="modal-submit" ${m.busy || m.pick === null ? "disabled" : ""}>${m.busy ? "Saving…" : m.pick === "resolved" ? "Continue…" : "Set status"}</button></footer></div>`;
}
async function submitStatus() {
  const m = st.modal; if (!m || m.busy || m.results || m.pick === null) return;
  const name = ($("mName")?.value || "").trim();
  if (!name) return toast("Enter your name", "err"), $("mName").focus();
  ls.setItem("soc-analyst", name);
  if (m.pick === "resolved") { const u = m.uids; closeModal(); return openClose(u); }
  const label = m.opts.find((o) => o.id === m.pick)?.text || m.pick;
  m.busy = true; renderModal();
  try {
    const r = await api("/api/status", { uids: m.uids, status: m.pick, analyst: name });
    m.results = r.results || [];
    const ok = m.results.filter((x) => x.ok).length;
    if (ok === m.results.length) { closeModal(); toast(`Set ${plural(ok, "record")} to ${label}`, "ok"); }
    st.audit = null; setTimeout(() => poll(true), 2500);
  } catch (e) { m.err = e.message; }
  if (st.modal === m) { m.busy = false; renderModal(); }
}
/* ---------- mitigation (SentinelOne threats, one record at a time) ---------- */
// threats only: unified (uam-) and STAR (star-) records have no threat to act on
const canMitigate = (a) => !!st.meta?.[a?.source]?.mitigations?.length && !!st.sources.find((s) => s.key === a.source)?.actions
  && !a.uid.startsWith(a.source + ":uam-") && !a.uid.startsWith(a.source + ":star-");
function openMitigate(uids) {
  const all = uids.map((u) => st.by.get(u)).filter(Boolean);
  const ok = all.filter(canMitigate);
  if (!ok.length) return toast(all.length ? "None of the selected records can be mitigated (SentinelOne threats only)" : "No open records selected", "err");
  if (ok.length > 100) return toast(`Mitigate at most 100 records at once (${ok.length} selected)`, "err");
  st.modal = { kind: "mitigate", uids: ok.map((a) => a.uid), skipped: all.length - ok.length, opts: st.meta[ok[0].source].mitigations, pick: null, note: "", confirm: "", busy: false, results: null, err: null };
  renderModal();
}
function renderMitigateModal(m, items) {
  const w = $("modal");
  if (m.results) {
    const ok = m.results.filter((r) => r.ok).length;
    w.innerHTML = `<div class="modal" role="dialog" aria-modal="true"><header><h3>${ok} of ${m.results.length} sent</h3><p>Every result was written to the audit log. SentinelOne runs the action on the agent; the mitigation status updates when the agent reports back.</p></header>
      <div class="mb">${resultsHTML(m.results, items)}</div><footer><button class="btn primary" data-act="modal-close">Done</button></footer></div>`;
    return;
  }
  if (!items.length) { w.innerHTML = `<div class="modal"><div class="mb">${errsHTML(["The records are no longer in the open list"])}</div><footer><button class="btn" data-act="modal-close">Close</button></footer></div>`; return; }
  const one = items.length === 1, a = items[0];
  const want = one ? a.host || a.id : String(items.length);
  const hosts = [...new Set(items.map((x) => x.host || "?"))];
  let body = m.err ? errsHTML([m.err]) : "";
  if (m.skipped) body += `<div class="warnbox">${plural(m.skipped, "selected record")} ${m.skipped === 1 ? "is not a SentinelOne threat and is" : "are not SentinelOne threats and are"} left out.</div>`;
  body += `<div class="warnbox">Runs on ${one ? `the endpoint <b>${esc(want)}</b>` : `<b>${plural(hosts.length, "endpoint")}</b>: ${esc(hosts.slice(0, 8).join(", "))}${hosts.length > 8 ? "…" : ""}`} and cannot be undone from here (un-quarantine restores quarantined files).</div>
    <div class="gd">${one ? `${esc(a.title)} · now: ${esc(a.mitigation || "unknown")}` : esc(Object.entries(items.reduce((o, x) => (o[x.mitigation || "unknown"] = (o[x.mitigation || "unknown"] || 0) + 1, o), {})).map(([k, n]) => `${k}: ${n}`).join(" · "))}</div>
    <div class="fld"><label>Action</label><div class="assignlist" role="radiogroup">${m.opts.map((o) =>
      `<button class="opt radio ${m.pick === o.id ? "on" : ""}" role="radio" aria-checked="${m.pick === o.id}" data-act="mitigate-pick" data-v="${esc(o.id)}"><span class="bx"></span><span class="nm">${esc(o.text)}</span></button>`).join("")}</div></div>
    <div class="fld"><label for="mNote">Note <span class="dim">(optional — added to the threats and the audit log)</span></label><textarea id="mNote" maxlength="8000" placeholder="e.g. confirmed malicious installer dropped by phishing mail, user notified.">${esc(m.note)}</textarea></div>
    <div class="fld"><label for="mConfirm">Type ${one ? "the host name" : "the number of records"} <b class="mono">${esc(want)}</b> to confirm <em>*</em></label><input id="mConfirm" value="${esc(m.confirm)}" autocomplete="off" spellcheck="false"></div>
    <div class="fld"><label for="mName">Your name <em>*</em> <span class="dim">(for the audit log)</span></label><input id="mName" maxlength="64" value="${esc(me())}" autocomplete="off" spellcheck="false"></div>`;
  const okTo = () => !!m.pick && m.confirm.trim().toLowerCase() === want.toLowerCase();
  const label = m.opts.find((o) => o.id === m.pick)?.text.split(":")[0] || "Mitigate";
  w.innerHTML = `<div class="modal" role="dialog" aria-modal="true">
    <header><h3>Mitigate ${one ? "on " + esc(want) : plural(items.length, "threat")}</h3><p>SentinelOne threat action, sent for each record separately</p></header>
    <div class="mb">${body}</div>
    <footer><button class="btn" data-act="modal-close">Cancel</button>
      <button class="btn danger" id="mGo" data-act="modal-submit" ${m.busy || !okTo() ? "disabled" : ""}>${m.busy ? "Sending…" : esc(label) + (one ? "" : ` ${items.length}`)}</button></footer></div>`;
  // keep typed text across redraws and enable the button as soon as everything is filled in
  const sync = () => { m.note = $("mNote").value; m.confirm = $("mConfirm").value; $("mGo").disabled = m.busy || !okTo(); };
  $("mNote").oninput = sync; $("mConfirm").oninput = sync;
}
async function submitMitigate() {
  const m = st.modal; if (!m || m.busy || m.results || !m.pick || $("mGo")?.disabled) return;
  const name = ($("mName")?.value || "").trim();
  if (!name) return toast("Enter your name", "err"), $("mName").focus();
  ls.setItem("soc-analyst", name);
  m.note = $("mNote")?.value ?? m.note; m.confirm = $("mConfirm")?.value ?? m.confirm;
  m.busy = true; m.err = null; renderModal();
  try {
    const r = await api("/api/mitigate", { uids: m.uids, action: m.pick, note: m.note, confirm: m.confirm, analyst: name });
    m.results = r.results || [];
    st.audit = null; setTimeout(() => poll(true), 6000);
    if (st.open && m.uids.includes(st.open)) { const o = st.open; setTimeout(() => loadDetail(o, true), 6000); }
  } catch (e) { m.err = e.message; }
  if (st.modal === m) { m.busy = false; renderModal(); }
}
/* ---------- fetch threat file (SentinelOne threats, one record at a time) ---------- */
// the agent uploads the file as a password-protected zip; Pyramid passes the zip through unopened
const canFetch = (a) => !!st.meta?.[a?.source]?.fetch_file && !!st.sources.find((s) => s.key === a.source)?.actions
  && !a.uid.startsWith(a.source + ":uam-") && !a.uid.startsWith(a.source + ":star-") && permOf(a.source, "fetch") !== false;
const fetchPwKey = (uid) => "soc-fetchpw:" + uid;
// fully random (no fixed prefix or suffix, so two passwords never look alike), with every
// character class SentinelOne requires at a random position
function newFetchPassword() {
  const U = "ABCDEFGHJKLMNPQRSTUVWXYZ", L = "abcdefghijkmnopqrstuvwxyz", D = "23456789", S = "!#%+-=?@_";
  const all = U + L + D + S, n = 16;
  const r = crypto.getRandomValues(new Uint32Array(n * 2));
  const c = [U, L, D, S].map((set, i) => set[r[i] % set.length]);
  for (let i = 4; i < n; i++) c.push(all[r[i] % all.length]);
  for (let i = n - 1; i > 0; i--) { const j = r[n + i] % (i + 1); [c[i], c[j]] = [c[j], c[i]]; }
  return c.join("");
}
function openFetch(uid) {
  const a = st.by.get(uid);
  if (!a || !canFetch(a)) return toast("This record has no file to fetch (SentinelOne threats only)", "err");
  const saved = ls.getItem(fetchPwKey(uid));
  st.modal = { kind: "fetch", uids: [uid], password: saved || newFetchPassword(), savedPw: !!saved, note: "", busy: false, err: null,
    requested: false, ready: null, fileName: "", checking: false, timer: null, tries: 0 };
  renderModal();
  checkFetch(st.modal);
}
async function checkFetch(m) {
  if (st.modal !== m || m.checking) return;
  m.checking = true; if (st.modal === m) renderModal();
  try {
    const r = await api("/api/fetch-file/status", { uid: m.uids[0] });
    m.ready = !!r.ready; m.fileName = r.file_name || "";
  } catch (e) { m.err = e.message; }
  m.checking = false;
  if (st.modal !== m) return;
  // after a request, look again every 15 s for up to 10 minutes while the dialog is open
  clearTimeout(m.timer);
  if (m.requested && !m.ready && m.tries++ < 40) m.timer = setTimeout(() => checkFetch(m), 15000);
  renderModal();
}
function renderFetchModal(m, items) {
  const w = $("modal"), a = items[0];
  if (!a) { w.innerHTML = `<div class="modal"><div class="mb">${errsHTML(["The record is no longer in the open list"])}</div><footer><button class="btn" data-act="modal-close">Close</button></footer></div>`; return; }
  const x = a.extra || {};
  let body = m.err ? errsHTML([m.err]) : "";
  body += `<div class="gd">${esc(a.title)} · host <b>${esc(a.host || "?")}</b>${x.sha1 ? ` · SHA1 <span class="mono">${esc(x.sha1)}</span>` : ""}</div>
    ${x.file_path ? `<div class="gd mono" style="word-break:break-all">${esc(x.file_path)}</div>` : ""}`;
  const state = m.checking && m.ready === null ? loadingHTML("Checking whether the file has been fetched…")
    : m.ready ? `<div class="okbox">File fetched, ready to download: <b class="mono">${esc(m.fileName)}</b></div>`
    : m.requested ? `<div class="warnbox">Fetch requested. The file arrives once the agent on the endpoint is online; this dialog checks again every 15 seconds${m.checking ? " (checking…)" : ""}.</div>`
    : `<div class="gd">Not fetched yet. <b>Fetch from endpoint</b> asks the agent on this host to send the file.</div>`;
  body += state;
  if (a.agent_online === false && !m.ready) body += `<div class="warnbox">The agent on <b>${esc(a.host || "this host")}</b> is <b>offline</b>: the file is sent only after it reconnects.</div>`;
  body += `<div class="warnbox">The file is likely <b>live malware</b>. Pyramid does not open the zip; keep it password-protected and open it only in an analysis environment.</div>
    <div class="fld"><label for="fPw">Zip password <span class="dim">(10+ characters with upper, lower, digit and special; not written to the audit log)</span>${m.savedPw ? ` <span class="dim">— the one used for the last request from this browser</span>` : ""}</label>
      <input id="fPw" class="mono" value="${esc(m.password)}" autocomplete="off" spellcheck="false" maxlength="128" data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other"></div>
    ${!m.ready ? `<div class="fld"><label for="fNote">Note <span class="dim">(optional — added to the threat and the audit log)</span></label><textarea id="fNote" maxlength="8000" placeholder="e.g. sample for sandbox analysis">${esc(m.note)}</textarea></div>` : ""}
    <div class="fld"><label for="mName">Your name <em>*</em> <span class="dim">(for the audit log)</span></label><input id="mName" maxlength="64" value="${esc(me())}" autocomplete="off" spellcheck="false"></div>`;
  w.innerHTML = `<div class="modal" role="dialog" aria-modal="true">
    <header><h3>Fetch threat file from ${esc(a.host || a.id)}</h3><p>SentinelOne: the agent on the endpoint sends the file as a password-protected zip</p></header>
    <div class="mb">${body}</div>
    <footer><button class="btn" data-act="modal-close">Close</button>
      <button class="btn" data-act="fetch-check" ${m.checking ? "disabled" : ""}>Check again</button>
      ${m.ready ? `<button class="btn" data-act="fetch-request" ${m.busy ? "disabled" : ""}>Fetch again</button>
        <button class="btn primary" data-act="fetch-download" ${m.busy ? "disabled" : ""}>${m.busy ? "Downloading…" : "Download zip"}</button>`
      : `<button class="btn primary" data-act="fetch-request" ${m.busy || m.ready === null ? "disabled" : ""}>${m.busy ? "Sending…" : m.requested ? "Fetch again" : "Fetch from endpoint"}</button>`}</footer></div>`;
  const sync = () => { m.password = $("fPw").value; if ($("fNote")) m.note = $("fNote").value; };
  $("fPw").oninput = sync; if ($("fNote")) $("fNote").oninput = sync;
}
function fetchName() {
  const name = ($("mName")?.value || "").trim();
  if (!name) { toast("Enter your name", "err"); $("mName")?.focus(); return ""; }
  ls.setItem("soc-analyst", name);
  return name;
}
async function requestFetch() {
  const m = st.modal; if (!m || m.kind !== "fetch" || m.busy) return;
  const name = fetchName(); if (!name) return;
  m.password = $("fPw")?.value ?? m.password; m.note = $("fNote")?.value ?? m.note;
  m.busy = true; m.err = null; renderModal();
  try {
    const r = await api("/api/fetch-file", { uid: m.uids[0], password: m.password, note: m.note, analyst: name });
    const res = (r.results || [])[0] || {};
    if (!res.ok) throw new Error(res.error || "SentinelOne did not accept the request");
    ls.setItem(fetchPwKey(m.uids[0]), m.password); m.savedPw = true;
    if (res.warning) toast(res.warning, "err"); else toast("Fetch requested; the password is kept in this browser for this threat", "ok");
    m.requested = true; m.ready = false; m.tries = 0; st.audit = null;
    m.busy = false; m.timer = setTimeout(() => checkFetch(m), 15000);
  } catch (e) { m.err = e.message; m.busy = false; }
  if (st.modal === m) renderModal();
}
async function downloadFetch() {
  const m = st.modal; if (!m || m.kind !== "fetch" || m.busy) return;
  const name = fetchName(); if (!name) return;
  m.busy = true; m.err = null; renderModal();
  try {
    const r = await fetch("/api/fetch-file/download", { method: "POST", cache: "no-store",
      headers: { "Content-Type": "application/json", "X-SOC": "1" }, body: JSON.stringify({ uid: m.uids[0], analyst: name }) });
    if (!r.ok) { const t = await r.text(); let j = null; try { j = JSON.parse(t); } catch { /* text */ } throw new Error((j && j.error) || t || "HTTP " + r.status); }
    const blob = await r.blob();
    const url = URL.createObjectURL(blob), link = document.createElement("a");
    link.href = url; link.download = m.fileName || "threat-file.zip"; document.body.appendChild(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    toast(`Downloaded ${m.fileName || "the zip"} (${Math.max(1, Math.round(blob.size / 1024))} KB)`, "ok"); st.audit = null;
  } catch (e) { m.err = e.message; }
  m.busy = false;
  if (st.modal === m) renderModal();
}
/* ---------- fetch threat files in bulk (one password for the batch, one zip to download) ---------- */
function openFetchMany(uids) {
  const all = uids.map((u) => st.by.get(u)).filter(Boolean);
  const ok = all.filter(canFetch);
  if (!ok.length) return toast(all.length ? "None of the selected records has a file to fetch (SentinelOne threats only)" : "No open records selected", "err");
  if (ok.length === 1 && all.length === 1) return openFetch(ok[0].uid);
  if (ok.length > 100) return toast(`Fetch at most 100 files at once (${ok.length} selected)`, "err");
  st.modal = { kind: "fetchmany", uids: ok.map((a) => a.uid), skipped: all.length - ok.length, password: newFetchPassword(), note: "",
    busy: false, err: null, rows: new Map(), checking: false, requested: false, timer: null, tries: 0 };
  renderModal();
  checkFetchMany(st.modal);
}
async function checkFetchMany(m) {
  if (st.modal !== m || m.checking) return;
  m.checking = true; renderModal();
  try {
    const r = await api("/api/fetch-file/status", { uids: m.uids });
    for (const f of r.files || []) {
      const old = m.rows.get(f.uid) || {};
      m.rows.set(f.uid, { ...old, ready: !!f.ready, name: f.file_name || "", err: f.error || (old.reqErr || "") });
    }
  } catch (e) { m.err = e.message; }
  m.checking = false;
  if (st.modal !== m) return;
  clearTimeout(m.timer);
  const waiting = m.uids.some((u) => m.rows.get(u)?.requested && !m.rows.get(u)?.ready);
  if (waiting && m.tries++ < 40) m.timer = setTimeout(() => checkFetchMany(m), 15000);
  renderModal();
}
function renderFetchManyModal(m, items) {
  const w = $("modal");
  const nReady = items.filter((a) => m.rows.get(a.uid)?.ready).length;
  const missing = items.filter((a) => !m.rows.get(a.uid)?.ready);
  const unknownPw = items.filter((a) => m.rows.get(a.uid)?.ready && !ls.getItem(fetchPwKey(a.uid)));
  const offline = missing.filter((a) => a.agent_online === false).length;
  const row = (a) => {
    const r = m.rows.get(a.uid) || {}, saved = ls.getItem(fetchPwKey(a.uid));
    const state = r.ready ? `<span class="ok">Ready</span> <span class="dim mono">${esc(r.name)}</span>`
      : r.reqErr ? `<span class="bad" title="${esc(r.reqErr)}">Request failed</span>`
      : r.err ? `<span class="bad" title="${esc(r.err)}">Error</span>`
      : r.requested ? `<span class="warn">Requested${a.agent_online === false ? " (agent offline)" : ""}</span>`
      : m.checking && r.ready === undefined ? `<span class="dim">Checking…</span>` : `<span class="dim">Not fetched</span>`;
    const pw = r.ready && saved && saved !== m.password ? `<span class="mono dim" title="Password of the earlier request from this browser">${esc(saved)}</span>`
      : r.ready && !saved ? `<span class="warn" title="Fetched outside this browser (another analyst or the SentinelOne console): its password is not known here">unknown</span>` : "";
    return `<tr><td><span class="sev s${a.sev_rank}">${SEV[a.sev_rank]}</span></td><td class="mono">${agentDot(a)}${esc(a.host || "?")}</td>
      <td title="${esc(a.title)}">${esc(trunc(a.title, 48))}</td><td title="${esc(r.name || "")}">${state}</td><td>${pw}</td></tr>`;
  };
  let body = m.err ? errsHTML([m.err]) : "";
  if (m.skipped) body += `<div class="gd">${plural(m.skipped, "selected record")} skipped: not a SentinelOne threat with a file.</div>`;
  body += `<div class="gridwrap auto fm"><table class="grid"><thead><tr><th>Severity</th><th>Host</th><th>Threat</th><th>State</th><th>Zip password</th></tr></thead>
    <tbody>${items.map(row).join("")}</tbody></table></div>`;
  if (m.requested && missing.length) body += `<div class="warnbox">Requests sent. Files arrive as each agent comes online; this dialog checks every 15 seconds${m.checking ? " (checking…)" : ""}. You can download the ready ones at any time.</div>`;
  if (unknownPw.length) body += `<div class="warnbox">${plural(unknownPw.length, "file")} ${unknownPw.length === 1 ? "was" : "were"} fetched outside this browser, so ${unknownPw.length === 1 ? "its" : "their"} zip password is not known here. Tick <b>Also re-fetch</b> to request ${unknownPw.length === 1 ? "it" : "them"} again with this batch's password.</div>
    <label class="chk"><input type="checkbox" id="fRe" ${m.refetch ? "checked" : ""}> Also re-fetch the ${plural(unknownPw.length, "file")} with an unknown password</label>`;
  if (offline) body += `<div class="warnbox">${plural(offline, "agent")} offline: those files are sent only after the endpoint reconnects.</div>`;
  body += `<div class="warnbox">The files are likely <b>live malware</b>. Pyramid does not open the zips: the download is one zip holding each threat's password-protected zip, plus MANIFEST.txt.</div>
    <div class="fld"><label for="fPw">Zip password for this batch <span class="dim">(10+ characters with upper, lower, digit and special; not written to the audit log; kept in this browser per threat)</span></label>
      <input id="fPw" class="mono" value="${esc(m.password)}" autocomplete="off" spellcheck="false" maxlength="128" data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other"></div>
    ${missing.length || unknownPw.length ? `<div class="fld"><label for="fNote">Note <span class="dim">(optional — added to each threat and the audit log)</span></label><textarea id="fNote" maxlength="8000" placeholder="e.g. samples for sandbox analysis">${esc(m.note)}</textarea></div>` : ""}
    <div class="fld"><label for="mName">Your name <em>*</em> <span class="dim">(for the audit log)</span></label><input id="mName" maxlength="64" value="${esc(me())}" autocomplete="off" spellcheck="false"></div>`;
  w.innerHTML = `<div class="modal wide" role="dialog" aria-modal="true">
    <header><h3>Fetch threat files · ${plural(items.length, "threat")}</h3><p>SentinelOne: each endpoint's agent sends its threat's file as a password-protected zip · <b>${nReady}</b> of ${items.length} ready</p></header>
    <div class="mb">${body}</div>
    <footer><button class="btn" data-act="modal-close">Close</button>
      <button class="btn" data-act="fetchm-check" ${m.checking ? "disabled" : ""}>Check again</button>
      ${(() => { const n = missing.length + (m.refetch ? unknownPw.length : 0); return n ? `<button class="btn ${nReady ? "" : "primary"}" data-act="fetchm-request" ${m.busy ? "disabled" : ""}>${m.busy === "req" ? "Sending…" : `Fetch ${n === items.length ? "all" : plural(n, "file")} from endpoints`}</button>` : ""; })()}
      <button class="btn ${nReady ? "primary" : ""}" data-act="fetchm-download" ${m.busy || !nReady ? "disabled" : ""}>${m.busy === "dl" ? "Downloading…" : `Download ${nReady || ""} as one zip`}</button></footer></div>`;
  const sync = () => { m.password = $("fPw").value; if ($("fNote")) m.note = $("fNote").value; };
  $("fPw").oninput = sync; if ($("fNote")) $("fNote").oninput = sync;
  if ($("fRe")) $("fRe").onchange = () => { sync(); m.refetch = $("fRe").checked; renderModal(); };
}
async function requestFetchMany() {
  const m = st.modal; if (!m || m.kind !== "fetchmany" || m.busy) return;
  const name = fetchName(); if (!name) return;
  m.password = $("fPw")?.value ?? m.password; m.note = $("fNote")?.value ?? m.note;
  const uids = m.uids.filter((u) => !m.rows.get(u)?.ready || (m.refetch && !ls.getItem(fetchPwKey(u))));
  if (!uids.length) return;
  m.busy = "req"; m.err = null; renderModal();
  try {
    const r = await api("/api/fetch-file", { uids, password: m.password, note: m.note, analyst: name });
    let ok = 0, warn = 0;
    for (const x of r.results || []) {
      const row = m.rows.get(x.uid) || {};
      if (x.ok) { ok++; ls.setItem(fetchPwKey(x.uid), m.password); row.requested = true; row.ready = false; row.reqErr = ""; if (x.warning) warn++; }
      else row.reqErr = x.error || "failed";
      m.rows.set(x.uid, row);
    }
    const bad = uids.length - ok;
    toast(`Fetch requested for ${plural(ok, "threat")}${bad ? `, ${bad} failed` : ""}${warn ? ` (${warn} without the note)` : ""}`, bad ? "err" : "ok");
    m.requested = ok > 0; m.tries = 0; st.audit = null;
    clearTimeout(m.timer); m.timer = setTimeout(() => checkFetchMany(m), 15000);
  } catch (e) { m.err = e.message; }
  m.busy = false;
  if (st.modal === m) renderModal();
}
async function downloadFetchMany() {
  const m = st.modal; if (!m || m.kind !== "fetchmany" || m.busy) return;
  const name = fetchName(); if (!name) return;
  const uids = m.uids.filter((u) => m.rows.get(u)?.ready);
  if (!uids.length) return;
  m.busy = "dl"; m.err = null; renderModal();
  try {
    const r = await fetch("/api/fetch-file/download-all", { method: "POST", cache: "no-store",
      headers: { "Content-Type": "application/json", "X-SOC": "1" }, body: JSON.stringify({ uids, analyst: name }) });
    if (!r.ok) { const t = await r.text(); let j = null; try { j = JSON.parse(t); } catch { /* text */ } throw new Error((j && j.error) || t || "HTTP " + r.status); }
    const fn = /filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") || "")?.[1] || "pyramid-threat-files.zip";
    const blob = await r.blob();
    const url = URL.createObjectURL(blob), link = document.createElement("a");
    link.href = url; link.download = fn; document.body.appendChild(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    toast(`Downloaded ${fn} (${plural(uids.length, "file")}, ${Math.max(1, Math.round(blob.size / 1024))} KB)`, "ok"); st.audit = null;
  } catch (e) { m.err = e.message; }
  m.busy = false;
  if (st.modal === m) renderModal();
}
async function release(uids) {
  try {
    const r = await api("/api/claim", { uids, release: true, analyst: me() });
    const ok = (r.results || []).filter((x) => x.ok).length;
    toast(`Released ${plural(ok, "record")}`, "ok"); st.audit = null; poll(true);
  } catch (e) { toast("Release failed: " + e.message, "err"); }
}
function resultsHTML(results, items) {
  return `<div class="res">${results.map((r) => {
    const a = items.find((x) => x.uid === r.uid);
    return `<div class="r"><span class="${r.ok ? (r.warning ? "wn" : "ok") : "no"}">${r.ok ? (r.warning ? "!" : "✓") : "✕"}</span><div class="t">${esc(a ? a.source_label + " · " + a.title : r.uid)}${r.error ? `<div class="e">${esc(r.error)}</div>` : ""}${r.warning ? `<div class="w">${esc(r.warning)}</div>` : ""}</div></div>`;
  }).join("")}</div>`;
}
function renderTakeModal(m, items, groups) {
  const w = $("modal"), meta = m.meta || {};
  if (m.results) {
    const ok = m.results.filter((r) => r.ok).length;
    w.innerHTML = `<div class="modal" role="dialog" aria-modal="true"><header><h3>${ok} of ${m.results.length} taken</h3><p>Every result was written to the audit log.</p></header>
      <div class="mb">${resultsHTML(m.results, items)}</div><footer><button class="btn primary" data-act="modal-close">Done</button></footer></div>`;
    return;
  }
  let body = "";
  if (m.loading) body = loadingHTML("Loading options…");
  else {
    if (m.err) body += errsHTML([m.err]);
    const others = items.filter((a) => a.owner && !isMine(a));
    if (others.length) body += `<div class="warnbox">${plural(others.length, "record")} already ${others.length === 1 ? "has" : "have"} an owner (${esc([...new Set(others.map((a) => a.owner.who))].join(", "))}). Taking ${others.length === 1 ? "it" : "them"} over replaces the owner.</div>`;
    for (const [k, list] of Object.entries(groups)) {
      const mm = meta[k] || {};
      body += `<div class="grp src-${k}"><div class="gh">${SRC[k].label}<span class="sp"></span><span class="muted">${plural(list.length, SRC[k].noun, SRC[k].nouns)}</span></div>
        <div class="gd">${esc(mm.claim_action || "")}${mm.enabled === false ? " — source is read-only, so this is recorded in the console only" : ""}</div>
        <ul>${list.slice(0, 5).map((a) => `<li>${esc(a.title)} <span class="dim">#${esc(a.id)}</span></li>`).join("")}${list.length > 5 ? `<li>…and ${list.length - 5} more</li>` : ""}</ul></div>`;
    }
    body += `<div class="fld"><label for="mName">Your name <em>*</em> <span class="dim">(remembered in this browser)</span></label><input id="mName" maxlength="64" value="${esc(me())}" autocomplete="off" spellcheck="false"></div>
      <div class="fld"><label for="mNote">Note <span class="dim">(optional — added to the record in the source system)</span></label><textarea id="mNote" maxlength="8000" placeholder="e.g. Investigating; contacted the host owner."></textarea></div>`;
  }
  w.innerHTML = `<div class="modal" role="dialog" aria-modal="true">
    <header><h3>Take ${plural(items.length, "record")}</h3><p>Marks the records as yours so the team sees who is working on them</p></header>
    <div class="mb">${body}</div>
    <footer><button class="btn" data-act="modal-close">Cancel</button>
      <button class="btn primary" data-act="modal-submit" ${m.loading || m.busy ? "disabled" : ""}>${m.busy ? "Taking…" : `Take ${plural(items.length, "record")}`}</button></footer></div>`;
  setTimeout(() => (me() ? $("mNote") : $("mName"))?.focus(), 0);
}
async function submitTake() {
  const m = st.modal; if (!m || m.busy || m.loading || m.results) return;
  const name = ($("mName")?.value || "").trim(), note = $("mNote")?.value || "";
  if (!name) return toast("Enter your name", "err"), $("mName").focus();
  ls.setItem("soc-analyst", name);
  m.busy = true; renderModal();
  try {
    const r = await api("/api/claim", { uids: m.uids, analyst: name, note });
    m.results = r.results || [];
    const ok = m.results.filter((x) => x.ok).length, bad = m.results.length - ok, warn = m.results.filter((x) => x.warning).length;
    toast(bad ? `${ok} taken, ${bad} failed` : warn ? `${plural(ok, "record")} taken, with warnings` : `${plural(ok, "record")} taken`, bad || warn ? "err" : "ok");
    for (const x of m.results) if (x.ok) st.detail.delete(x.uid);
    if (!bad && !warn) closeModal(); else renderModal();
    st.audit = null;
    await poll(true);
  } catch (e) {
    m.busy = false; toast("Take failed: " + e.message, "err"); renderModal();
  }
}
function closeModal() { clearTimeout(st.modal?.timer); st.modal = null; $("modal").hidden = true; $("modal").innerHTML = ""; }
function renderModal() {
  const m = st.modal; if (!m) return;
  const w = $("modal"); w.hidden = false;
  const items = m.uids.map((u) => st.by.get(u) || (st.openCopy?.uid === u ? st.openCopy : null)).filter(Boolean);
  const groups = {};
  for (const a of items) (groups[a.source] ||= []).push(a);
  if (m.kind === "take") return renderTakeModal(m, items, groups);
  if (m.kind === "assign") return renderAssignModal(m, items);
  if (m.kind === "status") return renderStatusModal(m, items);
  if (m.kind === "mitigate") return renderMitigateModal(m, items);
  if (m.kind === "fetch") return renderFetchModal(m, items);
  if (m.kind === "fetchmany") return renderFetchManyModal(m, items);
  const meta = m.meta || {};
  let body = "";
  if (m.results) {
    const ok = m.results.filter((r) => r.ok).length;
    body = resultsHTML(m.results, items);
    w.innerHTML = `<div class="modal" role="dialog" aria-modal="true"><header><h3>${ok} of ${m.results.length} closed</h3><p>Every result was written to the audit log.</p></header>
      <div class="mb">${body}</div><footer><button class="btn primary" data-act="modal-close">Done</button></footer></div>`;
    return;
  }
  if (m.loading) body = loadingHTML("Loading close options…");
  else {
    if (m.err) body += errsHTML([m.err]);
    for (const [k, list] of Object.entries(groups)) {
      const mm = meta[k] || {};
      body += `<div class="grp src-${k}"><div class="gh">${SRC[k].label}<span class="sp"></span><span class="muted">${plural(list.length, SRC[k].noun, SRC[k].nouns)}</span></div>
        <div class="gd">${esc(mm.action || "")}${mm.hint ? " — " + esc(mm.hint) : ""}</div>
        ${mm.enabled === false ? `<div class="errs" style="margin-top:8px">Actions are disabled for this source (actions_enabled in config)</div>` : ""}
        ${mm.error ? `<div class="errs" style="margin-top:8px">${esc(mm.error)}</div>` : ""}
        <ul>${list.slice(0, 5).map((a) => `<li>${esc(a.title)} <span class="dim">#${esc(a.id)}</span></li>`).join("")}${list.length > 5 ? `<li>…and ${list.length - 5} more</li>` : ""}</ul></div>`;
    }
    if (groups.sentinelone) {
      const vs = meta.sentinelone?.verdicts || [];
      body += `<div class="fld"><label for="mVerdict">SentinelOne analyst verdict <em>*</em></label><select id="mVerdict"><option value="">Select…</option>${vs.map((v) => `<option value="${esc(v.id)}">${esc(v.text)}</option>`).join("")}</select></div>`;
    }
    const g = guardFor(items);
    body += g
      ? `<div class="guardbox"><b>Extra confirmation required</b> — ${esc(g)}. Closes in the source systems cannot be undone from here.</div>
        <div class="fld"><label for="mNote">${st.info.close_guard.min_note ? `Justification <em>*</em> <span class="dim">(at least ${st.info.close_guard.min_note} characters — added to the records and the audit log)</span>` : `Note <span class="dim">(optional — added to the records and the audit log)</span>`}</label><textarea id="mNote" maxlength="8000" placeholder="Why these records can be closed, e.g. confirmed false positive from the backup job on SRV-FILE-02."></textarea></div>
        <div class="fld"><label for="mConfirm">Type <b>${items.length}</b> to confirm the number of records</label><input id="mConfirm" inputmode="numeric" autocomplete="off" maxlength="6"></div>`
      : `<div class="fld"><label for="mNote">Note <span class="dim">(recommended — added to the record in the source system)</span></label><textarea id="mNote" maxlength="8000" placeholder="e.g. Confirmed with the user; expected administrative activity."></textarea></div>
      <div class="warnbox">This change is applied in the source system and recorded in the audit log.</div>`;
  }
  w.innerHTML = `<div class="modal" role="dialog" aria-modal="true">
    <header><h3>Close ${plural(items.length, "record")}</h3><p>${Object.keys(groups).map((k) => SRC[k].label).join(" · ")}</p></header>
    <div class="mb">${body}</div>
    <footer><button class="btn" data-act="modal-close">Cancel</button>
      <button class="btn danger solid" data-act="modal-submit" ${m.loading || m.busy ? "disabled" : ""}>${m.busy ? "Closing…" : `Close ${plural(items.length, "record")}`}</button></footer></div>`;
  setTimeout(() => ($("mVerdict") || $("mNote"))?.focus(), 0);
}
// guardFor mirrors the server's close guard (the server enforces it): why extra confirmation is needed, or "".
function guardFor(items) {
  const g = st.info?.close_guard; if (!g) return "";
  if (g.bulk_threshold > 0 && items.length >= g.bulk_threshold) return `closing ${items.length} records at once (limit ${g.bulk_threshold})`;
  if (g.critical && items.some((a) => a.sev_rank >= 4)) return "the close includes a critical record";
  return "";
}
async function submitClose() {
  const m = st.modal; if (!m || m.busy || m.loading || m.results) return;
  if (m.kind === "take") return submitTake();
  if (m.kind === "assign") return submitAssign();
  if (m.kind === "status") return submitStatus();
  if (m.kind === "mitigate") return submitMitigate();
  if (m.kind === "fetch") return m.ready ? downloadFetch() : requestFetch();
  if (m.kind === "fetchmany") return m.uids.some((u) => m.rows.get(u)?.ready) ? downloadFetchMany() : requestFetchMany();
  const verdict = $("mVerdict")?.value || "", note = $("mNote")?.value || "";
  if ($("mVerdict") && !verdict) return toast("Select a SentinelOne analyst verdict", "err"), $("mVerdict").focus();
  const confirm = ($("mConfirm")?.value || "").trim();
  if ($("mConfirm")) {
    const min = st.info.close_guard.min_note;
    if (min && [...note.trim()].length < min) return toast(`Write a justification of at least ${min} characters`, "err"), $("mNote").focus();
    if (confirm !== String(m.uids.length)) return toast(`Type ${m.uids.length} to confirm`, "err"), $("mConfirm").focus();
  }
  m.busy = true;
  const btn = document.querySelector("[data-act=modal-submit]");
  if (btn) { btn.disabled = true; btn.textContent = "Closing…"; }
  try {
    const r = await api("/api/close", { uids: m.uids, verdict, note, analyst: me(), confirm });
    m.results = r.results || [];
    const ok = m.results.filter((x) => x.ok).length, bad = m.results.length - ok;
    toast(bad ? `${ok} closed, ${bad} failed` : `${plural(ok, "record")} closed`, bad ? "err" : "ok");
    for (const x of m.results) if (x.ok) { st.sel.delete(x.uid); st.detail.delete(x.uid); }
    if (!bad) closeModal(); else renderModal();
    st.audit = null; st.res = null;
    await poll(true);
  } catch (e) {
    m.busy = false; toast("Close failed: " + e.message, "err"); renderModal();
  }
}

/* ---------- helpers ---------- */
function toast(msg, kind) {
  const t = document.createElement("div");
  t.className = "toast " + (kind || ""); t.textContent = msg;
  $("toasts").appendChild(t);
  setTimeout(() => t.remove(), 5000);
}
function exportCSV() {
  const rows = sorted(filtered());
  const cols = ["last_seen", "first_seen", "severity", "source_label", "id", "title", "category", "host", "ip", "src_ip", "dst_ip", "user", "score", "status", "count", "link"];
  const cell = (v) => { v = String(v ?? ""); if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; };
  const txt = [cols.join(","), ...rows.map((a) => cols.map((c) => cell(a[c])).join(","))].join("\r\n");
  const u = URL.createObjectURL(new Blob(["﻿" + txt], { type: "text/csv;charset=utf-8" }));
  const l = document.createElement("a");
  l.href = u; l.download = `soc-alerts-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}.csv`; l.click();
  setTimeout(() => URL.revokeObjectURL(u), 2000);
  toast(`Exported ${plural(rows.length, "record")}`, "ok");
}
async function refreshNow(key) {
  try { await api("/api/refresh" + (key ? "?source=" + encodeURIComponent(key) : ""), {}); toast(key ? `Polling ${SRC[key]?.label || key}…` : "Polling all sources…"); }
  catch (e) { toast(e.message, "err"); }
  setTimeout(() => poll(), 1500);
}
async function setIntervalSec(sec) {
  try { const r = await api("/api/interval", { seconds: sec }); st.interval = r.interval; toast(`Polling interval: ${sec < 60 ? sec + " s" : sec / 60 + " min"}`, "ok"); poll(true); if (st.page === "settings") renderSettings(); }
  catch (err) { toast(err.message, "err"); }
}
function syncInterval() {
  const sel = $("interval");
  if (!sel.options.length) sel.innerHTML = INTERVALS.map((s) => `<option value="${s}">every ${s < 60 ? s + " s" : s / 60 + " min"}</option>`).join("");
  if (document.activeElement !== sel && String(st.interval) !== sel.value) {
    if (!INTERVALS.includes(st.interval)) sel.insertAdjacentHTML("beforeend", `<option value="${st.interval}">every ${st.interval} s</option>`);
    sel.value = String(st.interval);
  }
}
function tickCountdown() {
  const polls = st.sources.map((s) => ts(s.last_poll)).filter((x) => !isNaN(x));
  if (!polls.length) { $("cd").textContent = "…"; return; }
  const last = Math.max(...polls), iv = st.interval * 1000;
  const left = Math.max(0, last + iv - Date.now());
  $("cd").textContent = left < 1000 ? "now" : Math.ceil(left / 1000) + " s";
  $("prog").style.width = Math.min(100, 100 * (1 - left / iv)) + "%";
}
function moveOpen(dir) {
  const v = st.rows; if (!v.length) return;
  let i = v.findIndex((a) => a.uid === st.open);
  i = i < 0 ? 0 : Math.max(0, Math.min(v.length - 1, i + dir));
  const pg = Math.floor(i / st.ps); if (pg !== st.pg) st.pg = pg;
  openDetail(v[i].uid, st.tab);
  document.querySelector(`tr[data-uid="${CSS.escape(v[i].uid)}"]`)?.scrollIntoView({ block: "nearest" });
}
function resetFilters() { st.f = { src: new Set(), sev: new Set(), status: new Set(), cat: new Set(), site: new Set(), mit: new Set(), range: 0, q: "", ent: null, cs: null }; st.pg = 0; $("q").value = ""; }

const PAGES = { dashboard: "Dashboard", reports: "Reports", alerts: "Alerts", entities: "Entities", sources: "Sources", audit: "Audit log", settings: "Settings" };
function go(p) { if (location.hash !== "#" + p) location.hash = p; else route(); }
function route() {
  const p = location.hash.slice(1);
  st.page = PAGES[p] ? p : "alerts";
  for (const k of Object.keys(PAGES)) $("page-" + k).hidden = k !== st.page;
  document.querySelectorAll(".rail a").forEach((a) => a.classList.toggle("on", a.dataset.page === st.page));
  $("crumb").textContent = PAGES[st.page];
  closePop();
  if (st.page === "audit") { renderAudit(); loadAudit(); }
  if (st.page === "settings") renderSettings();
  if (st.page === "reports") loadReport();
  if (st.page === "sources") api("/api/info").then((i) => { st.info = i; renderNotify(); }).catch(() => {});
  renderAll();
}

/* ---------- events ---------- */
document.addEventListener("click", (e) => {
  const t = e.target;
  if (st.pop && !t.closest("#pop") && !t.closest("[data-act=facet],[data-act=cols],[data-act=acols]")) closePop();
  if (t.closest("a[href]")) return;
  const el = t.closest("[data-act]");
  const act = el?.dataset.act, v = el?.dataset.v;
  const f = st.f;
  switch (act) {
    case "view": st.view = v; st.pg = 0; return renderAlertsPage();
    case "rep-days": st.repDays = +v; ls.setItem("soc-rep-days", v); return loadReport();
    case "rep-print": return window.print();
    case "facet": return openPop(v, el);
    case "cols": return openPop("cols", el);
    case "acols": return openPop("acols", el);
    case "acol": st.acols.has(v) ? st.acols.delete(v) : st.acols.add(v); ls.setItem("soc-acols", JSON.stringify([...st.acols])); renderAudit(); return renderPop();
    case "acols-reset": st.acols = auditColsDef(); ls.removeItem("soc-acols"); renderAudit(); return renderPop();
    case "facet-opt": {
      const k = st.pop.kind, val = k === "sev" ? +v : v;
      f[k].has(val) ? f[k].delete(val) : f[k].add(val); st.pg = 0;
      renderAlertsPage(); return renderPop();
    }
    case "facet-clear": if (st.pop.kind !== "range") f[st.pop.kind].clear(); st.pg = 0; renderAlertsPage(); return renderPop();
    case "set-range": f.range = +v; st.pg = 0; closePop(); return renderAlertsPage();
    case "pop-close": return closePop();
    case "col": st.cols.has(v) ? st.cols.delete(v) : st.cols.add(v); ls.setItem("soc-cols", JSON.stringify([...st.cols])); renderGrid(); return renderPop();
    case "cols-reset": st.cols = new Set(COLS.filter((c) => c[2]).map((c) => c[0])); ls.removeItem("soc-cols"); renderGrid(); return renderPop();
    case "sev-only": { const i = +v; f.sev = f.sev.size === 1 && f.sev.has(i) ? new Set() : new Set([i]); st.pg = 0; return renderAlertsPage(); }
    case "goto-src": resetFilters(); f.src = new Set([v]); go("alerts"); return renderAll();
    case "ent": f.ent = null; st.pg = 0; return renderAlertsPage();
    case "ent-take": e.stopPropagation(); return openAssign(entUids(v), "me");
    case "ent-close": e.stopPropagation(); return openClose(entUids(v));
    case "ent-open": resetFilters(); f.ent = v; st.view = "all"; return go("alerts");
    case "q-clear": f.q = ""; $("q").value = ""; return renderAlertsPage();
    case "clear-all": resetFilters(); st.view = "all"; return renderAlertsPage();
    case "pg": st.pg += +v; $("gridwrap").scrollTop = 0; return renderGrid();
    case "chk": {
      const uid = t.closest("tr").dataset.uid;
      for (const u of grpUids(uid)) t.checked ? st.sel.add(u) : st.sel.delete(u);
      t.closest("tr").classList.toggle("chk", t.checked); return renderChips();
    }
    case "chk-all": {
      const vis = st.rows.slice(st.pg * st.ps, st.pg * st.ps + st.ps).flatMap((a) => grpUids(a.uid));
      if (t.checked) vis.forEach((u) => st.sel.add(u)); else vis.forEach((u) => st.sel.delete(u));
      return renderGrid();
    }
    case "grp-toggle": e.stopPropagation(); st.exp.has(v) ? st.exp.delete(v) : st.exp.add(v); return renderGrid();
    case "grp-mode": st.group = !st.group; ls.setItem("soc-group", st.group ? "1" : "0"); st.pg = 0; return renderGrid();
    case "note-add": return submitNote();
    case "clear-sel": st.sel.clear(); return renderGrid();
    case "close-sel": return openClose([...st.sel]);
    case "close-one": e.stopPropagation(); return openClose([t.closest("tr").dataset.uid]);
    case "close-open": return openClose([st.open]);
    case "take-open": return openAssign([st.open], "me");
    case "assign-open": return openAssign([st.open]);
    case "status-open": return openStatus([st.open]);
    case "mitigate-open": return openMitigate([st.open]);
    case "fetch-open": return openFetch(st.open);
    case "fetch-check": if (st.modal?.kind === "fetch") checkFetch(st.modal); return;
    case "fetch-request": return requestFetch();
    case "fetch-download": return downloadFetch();
    case "fetch-sel": return openFetchMany([...st.sel]);
    case "fetchm-check": if (st.modal?.kind === "fetchmany") checkFetchMany(st.modal); return;
    case "fetchm-request": return requestFetchMany();
    case "fetchm-download": return downloadFetchMany();
    case "mitigate-sel": return openMitigate([...st.sel]);
    case "mitigate-pick": if (st.modal?.kind === "mitigate") { const mm = st.modal; mm.note = $("mNote")?.value ?? mm.note; mm.confirm = $("mConfirm")?.value ?? mm.confirm; mm.pick = v; renderModal(); } return;
    case "status-sel": return openStatus([...st.sel]);
    case "status-pick": if (st.modal?.kind === "status") { st.modal.pick = v; renderModal(); } return;
    case "assign-sel": return openAssign([...st.sel]);
    case "assign-pick": if (st.modal?.kind === "assign") { st.modal.pick = v; renderModal(); } return;
    case "take-sel": return openAssign([...st.sel], "me");
    case "release-open": return release([st.open]);
    case "set-nsev": ls.setItem("soc-nsev", v); return renderSettings();
    case "toggle-notify": return toggleNotify();
    case "toggle-sound": ls.setItem("soc-sound", ls.getItem("soc-sound") === "1" ? "0" : "1"); if (ls.getItem("soc-sound") === "1") beep(); return renderSettings();
    case "test-notify": return testNotify();
    case "dash-go": return dashGo(v);
    case "dash-none": return;
    case "dash-src": resetFilters(); st.view = "all"; f.src = new Set([v]); return go("alerts");
    case "dash-srcsev": { const k = el.closest("[data-act=dash-src]").dataset.v; resetFilters(); st.view = "all"; st.f.src = new Set([k]); st.f.sev = new Set([+v]); return go("alerts"); }
    case "dash-q": resetFilters(); st.view = "all"; st.f.q = v; $("q").value = v; return go("alerts");
    case "open": return openDetail(v);
    case "detail-close": return closeDetail();
    case "tab": st.tab = v; st.dq = ""; renderDetailHead(); return renderDetailBody();
    case "hide-empty": st.hideEmpty = t.checked; return renderSections();
    case "reload-events": return loadEvents(st.open, true);
    case "copy-json": {
      const d = st.detail.get(st.open)?.data || st.openCopy;
      navigator.clipboard.writeText(JSON.stringify(d, null, 2)).then(() => toast("JSON copied to clipboard", "ok"));
      return;
    }
    case "modal-close": return closeModal();
    case "modal-submit": return submitClose();
    case "refresh": return refreshNow();
    case "poll-src": return refreshNow(v);
    case "hook-test": return hookTest(v);
    case "csv": return exportCSV();
    case "audit-reload": return loadAudit();
    case "audit-csv": return exportAuditCSV();
    case "audit-fclear": st.af = { action: "", analyst: "", source: "", ok: "", range: 0 }; st.apg = 0; return renderAudit();
    case "apg": st.apg += +v; renderAudit(); { const g = $("arows").closest(".gridwrap"); if (g) g.scrollTop = 0; } return;
    case "set-density": setPref("density", v); renderSettings(); return renderAll();
    case "set-fs": setPref("fs", v); return renderSettings();
    case "set-time": st.timeFmt = v; ls.setItem("soc-time", v); renderSettings(); return renderAll();
    case "toggle-cb": setPref("cb", document.documentElement.dataset.cb === "1" ? "0" : "1"); return renderSettings();
    case "set-interval": return setIntervalSec(+v);
  }
  const th = t.closest("thead th[data-sort]");
  if (th) {
    const k = th.dataset.sort;
    st.sort = st.sort.k === k ? { k, d: -st.sort.d } : { k, d: ["title", "host", "user", "source", "status", "category", "id", "score", "_owner", "_due"].includes(k) ? 1 : -1 };
    return renderGrid();
  }
  const tr = t.closest("tbody#rows tr");
  if (tr && !t.closest("td.cb")) return st.open === tr.dataset.uid ? closeDetail() : openDetail(tr.dataset.uid);
  if (t === $("modal")) return closeModal();
});

let qT;
document.addEventListener("input", (e) => {
  if (e.target.id === "nText") st.noteDraft = e.target.value;
  const id = e.target.id;
  if (id === "q") { clearTimeout(qT); qT = setTimeout(() => { st.f.q = e.target.value; st.pg = 0; renderAlertsPage(); }, 120); }
  if (id === "dq") { clearTimeout(qT); qT = setTimeout(() => { st.dq = e.target.value; renderSections(); }, 150); }
  if (id === "eq") { st.eq = e.target.value; renderEntities(); }
  if (id === "aq") { st.aq = e.target.value; st.apg = 0; renderAudit(); }
  if (id === "sName") { ls.setItem("soc-analyst", e.target.value.trim()); }
});
document.addEventListener("change", (e) => {
  if (e.target.dataset?.af) { const k = e.target.dataset.af; st.af[k] = k === "range" ? +e.target.value : e.target.value; st.apg = 0; renderAudit(); }
  if (e.target.id === "aps") { st.aps = +e.target.value; st.apg = 0; ls.setItem("soc-aps", st.aps); renderAudit(); }
  if (e.target.id === "ps") { st.ps = +e.target.value; st.pg = 0; ls.setItem("soc-ps", st.ps); renderGrid(); }
  if (e.target.id === "interval") setIntervalSec(+e.target.value);
});
document.addEventListener("keydown", (e) => {
  const tag = document.activeElement?.tagName;
  const typing = /^(INPUT|SELECT|TEXTAREA)$/.test(tag);
  if (e.key === "Escape") {
    if (st.pop) return closePop();
    if (st.modal && !st.modal.busy) return closeModal();
    if (typing) return document.activeElement.blur();
    if (st.open) return closeDetail();
    return;
  }
  if (st.modal) { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) submitClose(); return; }
  if (e.target.id === "nText" && e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); return submitNote(); }
  if (typing || e.altKey || e.ctrlKey || e.metaKey) return;
  const k = e.key.toLowerCase();
  if (e.key === "/") { e.preventDefault(); if (st.page !== "alerts") go("alerts"); $("q").focus(); }
  else if (k === "r") refreshNow();
  else if (st.page !== "alerts") return;
  else if (k === "j") moveOpen(1);
  else if (k === "k") moveOpen(-1);
  else if (k === "x" && st.open) { st.sel.has(st.open) ? st.sel.delete(st.open) : st.sel.add(st.open); renderGrid(); }
  else if (k === "c" && (st.sel.size || st.open)) openClose(st.sel.size ? [...st.sel] : [st.open]);
  else if (k === "a" && (st.sel.size || st.open)) openAssign(st.sel.size ? [...st.sel] : [st.open], "me");
  else if (k === "o" && st.open) openInSource(st.open);
});
document.addEventListener("visibilitychange", () => { if (!document.hidden) { st.unseen = 0; setTitle(); } });
/* tooltip for chart marks ([data-tip]) */
const tip = $("tip");
document.addEventListener("mouseover", (e) => {
  const el = e.target.closest?.("[data-tip]");
  if (!el) { tip.hidden = true; return; }
  tip.textContent = el.dataset.tip; tip.hidden = false;
});
document.addEventListener("mousemove", (e) => {
  if (tip.hidden) return;
  const w = tip.offsetWidth, h = tip.offsetHeight;
  tip.style.left = Math.min(innerWidth - w - 8, e.clientX + 14) + "px";
  tip.style.top = (e.clientY + h + 18 > innerHeight ? e.clientY - h - 10 : e.clientY + 16) + "px";
});
addEventListener("hashchange", route);
addEventListener("resize", () => { if (st.pop) renderPop(); });

api("/api/info").then((i) => { st.info = i; renderChrome(); }).catch(() => {});
api("/api/meta").then((m) => { st.meta = m.sources; if (st.open && st.tab === "notes") renderDetailBody(); }).catch(() => {});
syncInterval();
route();
poll(true);
setInterval(poll, POLL_MS);
setInterval(tickCountdown, 250);
