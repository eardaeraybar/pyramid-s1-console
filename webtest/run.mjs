// Browser tests for the Pyramid UI. No dependencies: Node 22+ (built-in WebSocket) and Chrome.
//
//   node webtest/run.mjs            build, start a demo console on a spare port, run every test
//   CHROME=/path/to/chrome node webtest/run.mjs
//   HEADFUL=1 node webtest/run.mjs  watch it run
//
// Exit code 0 = all passed. Failure screenshots go to webtest/out/.
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "webtest", "out");
const PORT = 18000 + Math.floor(Math.random() * 1000);
const BASE = `http://127.0.0.1:${PORT}/`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const work = mkdtempSync(join(tmpdir(), "soc-webtest-"));
const procs = [];

function chromePath() {
  if (process.env.CHROME) return process.env.CHROME;
  const c = {
    darwin: ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium"],
    win32: [join(process.env.PROGRAMFILES || "C:\\Program Files", "Google\\Chrome\\Application\\chrome.exe"),
      join(process.env["PROGRAMFILES(X86)"] || "C:\\Program Files (x86)", "Google\\Chrome\\Application\\chrome.exe"),
      join(process.env.LOCALAPPDATA || "", "Google\\Chrome\\Application\\chrome.exe")],
    linux: ["/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"],
  }[process.platform] || [];
  const p = c.find((x) => existsSync(x));
  if (!p) throw new Error("Chrome not found: set CHROME=/path/to/chrome");
  return p;
}

/* ---------- minimal CDP client ---------- */
class CDP {
  constructor(ws) { this.ws = ws; this.id = 0; this.wait = new Map(); this.errors = []; this.on = new Map();
    ws.onmessage = (m) => {
      const d = JSON.parse(m.data);
      if (d.id && this.wait.has(d.id)) { const { res, rej } = this.wait.get(d.id); this.wait.delete(d.id); d.error ? rej(new Error(d.error.message)) : res(d.result); return; }
      if (d.method === "Runtime.exceptionThrown") this.errors.push(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text);
      if (d.method === "Runtime.consoleAPICalled" && d.params.type === "error") this.errors.push("console.error: " + d.params.args.map((a) => a.value ?? a.description).join(" "));
      if (d.method === "Log.entryAdded" && d.params.entry.level === "error" && !/favicon|demo\.invalid/.test(d.params.entry.url || "")) this.errors.push("log: " + d.params.entry.text);
    };
  }
  static async connect(url) { const ws = new WebSocket(url); await new Promise((r, j) => { ws.onopen = r; ws.onerror = () => j(new Error("CDP connect failed")); }); return new CDP(ws); }
  send(method, params = {}) { const id = ++this.id; this.ws.send(JSON.stringify({ id, method, params })); return new Promise((res, rej) => this.wait.set(id, { res, rej })); }
  async eval(expr) {
    const r = await this.send("Runtime.evaluate", { expression: `(async () => { ${expr} })()`, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error("page: " + (r.exceptionDetails.exception?.description || r.exceptionDetails.text));
    return r.result.value;
  }
  async until(expr, what, ms = 8000) {
    const end = Date.now() + ms;
    for (;;) { if (await this.eval(`return !!(${expr})`)) return; if (Date.now() > end) throw new Error("timed out waiting for " + what); await sleep(100); }
  }
  async key(k) { for (const type of ["keyDown", "keyUp"]) await this.send("Input.dispatchKeyEvent", { type, key: k, text: type === "keyDown" ? k : undefined, code: "Key" + k.toUpperCase() }); }
  async open(hash) { await this.send("Page.navigate", { url: BASE + "?r=" + Date.now() + "#" + hash }); await this.until(`typeof st !== "undefined" && st.alerts && st.alerts.length > 0 && document.readyState === "complete"`, "the console to load", 15000); }
}

/* ---------- start the console and Chrome ---------- */
async function startConsole() {
  const bin = join(work, process.platform === "win32" ? "pyramid.exe" : "pyramid");
  execFileSync("go", ["build", "-o", bin, "."], { cwd: root, stdio: "inherit" });
  // own config: never the user's real one, and a justification minimum so the close guard test can check it
  const cfg = join(work, "config.json");
  writeFileSync(cfg, JSON.stringify({ close_guard: { min_note: 10 } }));
  const p = spawn(bin, ["-demo", "-config", cfg, "-port", String(PORT), "-open=false"], { cwd: work, stdio: ["ignore", "ignore", "pipe"] });
  procs.push(p);
  let err = ""; p.stderr.on("data", (d) => (err += d));
  for (let i = 0; i < 100; i++) { try { if ((await fetch(BASE + "api/info")).ok) return; } catch {} await sleep(150); }
  throw new Error("console did not start:\n" + err);
}
async function startChrome() {
  const prof = join(work, "chrome");
  const p = spawn(chromePath(), [process.env.HEADFUL ? "" : "--headless=new", "--remote-debugging-port=0", `--user-data-dir=${prof}`, "--no-first-run",
    "--no-default-browser-check", "--disable-extensions", "--window-size=1600,1000", "about:blank"].filter(Boolean), { stdio: "ignore" });
  procs.push(p);
  const f = join(prof, "DevToolsActivePort");
  for (let i = 0; i < 100 && !existsSync(f); i++) await sleep(100);
  const port = readFileSync(f, "utf8").split("\n")[0];
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const page = targets.find((t) => t.type === "page");
  const cdp = await CDP.connect(page.webSocketDebuggerUrl);
  await cdp.send("Runtime.enable"); await cdp.send("Log.enable"); await cdp.send("Page.enable");
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1600, height: 1000, deviceScaleFactor: 1, mobile: false });
  return cdp;
}

/* ---------- tests ---------- */
const tests = [];
const test = (name, fn) => tests.push({ name, fn });
const ok = (v, msg) => { if (!v) throw new Error(msg); };

test("tab title follows the page and keeps the unseen count", async (c) => {
  await c.open("alerts");
  for (const [k, l] of Object.entries({ dashboard: "Dashboard", reports: "Reports", entities: "Entities", sources: "Sources", audit: "Audit log", settings: "Settings", alerts: "Alerts" })) {
    await c.eval(`go("${k}")`);
    await c.until(`document.title === "${l} - Pyramid"`, `the ${k} title`);
  }
  const t = await c.eval(`st.unseen = 3; renderAll(); const a = document.title; document.dispatchEvent(new Event("visibilitychange")); return [a, document.title]`);
  if (t[0] !== "(3) Alerts - Pyramid" || t[1] !== "Alerts - Pyramid") throw new Error("titles: " + t.join(" | "));
});

test("console loads without script errors", async (c) => {
  await c.open("alerts");
  const r = await c.eval(`return { rows: document.querySelectorAll("#rows tr").length, nav: document.querySelectorAll(".rail a[data-page]").length }`);
  ok(r.rows > 0, "no rows in the alerts grid");
  ok(r.nav === 7, `expected 7 navigation items, got ${r.nav}`);
});

test("every page renders without NaN/undefined", async (c) => {
  for (const p of ["dashboard", "reports", "alerts", "entities", "sources", "audit", "settings"]) {
    await c.eval(`go(${JSON.stringify(p)})`);
    await sleep(["reports", "dashboard"].includes(p) ? 900 : 300);
    const bad = await c.eval(`const t = document.getElementById("page-${p}").innerText; return (t.match(/\\bNaN\\b|\\bundefined\\b|\\[object Object\\]/) || [""])[0]`);
    ok(!bad, `page ${p} shows "${bad}"`);
    ok(await c.eval(`return !document.getElementById("page-${p}").hidden`), `page ${p} is hidden after go()`);
  }
});

test("Calm is the only theme, also for a browser that saved an earlier one", async (c) => {
  await c.eval(`localStorage.setItem("soc-theme", "paper")`);
  await c.open("settings");
  const r = await c.eval(`return { theme: document.documentElement.dataset.theme, bg: getComputedStyle(document.body).backgroundColor, saved: localStorage.getItem("soc-theme"), text: document.getElementById("settings").innerText }`);
  ok(r.theme === "calm" && r.bg === "rgb(37, 39, 41)", "not Calm: " + JSON.stringify([r.theme, r.bg]));
  ok(r.saved === null, "old theme choice not cleared"); ok(!/theme/i.test(r.text), "settings still mentions themes");
});

test("audit log: same pager as alerts — range, rows per page, page x of y, prev/next", async (c) => {
  await c.open("audit");
  await c.eval(`ls.removeItem("soc-aps"); st.aps = 50; st.audit = { file: "", records: Array.from({ length: 237 }, (_, i) => ({ time: new Date(Date.now() - i * 6e4).toISOString(), ok: true, action: "close", source: "sentinelone", id: String(i), title: "rec" + i, client: "127.0.0.1" })) }; st.apg = 0; renderAudit()`);
  const txt = () => c.eval(`return document.getElementById("apager").innerText.replace(/\\s+/g, " ")`);
  const rows = () => c.eval(`return document.querySelectorAll("#arows tr").length`);
  ok(await rows() === 50, "page 1 should have 50 rows");
  let t = await txt();
  ok(t.includes("1–50 of 237") && t.includes("Rows per page") && t.includes("Page 1 of 5"), `pager text: ${t}`);
  ok(await c.eval(`return document.querySelectorAll("#apager select#aps, #apager [data-act=apg]").length`) === 3, "select + 2 arrows");
  for (let i = 0; i < 4; i++) await c.eval(`document.querySelector('#apager [data-act=apg][data-v="1"]').click()`);
  ok(await rows() === 37 && (await txt()).includes("Page 5 of 5"), "last page: 37 rows, page 5 of 5");
  ok(await c.eval(`return document.querySelector('#apager [data-v="1"]').disabled`), "next disabled on last page");
  await c.eval(`const s = document.getElementById("aps"); s.value = "100"; s.dispatchEvent(new Event("change", { bubbles: true }))`);
  t = await txt();
  ok(await rows() === 100 && t.includes("Page 1 of 3"), `100 per page: ${t}`);
  await c.eval(`const q = document.getElementById("aq"); q.value = "rec1"; q.dispatchEvent(new Event("input", { bubbles: true }))`);
  ok((await txt()).includes("(filtered from 237)") && await c.eval(`return st.apg`) === 0, "filter: page 1 and 'filtered from'");
  await c.eval(`ls.removeItem("soc-aps")`);
});

test("audit log: action / analyst / source / result / time filters and CSV export", async (c) => {
  await c.open("audit");
  await c.eval(`st.af = { action: "", analyst: "", source: "", ok: "", range: 0 }; st.aq = ""; document.getElementById("aq").value = ""; st.apg = 0;
    const H = 3600e3, now = Date.now();
    st.audit = { file: "", records: [
      { time: new Date(now - 0.5 * H).toISOString(), ok: true, action: "close", analyst: "ayse", source: "sentinelone", id: "1", title: "a", client: "x" },
      { time: new Date(now - 2 * H).toISOString(), ok: false, action: "close", analyst: "mehmet", source: "s1", id: "2", title: "=cmd()", error: "boom", client: "x" },
      { time: new Date(now - 30 * H).toISOString(), ok: true, action: "take", analyst: "ayse", source: "sentinelone", id: "3", title: "c", client: "x" },
      { time: new Date(now - 200 * H).toISOString(), ok: true, action: "mitigate", analyst: "mehmet", source: "s1", id: "4", title: "d", mitigation: "kill", client: "x" } ] };
    renderAudit()`);
  const rows = () => c.eval(`return document.querySelectorAll("#arows tr").length`);
  const pick = (k, v) => c.eval(`const s = document.querySelector('#afilters [data-af="${k}"]'); s.value = ${JSON.stringify(v)}; s.dispatchEvent(new Event("change", { bubbles: true }))`);
  ok(await c.eval(`return document.querySelectorAll("#afilters select").length`) === 5, "5 filter selects");
  ok(await c.eval(`return [...document.querySelector('[data-af="action"]').options].map((o) => o.value).join()`) === ",close,mitigate,take", "action options from data");
  await pick("action", "close"); ok(await rows() === 2, "action=close → 2");
  await pick("ok", "false"); ok(await rows() === 1, "close + failed → 1");
  ok(await c.eval(`return !!document.querySelector("[data-act=audit-fclear]")`), "clear button shown");
  await c.eval(`document.querySelector("[data-act=audit-fclear]").click()`); ok(await rows() === 4, "clear → 4");
  await pick("analyst", "ayse"); ok(await rows() === 2, "analyst=ayse → 2");
  await pick("analyst", ""); await pick("source", "s1"); ok(await rows() === 2, "source=s1 → 2");
  await pick("source", ""); await pick("range", "24"); ok(await rows() === 2, "last 24 h → 2");
  await pick("range", "168"); ok(await rows() === 3, "last 7 d → 3");
  // CSV: capture the blob instead of downloading
  await c.eval(`document.querySelector("[data-act=audit-fclear]").click(); const s = document.querySelector('[data-af="source"]'); s.value = "s1"; s.dispatchEvent(new Event("change", { bubbles: true }));
    window.__csv = null; const orig = URL.createObjectURL; URL.createObjectURL = (b) => { window.__csvBlob = b; return orig(b); };
    HTMLAnchorElement.prototype.__click = HTMLAnchorElement.prototype.click; HTMLAnchorElement.prototype.click = function () { window.__csvName = this.download; };
    document.querySelector("[data-act=audit-csv]").click(); URL.createObjectURL = orig; HTMLAnchorElement.prototype.click = HTMLAnchorElement.prototype.__click`);
  const out = await c.eval(`return { name: window.__csvName, text: await window.__csvBlob.text() }`);
  const lines = out.text.replace(/^\ufeff/, "").split("\r\n");
  ok(/^soc-audit-.*\.csv$/.test(out.name), "csv file name " + out.name);
  ok(lines.length === 3 && lines[0].startsWith("time,ok,action,analyst,source"), "header + 2 filtered rows: " + lines.length);
  ok(out.text.includes(`"'=cmd()"`) && out.text.includes('"failed"') && out.text.includes('"kill"'), "formula escaped, result and mitigation present");
  await c.eval(`document.querySelector("[data-act=audit-fclear]").click()`);
});

test("audit log: Columns chooser hides/shows columns, remembers them, resets to default", async (c) => {
  await c.open("audit");
  await c.eval(`ls.removeItem("soc-acols"); st.acols = auditColsDef(); st.af = { action: "", analyst: "", source: "", ok: "", range: 0 };
    st.audit = { file: "", records: [{ time: new Date().toISOString(), ok: true, action: "mitigate", analyst: "a", source: "s1", id: "9", title: "t", host: "PC-01", mitigation: "kill", client: "x" }] }; renderAudit()`);
  const heads = () => c.eval(`return [...document.querySelectorAll("#ahead th")].map((t) => t.textContent).join("|")`);
  const cells = () => c.eval(`return document.querySelector("#arows tr").children.length`);
  ok((await heads()) === "Time|Result|Action|Analyst|Source|Record|Reason / verdict|Note|Client", "default headers: " + await heads());
  await c.eval(`document.querySelector("[data-act=acols]").click()`);
  ok(await c.eval(`return !document.getElementById("pop").hidden && document.querySelectorAll("#pop [data-act=acol]").length === 11`), "popover with 11 options (Record fixed)");
  await c.eval(`document.querySelector('#pop [data-act=acol][data-v="client"]').click(); document.querySelector('#pop [data-act=acol][data-v="host"]').click(); document.querySelector('#pop [data-act=acol][data-v="mitigation"]').click()`);
  const h = await heads();
  ok(!h.includes("Client") && h.includes("Host") && h.includes("Mitigation") && (await cells()) === 10, "toggled: " + h);
  ok(await c.eval(`return document.getElementById("arows").innerText.includes("PC-01") && document.getElementById("arows").innerText.includes("kill")`), "host and mitigation values shown");
  ok(await c.eval(`return JSON.parse(ls.getItem("soc-acols")).includes("host") && loadAuditCols().has("mitigation") && !loadAuditCols().has("client")`), "saved in the browser");
  await c.eval(`document.querySelector("#pop [data-act=acols-reset]").click()`);
  ok((await heads()) === "Time|Result|Action|Analyst|Source|Record|Reason / verdict|Note|Client" && !(await c.eval(`return ls.getItem("soc-acols")`)), "reset to default");
  await c.eval(`document.querySelector("#aq").click()`);
  ok(await c.eval(`return document.getElementById("pop").hidden`), "click outside closes the popover");
});

test("detail tabs: Overview, Storyline, Timeline, Analysis first; sections land in their own tab", async (c) => {
  await c.open("alerts");
  const uid = await c.eval(`return st.alerts.find((a) => a.source === "sentinelone").uid`);
  await c.eval(`openDetail(${JSON.stringify(uid)}, "overview")`);
  await c.until(`st.detail.get(${JSON.stringify(uid)})?.data`, "S1 details");
  const tabs = () => c.eval(`return [...document.querySelectorAll("#dhead .tabs button")].map((b) => b.childNodes[0].textContent).join("|")`);
  ok((await tabs()) === "Overview|Storyline|Timeline|Analysis|Notes|Related|All fields|Raw JSON", "S1 tabs: " + await tabs());
  // the threat timeline has its own tab and is deliberately not previewed on the overview
  const ov = await c.eval(`return document.getElementById("dbody").innerText`);
  ok(ov.includes("MITRE ATT&CK"), "overview previews MITRE"); ok(!ov.includes("Threat timeline"), "overview leaves the threat timeline to its tab");
  const body = () => c.eval(`return document.getElementById("dbody").innerText`);
  await c.eval(`document.querySelector('#dhead [data-act=tab][data-v="timeline"]').click()`);
  let b = await body(); ok(b.includes("Threat timeline") && !b.includes("Storyline events"), "timeline tab");
  await c.eval(`document.querySelector('#dhead [data-act=tab][data-v="analysis"]').click()`);
  b = await body(); ok(b.includes("MITRE ATT&CK") && b.includes("Indicators") && !b.includes("Threat timeline"), "analysis tab");
  await c.eval(`document.querySelector('#dhead [data-act=tab][data-v="events"]').click()`);
  await c.until(`document.getElementById("dbody").innerText.includes("Storyline events (Data Lake)")`, "storyline table");
  b = await body(); ok(!b.includes("Threat timeline") && !b.includes("MITRE"), "storyline tab has only storyline");
  ok(/Storyline\s*5/.test(await c.eval(`return document.querySelector('#dhead [data-v="events"]').textContent`)), "storyline badge counts rows");
  await c.eval(`document.querySelector('#dhead [data-act=tab][data-v="fields"]').click()`);
  await c.until(`document.getElementById("dsec").innerText.length > 0`, "all fields");
  b = await body(); ok(!b.includes("MITRE ATT&CK") && !b.includes("Threat timeline"), "all fields holds raw objects only");
  await c.eval(`closeDetail()`);
});

test("detail header and overview: buttons stay one group, no raw undefined (unset verdict reads 'Not set')", async (c) => {
  await c.open("alerts");
  for (const w of [1500, 1100]) {
    await c.send("Emulation.setDeviceMetricsOverride", { width: w, height: 800, deviceScaleFactor: 1, mobile: false });
    await c.eval(`openDetail(st.alerts.find((x) => x.extra?.analyst_verdict === "undefined" && canMitigate(x)).uid, "overview")`);
    await c.until(`document.getElementById("dbody")?.innerText.includes("Analyst verdict")`, "the overview");
    const h = await c.eval(`const box = document.getElementById("dhead").getBoundingClientRect();
      const b = [...document.querySelectorAll("#dhead .d-btns > *")].map((e) => e.getBoundingClientRect());
      return { n: b.length, lines: new Set(b.map((r) => Math.round(r.top))).size, out: b.filter((r) => r.right > box.right + 1 || r.left < box.left - 1).length }`);
    ok(h.n >= 4 && h.lines === 1 && h.out === 0, `width ${w}: buttons ${JSON.stringify(h)}`);
    const t = await c.eval(`return document.getElementById("dbody").innerText`);
    ok(!/\bundefined\b|\bNaN\b|\[object Object\]/.test(t), "raw value shown: " + (t.match(/.*\bundefined\b.*/) || [""])[0]);
    ok(/Analyst verdict\s+Not set/.test(t), "verdict reads Not set");
  }
  await c.send("Emulation.clearDeviceMetricsOverride");
  await c.eval(`closeDetail()`);
});

test("grid columns other than the title are not squeezed below their content", async (c) => {
  await c.open("alerts");
  for (const open of [false, true]) {
    if (open) { await c.eval(`openDetail(st.alerts[0].uid, "overview")`); await c.until(`document.getElementById("dhead")?.innerText`, "the panel"); }
    const cut = await c.eval(`return [...document.querySelectorAll('#rows td[data-col]:not([data-col="title"])')].filter((td) => td.scrollWidth > td.clientWidth + 1).map((td) => td.dataset.col + " " + td.clientWidth + "<" + td.scrollWidth)`);
    ok(!cut.length, `${open ? "panel open" : "panel closed"}: cut cells ${cut.slice(0, 3).join(", ")}`);
  }
  await c.eval(`closeDetail()`);
});

test("severity strip filters the grid", async (c) => {
  await c.open("alerts");
  await c.eval(`document.querySelector('.sevstrip [data-act="sev-only"][data-v="4"]').click()`);
  const r = await c.eval(`return [...document.querySelectorAll("#rows tr")].map((tr) => tr.className)`);
  ok(r.length > 0 && r.every((x) => /\bs4\b/.test(x)), "rows other than critical are shown");
  await c.eval(`document.querySelector('.sevstrip [data-act="sev-only"][data-v="4"]').click()`);
});

test("SentinelOne mitigation column and site / mitigation filters", async (c) => {
  await c.open("alerts");
  const cells = await c.eval(`return [...document.querySelectorAll("#rows tr")].filter((tr) => tr.querySelector(".src-sentinelone"))
    .map((tr) => [tr.querySelector("td[data-col=mit]")?.textContent, tr.querySelector("td[data-col=site]")?.textContent])`);
  ok(cells.length > 0, "no SentinelOne rows on the first page");
  ok(cells.every(([m, s]) => /^(Mitigated|Not mitigated)$/.test(m) && /^(Head office|Branch office)$/.test(s)), "bad cells: " + JSON.stringify(cells.slice(0, 3)));
  ok(await c.eval(`return !!document.querySelector('#facets [data-v=site]') && !!document.querySelector('#facets [data-v=mit]')`), "site / mitigation facets missing");
  for (const [k, v, field] of [["site", "Branch office", "site"], ["mit", "Not mitigated", "mitigation"]]) {
    await c.eval(`document.querySelector('#facets [data-v=${k}]').click()`);
    await c.until(`document.querySelector('#pop [data-act=facet-opt][data-v="${v}"]')`, k + " option " + v);
    await c.eval(`document.querySelector('#pop [data-act=facet-opt][data-v="${v}"]').click()`);
    const r = await c.eval(`return { n: filtered().length, bad: filtered().filter((a) => a.${field} !== "${v}").length }`);
    ok(r.n > 0 && r.bad === 0, `${k} filter: ${JSON.stringify(r)}`);
    await c.eval(`document.querySelector('#pop [data-act=facet-clear]').click(); closePop()`);
  }
});

test("assign: SentinelOne user list sets the assignee, unassign clears it", async (c) => {
  await c.open("alerts");
  const uid = await c.eval(`return st.alerts.find((a) => a.source === "sentinelone" && canAssign(a))?.uid`);
  ok(uid, "no assignable SentinelOne record");
  await c.eval(`localStorage.setItem("soc-analyst", "Tester"); openDetail(${JSON.stringify(uid)})`);
  await c.until(`document.querySelector('#dhead [data-act=assign-open]')`, "Assign button in the detail panel");
  await c.eval(`document.querySelector('#dhead [data-act=assign-open]').click()`);
  await c.until(`document.querySelector('#modal [data-act=assign-pick][data-v="1002"]')`, "user list");
  await c.eval(`document.querySelector('#modal [data-act=assign-pick][data-v="1002"]').click()`);
  await c.eval(`document.querySelector('#modal [data-act=modal-submit]').click()`);
  await c.until(`st.by.get(${JSON.stringify(uid)})?.owner?.who === "Michael Brown"`, "owner Michael Brown after assign", 15000);
  await c.eval(`openAssign([${JSON.stringify(uid)}])`);
  await c.until(`document.querySelector('#modal [data-act=assign-pick][data-v=""]')`, "Unassigned option");
  await c.eval(`document.querySelector('#modal [data-act=assign-pick][data-v=""]').click(); document.querySelector('#modal [data-act=modal-submit]').click()`);
  await c.until(`!st.by.get(${JSON.stringify(uid)})?.owner`, "no owner after unassign", 15000);
});

test("group repeats: one row per source/title/host/status, ×N expands, checkbox selects the group", async (c) => {
  await c.open("alerts");
  // make two records repeats of a third (same title, host and status)
  await c.eval(`const s1 = st.alerts.filter((a) => a.source === "sentinelone").slice(0, 3);
    for (const a of s1.slice(1)) { a.title = s1[0].title; a.host = s1[0].host; a.status = s1[0].status; }
    st.group = true; st.exp.clear(); st.sel.clear(); resetFilters(); st.view = "all"; st.f.q = s1[0].host; renderAlertsPage();`);
  const r = await c.eval(`return { rows: document.querySelectorAll("#rows tr").length, badge: document.querySelector("#rows .gcount")?.textContent, recs: filtered().length }`);
  ok(r.badge && r.rows < r.recs, "not grouped: " + JSON.stringify(r));
  await c.eval(`document.querySelector("#rows tr:has(.gcount) input[data-act=chk]").click()`);
  const n = +r.badge.slice(1);
  ok(await c.eval(`return st.sel.size`) === n, "group checkbox did not select all " + n);
  await c.eval(`document.querySelector("#rows .gcount").click()`);
  ok(await c.eval(`return document.querySelectorAll("#rows tr.sub").length`) === n - 1, "expand does not show the other records");
  await c.eval(`document.querySelector("[data-act=grp-mode]").click()`);
  ok(await c.eval(`return document.querySelectorAll("#rows tr").length === filtered().length && !document.querySelector("#rows .gcount")`), "turning grouping off still groups");
  await c.eval(`st.sel.clear(); st.group = true; resetFilters(); renderAlertsPage()`);
});

test("needs action view: not mitigated, or critical/high without owner", async (c) => {
  await c.open("alerts");
  await c.eval(`document.querySelector('#views [data-v=action]').click()`);
  const bad = await c.eval(`return filtered().filter((a) => !(a.mitigation === "Not mitigated" || (!a.owner && a.sev_rank >= 3))).length`);
  ok(bad === 0 && (await c.eval(`return filtered().length`)) > 0, "needs action view shows other records or nothing");
  await c.eval(`document.querySelector('#views [data-v=all]').click()`);
});

test("notes: add a note from the Notes tab; sources page lists permissions", async (c) => {
  await c.open("alerts");
  await c.until(`st.meta && st.meta.sentinelone`, "meta");
  const uid = await c.eval(`return st.alerts.find((a) => a.source === "sentinelone").uid`);
  await c.eval(`localStorage.setItem("soc-analyst", "Tester"); openDetail(${JSON.stringify(uid)}, "notes")`);
  await c.until(`document.querySelector("#nText")`, "note box");
  await c.eval(`document.querySelector("#nText").value = "checked with the user"; document.querySelector("#nBtn").click()`);
  await c.until(`(st.detail.get(${JSON.stringify(uid)})?.data?.sections || []).some((s) => s.tab === "notes" && JSON.stringify(s.data).includes("Tester: checked with the user"))`, "the note in the list", 10000);
  await c.eval(`closeDetail(); go("sources")`);
  await c.until(`document.querySelector("#srows .permbar .pm.ok")`, "permission list on the Sources page");
  await c.eval(`go("alerts")`);
});

test("detail panel: a long overview scrolls instead of being cut off", async (c) => {
  await c.open("alerts");
  const uid = await c.eval(`return st.alerts.find((a) => a.source === "sentinelone").uid`);
  await c.eval(`const a = st.by.get(${JSON.stringify(uid)}); a.extra.description = "Long text. ".repeat(400); openDetail(a.uid, "overview")`);
  await c.until(`document.querySelector("#dbody .props")`, "overview");
  const r = await c.eval(`const b = document.getElementById("dbody"), p = b.querySelector(".props");
    return { clipped: p.scrollHeight - p.clientHeight, scrolls: b.scrollHeight > b.clientHeight }`);
  ok(r.clipped <= 1 && r.scrolls, "overview is cut off or does not scroll: " + JSON.stringify(r));
  await c.eval(`document.getElementById("dbody").scrollTop = 1e6`);
  const seen = await c.eval(`const b = document.getElementById("dbody"), last = [...b.querySelectorAll(".props > div")].pop();
    return last.getBoundingClientRect().bottom <= b.getBoundingClientRect().bottom + 1`);
  ok(seen, "the end of the overview cannot be scrolled into view");
  await c.eval(`closeDetail()`);
});

test("detail panel and 'Open in' links are safe external links", async (c) => {
  await c.open("alerts");
  await c.eval(`document.querySelector("#rows tr td[data-col=title]").click()`);
  await c.until(`document.querySelector('#detail a.btn[target=_blank]')`, "the Open in button");
  const r = await c.eval(`return [...document.querySelectorAll('#detail a[target=_blank], #rows a.ibtn.ext')].map((a) => ({ href: a.href, rel: a.rel }))`);
  ok(r.length > 1, "no external links");
  ok(r.every((x) => /^https?:/.test(x.href) && /noopener/.test(x.rel) && /noreferrer/.test(x.rel)), "unsafe external link: " + JSON.stringify(r.find((x) => !/^https?:/.test(x.href) || !/noopener/.test(x.rel))));
});

test("j/k move through records", async (c) => {
  await c.open("alerts");
  await c.eval(`document.querySelector("#rows tr td[data-col=title]").click()`);
  const a = await c.eval(`return st.open`);
  await c.key("j"); const b = await c.eval(`return st.open`);
  await c.key("k"); const d = await c.eval(`return st.open`);
  ok(a && b && a !== b && d === a, `j/k: ${a} -> ${b} -> ${d}`);
});

test("bulk fetch: request files for selected threats, then download one zip", async (c) => {
  await c.open("alerts");
  // three online legacy threats (they have a file), selected through the grid's state
  const uids = await c.eval(`const l = st.alerts.filter((a) => canFetch(a) && a.agent_online !== false).slice(0, 3).map((a) => a.uid); st.sel = new Set(l); renderGrid(); return l`);
  ok(uids.length === 3, "3 fetchable threats in the demo");
  ok(await c.eval(`return !document.getElementById("bulk").hidden`), "bulk bar shown");
  await c.eval(`document.querySelector("[data-act=fetch-sel]").click()`);
  await c.until(`st.modal?.kind === "fetchmany" && !st.modal.checking && st.modal.rows.size === 3`, "the bulk fetch dialog");
  ok(await c.eval(`return document.querySelectorAll(".modal .fm tbody tr").length`) === 3, "3 rows");
  ok(await c.eval(`return document.querySelector("[data-act=fetchm-download]").disabled`), "download disabled before anything is ready");
  await c.eval(`document.getElementById("mName").value = "web.test"; document.querySelector("[data-act=fetchm-request]").click()`);
  await c.until(`[...st.modal.rows.values()].every((r) => r.requested)`, "the requests");
  // the demo has the files ready ~3 s later: check now instead of waiting 15 s
  await sleep(3200);
  await c.eval(`checkFetchMany(st.modal)`);
  await c.until(`!st.modal.checking && [...st.modal.rows.values()].every((r) => r.ready)`, "files ready");
  ok(await c.eval(`return ${JSON.stringify(uids)}.every((u) => localStorage.getItem("soc-fetchpw:" + u) === st.modal.password)`), "password kept per threat");
  await c.eval(`window.__n = null; const orig = URL.createObjectURL; URL.createObjectURL = (b) => { window.__b = b; return orig(b); };
    HTMLAnchorElement.prototype.__click = HTMLAnchorElement.prototype.click; HTMLAnchorElement.prototype.click = function () { window.__n = this.download; };
    document.querySelector("[data-act=fetchm-download]").click()`);
  await c.until(`window.__n`, "the zip download");
  await c.eval(`HTMLAnchorElement.prototype.click = HTMLAnchorElement.prototype.__click`);
  const z = await c.eval(`const b = new Uint8Array(await window.__b.arrayBuffer()); return { n: window.__n, pk: b[0] === 0x50 && b[1] === 0x4b, txt: new TextDecoder().decode(b) }`);
  ok(/^pyramid-threat-files-.*\.zip$/.test(z.n) && z.pk, "zip named and valid: " + z.n);
  ok(z.txt.includes("MANIFEST.txt") && (z.txt.match(/OK {7}/g) || []).length === 3, "3 files in the manifest");
  ok(!z.txt.includes(await c.eval(`return st.modal.password`)), "password not in the zip");
  const audit = await c.eval(`return (await (await fetch("/api/audit")).json()).records.filter((r) => r.action.startsWith("fetch-file")).length`);
  ok(audit >= 6, "audit: 3 requests + 3 downloads, got " + audit);
  // a file fetched outside this browser: password unknown → offered for re-fetch only when ticked
  await c.eval(`closeModal(); localStorage.removeItem("soc-fetchpw:" + ${JSON.stringify(uids[0])}); document.querySelector("[data-act=fetch-sel]").click()`);
  await c.until(`st.modal?.kind === "fetchmany" && !st.modal.checking && [...st.modal.rows.values()].every((r) => r.ready)`, "the dialog again");
  ok(await c.eval(`return document.querySelectorAll(".modal .fm .warn").length`) === 1, "one unknown password");
  ok(!(await c.eval(`return !!document.querySelector("[data-act=fetchm-request]")`)), "no request button until ticked");
  await c.eval(`const x = document.getElementById("fRe"); x.checked = true; x.dispatchEvent(new Event("change"))`);
  ok(/Fetch 1 file from endpoints/.test(await c.eval(`return document.querySelector("[data-act=fetchm-request]").textContent`)), "re-fetch 1 file");
  await c.eval(`document.querySelector("[data-act=fetchm-request]").click()`);
  await c.until(`st.modal.rows.get(${JSON.stringify(uids[0])}).requested && !st.modal.busy`, "the re-fetch");
  ok(await c.eval(`return localStorage.getItem("soc-fetchpw:" + ${JSON.stringify(uids[0])}) === st.modal.password`), "new password kept");
  await c.eval(`closeModal(); st.sel.clear(); renderGrid()`);
});

test("take: record gets an owner", async (c) => {
  await c.open("alerts");
  const uid = await c.eval(`const tr = [...document.querySelectorAll("#rows tr")].find((t) => !st.by.get(t.dataset.uid).owner && !canAssign(st.by.get(t.dataset.uid))); tr.querySelector("td[data-col=title]").click(); return tr.dataset.uid`);
  await c.key("a");
  await c.until(`document.getElementById("mName")`, "the take dialog");
  await c.eval(`document.getElementById("mName").value = "web.test"; document.querySelector("[data-act=modal-submit]").click()`);
  await c.until(`st.by.get(${JSON.stringify(uid)})?.owner?.who === "web.test"`, "the owner to be set");
});

test("close guard: bulk close needs justification and the typed count", async (c) => {
  await c.open("alerts");
  const uids = await c.eval(`const trs = [...document.querySelectorAll("#rows tr")].slice(0, 11); trs.forEach((t) => t.querySelector("input[data-act=chk]").click()); return trs.map((t) => t.dataset.uid)`);
  ok(uids.length === 11, "could not select 11 rows");
  await c.key("c");
  await c.until(`document.querySelector(".guardbox") && document.getElementById("mConfirm")`, "the guard fields");
  const fill = (note, n) => c.eval(`
    for (const id of ["mReason", "mVerdict"]) { const s = document.getElementById(id); if (s) s.value = s.options[1].value; }
    document.getElementById("mNote").value = ${JSON.stringify(note)}; document.getElementById("mConfirm").value = ${JSON.stringify(n)};
    document.querySelector("[data-act=modal-submit]").click()`);
  await fill("too short", "11"); await sleep(300);
  ok(await c.eval(`return !!st.modal && !st.modal.busy && !st.modal.results`), "short justification was accepted");
  await fill("confirmed false positives from the backup job", "10"); await sleep(300);
  ok(await c.eval(`return !!st.modal && !st.modal.results`), "wrong count was accepted");
  // the server enforces it too, whatever the UI does
  const srv = await c.eval(`const r = await fetch("/api/close", { method: "POST", headers: { "Content-Type": "application/json", "X-SOC": "1" }, body: JSON.stringify({ uids: ${JSON.stringify(uids)}, note: "x" }) }); return { status: r.status, body: await r.json() }`);
  ok(srv.status === 400 && srv.body.guard, "server accepted an unconfirmed bulk close: " + JSON.stringify(srv));
  c.errors = c.errors.filter((e) => !/status of 400/.test(e)); // that 400 was the point
  await fill("confirmed false positives from the backup job", "11");
  await c.until(`!st.modal || st.modal.results`, "the close to finish", 15000);
  const left = await c.eval(`return ${JSON.stringify(uids)}.filter((u) => st.by.has(u)).length`);
  ok(left === 0, `${left} records still open after the close`);
});

test("small non-critical close is not guarded", async (c) => {
  await c.open("alerts");
  const found = await c.eval(`const tr = [...document.querySelectorAll("#rows tr")].find((t) => st.by.get(t.dataset.uid).sev_rank < 4); if (!tr) return false; tr.querySelector("td[data-col=title]").click(); return true`);
  ok(found, "no non-critical record");
  await c.key("c");
  await c.until(`document.getElementById("mNote")`, "the close dialog");
  ok(await c.eval(`return !document.querySelector(".guardbox") && !document.getElementById("mConfirm")`), "guard shown for a single non-critical record: " + await c.eval(`return document.querySelector(".guardbox")?.textContent + " | open=" + st.open + " sel=" + JSON.stringify(st.modal?.uids)`));
  await c.eval(`closeModal()`);
});

test("reports page: KPIs, tables, period switch, CSV links and print layout", async (c) => {
  await c.open("reports");
  await c.until(`document.querySelectorAll("#rep .kpi").length === 6`, "the report KPIs");
  const r = await c.eval(`return { tables: document.querySelectorAll("#rep table").length, bars: document.querySelectorAll("#rep .vbars .c").length, csv: document.getElementById("repCsv").getAttribute("href") }`);
  ok(r.tables === 3, `expected 3 tables, got ${r.tables}`);
  ok(r.bars === 7, `expected 7 daily bars, got ${r.bars}`);
  await c.eval(`document.querySelector('[data-act=rep-days][data-v="30"]').click()`);
  await c.until(`st.rep?.days === 30 && document.querySelectorAll("#rep .vbars .c").length === 30`, "the 30-day report");
  ok((await c.eval(`return document.getElementById("repCsv").getAttribute("href")`)) === "/api/report.csv?days=30", "CSV link does not follow the period");
  const csv = await c.eval(`const r = await fetch("/api/report.csv?days=30"); return { type: r.headers.get("content-type"), first: (await r.text()).split("\\n")[0] }`);
  ok(/text\/csv/.test(csv.type) && csv.first.includes("mttr_median_min"), "bad CSV: " + JSON.stringify(csv));
  await c.send("Emulation.setEmulatedMedia", { media: "print" });
  const p = await c.eval(`return { rail: getComputedStyle(document.querySelector(".rail")).display, btn: getComputedStyle(document.querySelector("[data-act=rep-print]")).display, rep: document.getElementById("rep").offsetHeight }`);
  await c.send("Emulation.setEmulatedMedia", { media: "" });
  ok(p.rail === "none" && p.btn === "none" && p.rep > 200, "print layout: " + JSON.stringify(p));
});

test("printed report: white paper in a dark theme, header, nothing cut off", async (c) => {
  await c.open("reports");
  await c.until(`document.querySelectorAll("#rep .kpi").length === 6`, "the report KPIs");
  await c.send("Emulation.setEmulatedMedia", { media: "print" });
  await c.send("Emulation.setDeviceMetricsOverride", { width: 794, height: 1123, deviceScaleFactor: 1, mobile: false });
  await sleep(150);
  const p = await c.eval(`
    const bg = (el) => getComputedStyle(el).backgroundColor;
    const head = document.querySelector("#rep .rep-ph");
    const over = [...document.querySelectorAll("#rep .card")].filter((el) => el.scrollWidth > el.clientWidth + 1).map((el) => el.querySelector("b")?.textContent);
    const daySum = st.rep.daily.reduce((n, d) => n + d.closed, 0);
    return { body: bg(document.body), card: bg(document.querySelector("#rep .card")), text: getComputedStyle(document.querySelector("#rep .kpi .n")).color,
      head: head && getComputedStyle(head).display !== "none" ? head.innerText : "", over, daySum, closed: st.rep.total.closed, phead: getComputedStyle(document.querySelector("#page-reports > .phead")).display }`);
  await c.send("Emulation.setEmulatedMedia", { media: "" });
  await c.send("Emulation.clearDeviceMetricsOverride");
  ok(p.body === "rgb(255, 255, 255)" && p.card === "rgb(255, 255, 255)", "print is not on white paper: " + JSON.stringify(p));
  ok(/rgb\((\d|[1-4]\d), /.test(p.text), "KPI numbers are not dark ink: " + p.text);
  ok(/Period:/.test(p.head) && /Generated:/.test(p.head), "no print header: " + p.head);
  ok(p.phead === "none", "screen page title is printed too");
  ok(!p.over.length, "content cut off in: " + p.over.join(", "));
  ok(p.daySum === p.closed, `daily bars add up to ${p.daySum}, the report says ${p.closed} closed`);
});

test("long pages scroll on a small screen", async (c) => {
  await c.send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 600, deviceScaleFactor: 1, mobile: false });
  try {
    for (const p of ["dashboard", "reports", "sources", "settings"]) {
      await c.open(p); await sleep(400);
      // overflow:hidden can still be scrolled from script, so check what a user can do: the page must be a scroll container
      const r = await c.eval(`const el = document.getElementById("page-${p}");
        return { over: el.scrollHeight - el.clientHeight, ov: getComputedStyle(el).overflowY }`);
      ok(r.over <= 2 || r.ov === "auto" || r.ov === "scroll", `${p}: ${r.over}px below the fold cannot be scrolled to (overflow ${r.ov})`);
    }
  } finally { await c.send("Emulation.clearDeviceMetricsOverride"); }
});

/* ---------- run ---------- */
let failed = 0;
try {
  await startConsole();
  const c = await startChrome();
  for (const t of tests) {
    c.errors = [];
    const t0 = Date.now();
    try {
      await t.fn(c);
      if (c.errors.length) throw new Error("script errors: " + c.errors.join(" | "));
      console.log(`  ✓ ${t.name} (${Date.now() - t0} ms)`);
    } catch (e) {
      failed++;
      console.log(`  ✗ ${t.name}\n      ${e.message}`);
      try {
        mkdirSync(out, { recursive: true });
        const s = await c.send("Page.captureScreenshot", { format: "png" });
        const f = join(out, t.name.replace(/[^a-z0-9]+/gi, "-").toLowerCase() + ".png");
        writeFileSync(f, Buffer.from(s.data, "base64")); console.log(`      screenshot: ${f}`);
      } catch {}
      await c.eval(`if (window.closeModal) closeModal()`).catch(() => {});
    }
  }
  console.log(failed ? `\n${failed} of ${tests.length} failed` : `\nall ${tests.length} passed`);
} catch (e) {
  failed = 1; console.error("setup failed: " + e.message);
} finally {
  for (const p of procs) p.kill();
  await sleep(300);
  try { rmSync(work, { recursive: true, force: true }); } catch {}
}
process.exit(failed ? 1 : 0);
