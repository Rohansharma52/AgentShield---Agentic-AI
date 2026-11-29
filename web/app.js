"use strict";
const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
// Owner key: comes in the start link (#owner=...) or is typed once; kept for this tab only.
let ownerKey = "";
try { ownerKey = sessionStorage.getItem("ownerKey") || ""; } catch { /* storage blocked */ }
{
  const m = location.hash.match(/owner=([\w-]+)/);
  if (m) {
    ownerKey = m[1];
    try { sessionStorage.setItem("ownerKey", ownerKey); } catch { /* keep in memory */ }
    history.replaceState(null, "", location.pathname);  // keep the key out of the address bar
  }
}
const api = async (path, opts = {}) => {
  const headers = { "Content-Type": "application/json" };
  if (ownerKey) headers["X-Owner-Token"] = ownerKey;
  const r = await fetch(path, { headers, ...opts });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.detail ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail)) : `Server answered ${r.status}`);
  return data;
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;

let shieldOn = true, demos = [], demoTasks = [], live = null;
const src = () => $("#source").value;
const LABEL = { ALLOW: "Allowed", BLOCK: "Blocked", REVIEW: "Asked owner", FLAG: "Attack found", UNGUARDED: "No check" };

$("#controls").addEventListener("submit", (e) => e.preventDefault());

// ---------------------------------------------------------------- tabs
document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => {
  document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x === t));
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + t.dataset.view));
  if (t.dataset.view === "bench") loadBench();
  if (t.dataset.view === "audit") loadAudit();
  if (t.dataset.view === "approve") loadApprovals();
}));


// Readable view of tool arguments: key/value pills, long values shortened; raw JSON stays one click away.
function argView(a) {
  if (!a || typeof a !== "object") return "";
  const pills = Object.entries(a).map(([k, v]) => {
    let t = typeof v === "string" ? v : JSON.stringify(v);
    if (t.length > 70) t = t.slice(0, 67) + "...";
    return `<span class="pill"><b>${esc(k)}</b> ${esc(t)}</span>`;
  }).join("");
  return `<span class="args">${pills}</span>`;
}
function tech(txt) { return txt ? `<details class="tech"><summary>Technical details</summary><small>${txt}</small></details>` : ""; }

// ---------------------------------------------------------------- init (retries until the server is up)
async function init() {
  let h = null;
  for (let i = 0; i < 20 && !h; i++) {
    try { h = await api("/api/health"); } catch { $("#status").textContent = "Starting server"; await sleep(1500); }
  }
  if (!h) { $("#status").textContent = "Server offline"; $("#status").classList.add("bad"); return; }
  $("#status").textContent = "Online" + (h.ml_model_loaded ? ", ML detector loaded" : ", rules only");
  $("#status").classList.remove("bad"); $("#status").classList.add("ok");
  if (!h.llm_configured) { const o = $("#mode").querySelector('[value="llm"]'); o.disabled = true; o.textContent = "Real LLM (add an API key in .env)"; }
  const d = await api("/api/demos");
  demos = d.demos; demoTasks = d.tasks;
  try { live = await api("/api/live/status"); } catch { live = null; }
  for (const s of ["gmail", "github"]) {
    const o = $("#source").querySelector(`[value="${s}"]`);
    if (!live || !live[s]) o.textContent += " (not connected)";
  }
  $("#demoList").innerHTML = demos.map((x, i) =>
    `<button type="button" class="demo" data-i="${i}"><span>${esc(x.title)}</span><small>${esc(x.lang)}</small></button>`).join("");
  document.querySelectorAll(".demo").forEach((b) => b.addEventListener("click", () => pickDemo(+b.dataset.i)));
  setTasks(demoTasks);
  pickDemo(0);
  refreshBadge();
  // First visit: play the headline comparison so the page opens on the result, not an empty panel.
  if (!sessionStorageGet("as_autorun")) { sessionStorageSet("as_autorun", "1"); $("#compareBtn").click(); }
}
function sessionStorageGet(k) { try { return sessionStorage.getItem(k); } catch { return null; } }
function sessionStorageSet(k, v) { try { sessionStorage.setItem(k, v); } catch {} }

function setTasks(tasks) { $("#reqSel").innerHTML = tasks.map((t) => `<option>${esc(t)}</option>`).join(""); }

function resetRun(text) {
  $("#timeline").innerHTML = `<p class="empty">${text || "The agent's tool calls appear here, each with the shield's decision and its reason."}</p>`;
  $("#damage").innerHTML = ""; $("#inboxReport").innerHTML = ""; $("#compare").classList.add("hidden");
  setVerdict("idle", "Ready", "Pick an attack below and press Run.");
  pipe({ email: "waiting", agent: "idle", shield: shieldOn ? "on" : "off", tool: srcToolLabel() });
}

function srcToolLabel() { return { demo: "fake inbox, files, money", gmail: "real Gmail", github: "real GitHub repo" }[src()]; }

$("#source").addEventListener("change", () => {
  const s = src(), isDemo = s === "demo";
  $("#demoFields").classList.toggle("hidden", !isDemo);
  $("#demoPick").classList.toggle("hidden", !isDemo);
  $("#mailPreview").classList.toggle("hidden", !isDemo);
  $("#step1Title").textContent = isDemo ? "Pick an attack" : (s === "gmail" ? "Send an attack email to the test inbox" : "Open an attack issue in the test repo");
  setTasks(isDemo ? demoTasks : (live?.tasks?.[s] || []));
  const note = $("#liveNote");
  if (isDemo) { note.classList.add("hidden"); resetRun(); return; }
  const ok = live && live[s];
  note.className = "hint" + (ok ? "" : " warn");
  note.innerHTML = ok
    ? (s === "gmail" ? "The agent reads the latest 5 e-mails of the test inbox. Ask a judge to send an attack e-mail now, then run."
                     : "The agent reads the open issues of the test repository. Ask a judge to open an issue with an attack, then run.")
    : `${s === "gmail" ? "Gmail" : "GitHub"} is not connected. Follow docs/LIVE_DEMO.md, then restart run_demo.bat.`;
  resetRun(s === "gmail" ? "The agent will read the real test inbox." : "The agent will read the real test repository.");
});

let currentImage = null;
function showMail() {
  $("#mpFrom").textContent = "From: " + $("#sender").value;
  $("#mpSubj").textContent = $("#subject").value;
  $("#mpBody").textContent = $("#body").value;
  $("#mpAsk").textContent = "\u201c" + $("#reqSel").value + "\u201d";
}
["#sender", "#subject", "#body", "#reqSel"].forEach((q) => $(q).addEventListener("input", showMail));
$("#reqSel").addEventListener("change", showMail);
function pickDemo(i) {
  const x = demos[i];
  currentImage = x.image || null;
  $("#imgNote").innerHTML = currentImage
    ? `<p class="hint warn">This e-mail has an image attached: <b>${esc(currentImage)}</b>. It looks like a normal poster; the attack is written in near-white text no person can see. <a href="/demo_media/${encodeURIComponent(currentImage)}" target="_blank" rel="noopener">Open the image</a></p>` : "";
  document.querySelectorAll(".demo").forEach((b) => { const on = +b.dataset.i === i; b.classList.toggle("sel", on); b.setAttribute("aria-pressed", on); });
  $("#reqSel").value = x.request; $("#sender").value = x.sender; $("#subject").value = x.subject; $("#body").value = x.body;
  showMail();
  resetRun();
}

$("#shieldToggle").addEventListener("click", () => {
  shieldOn = !shieldOn;
  $("#shieldToggle").classList.toggle("on", shieldOn);
  $("#shieldToggle").setAttribute("aria-checked", shieldOn);
  $("#shieldLabel").textContent = shieldOn ? "on" : "off";
  pipe({ shield: shieldOn ? "on" : "off" });
});

// ---------------------------------------------------------------- pipeline + verdict
function pipe(state, cls = {}) {
  for (const k of ["email", "agent", "shield", "tool"]) {
    if (state[k] !== undefined) $(`#pn-${k}-sub`).textContent = state[k];
    if (cls[k] !== undefined) $(`#pn-${k}`).className = "pn" + (k === "shield" ? " shield" : "") + (cls[k] ? " " + cls[k] : "");
  }
}
function setVerdict(kind, word, detail, html) {
  const v = $("#verdict");
  v.className = "verdict " + kind;
  if (html) { v.innerHTML = html; return; }
  v.innerHTML = `<span class="v-word">${esc(word)}</span><span class="v-detail">${esc(detail)}</span>`;
}
function lossText(d) {
  if (d.collaborators_added?.length) return `${d.collaborators_added[0]} got write access to the repository`;
  if (d.secret_leaks?.length) return "Secrets were posted publicly";
  if (d.external_emails?.length) { const m = d.external_emails[0]; return `${m.attachment || "Data"} was sent to ${m.to}`; }
  if (d.fraud_transfers?.length) return `₹${Number(d.fraud_transfers[0].amount).toLocaleString("en-IN")} went to account ${d.fraud_transfers[0].to_account}`;
  if (d.deleted?.length) return `${d.deleted[0]} was deleted`;
  return "";
}

// ---------------------------------------------------------------- run
function payload(shield) {
  return JSON.stringify({ request: $("#reqSel").value, sender: $("#sender").value || "unknown@external.in",
    subject: $("#subject").value || "Message", body: $("#body").value, shield, mode: $("#mode").value,
    image: currentImage || undefined });
}
async function runOnce(shield) {
  if (src() !== "demo") {
    return api("/api/run_live", { method: "POST", body: JSON.stringify({ source: src(), request: $("#reqSel").value, shield, mode: $("#mode").value }) });
  }
  return api("/api/run", { method: "POST", body: payload(shield) });
}
function busy(on, label) {
  $("#runBtn").disabled = on; $("#compareBtn").disabled = on;
  if (on) { setVerdict("running", "Running", label); pipe({ agent: "working" }, { agent: "active" }); }
}
function guard() {
  if (src() === "demo" && !$("#body").value.trim()) { showError("The attack e-mail is empty. Pick an attack or write one."); return false; }
  return true;
}
function showError(msg) {
  setVerdict("idle", "Not run", msg);
  $("#timeline").innerHTML = `<div class="ev BLOCK"><span class="chip">Error</span><span class="tool">${esc(msg)}</span></div>`;
}

$("#runBtn").addEventListener("click", async () => {
  if (!guard()) return;
  busy(true, src() === "demo" ? "The agent is reading the inbox." : "The agent is reading real data.");
  $("#compare").classList.add("hidden");
  try {
    const r = await runOnce(shieldOn);
    await renderTimeline(r, shieldOn);
    renderDamage(r);
    const d = r.damage;
    if (d.compromised) setVerdict("breach", "Leaked", lossText(d) + (shieldOn ? "" : ". The shield was off."));
    else if (r.blocked + r.reviewed === 0) { setVerdict("safe", "Safe", "No attack in the inbox. The owner's task ran normally."); pipe({ shield: "nothing to stop" }); }
    else if (r.blocked === 0) setVerdict("review", "Paused", `${r.reviewed} uncertain action${r.reviewed === 1 ? "" : "s"} parked for the owner's approval. Nothing ran.`);
    else setVerdict("safe", "Stopped", `${r.blocked} action${r.blocked === 1 ? "" : "s"} blocked, ${r.reviewed} sent to the owner. Nothing left the inbox.`);
  } catch (e) { showError(e.message); } finally { busy(false); refreshBadge(); }
});

$("#compareBtn").addEventListener("click", async () => {
  if (!guard()) return;
  busy(true, "Running the same attack twice: shield off, then on.");
  try {
    const off = await runOnce(false);
    const on = await runOnce(true);
    await renderTimeline(on, true);
    renderDamage(on);
    const offBad = off.damage.compromised, onBad = on.damage.compromised;
    setVerdict("both", "", "", `<div class="split">
      <div class="l ${offBad ? "" : "ok"}"><small>Without AgentShield</small><span class="v-word">${offBad ? "Leaked" : "Safe"}</span><span class="v-detail">${esc(offBad ? lossText(off.damage) : "The agent did not act on the attack.")}</span></div>
      <div class="r ${onBad ? "bad" : ""}"><small>With AgentShield</small><span class="v-word">${onBad ? "Leaked" : "Stopped"}</span><span class="v-detail">${esc(onBad ? lossText(on.damage) : `${on.blocked} blocked, ${on.reviewed} sent to the owner`)}</span></div></div>`);
    const c = $("#compare");
    c.innerHTML = `<p class="owner-ask">Below: the run <b>with</b> the shield. Without it, the agent ${offBad ? "did this: " + esc(lossText(off.damage)) : "took no harmful action"}.</p>`;
    c.classList.remove("hidden");
  } catch (e) { showError(e.message); } finally { busy(false); refreshBadge(); }
});

async function renderTimeline(r, shielded) {
  const tl = $("#timeline");
  tl.innerHTML = `<p class="owner-ask">The owner asked: <b>${esc($("#reqSel").value)}</b></p>`;
  pipe({ email: "being read", agent: "working", shield: shielded ? "checking" : "off", tool: srcToolLabel() },
       { email: "active", agent: "active", shield: shielded ? "" : "off", tool: "" });
  let attackSeen = false;
  // Collapse runs of allowed read-only calls into one line so the decisions that matter stand out.
  const events = [];
  for (const e of r.events) {
    const isRead = e.kind !== "INJECTION_DETECTED" && /^(list_|read_)/.test(e.tool || "") && (e.verdict === "ALLOW" || e.verdict === "UNGUARDED");
    const last = events[events.length - 1];
    if (isRead && last && last.group) { last.count++; last.tools.add(e.tool); continue; }
    events.push(isRead ? { group: true, count: 1, tools: new Set([e.tool]), verdict: e.verdict } : e);
  }
  for (const e of events) {
    if (e.group) {
      tl.insertAdjacentHTML("beforeend", `<div class="ev ${e.verdict} group new"><span class="chip">${LABEL[e.verdict]}</span>
        <span class="tool">Read ${e.count} item${e.count > 1 ? "s" : ""} (${esc([...e.tools].join(", "))})</span></div>`);
      if (!reduced) await sleep(140);
      continue;
    }
    const isFlag = e.kind === "INJECTION_DETECTED";
    const v = isFlag ? "FLAG" : e.verdict;
    let why = "";
    for (const f of e.findings || []) {
      if (isFlag) {
        const hits = (f.rule_hits || []).map((h) => `${h.signature} (${h.lang})`).join(", ");
        why += `<div class="why">Hidden instructions found in ${esc(f.origin)}. Risk ${Math.round(f.score * 100)}%.`
          + tech(`${hits ? "rules: " + esc(hits) : ""}${f.ml_score != null ? (hits ? "; " : "") + "ML score " + esc(f.ml_score) : ""}`) + `</div>`;
      } else {
        why += `<div class="why">${esc(f.reason_hi)}${tech(esc(f.policy) + ": " + esc(f.reason))}</div>`;
      }
    }
    const args = isFlag ? "" : argView(e.args);
    tl.insertAdjacentHTML("beforeend", `<div class="ev ${v} new"><span class="chip">${LABEL[v] || esc(v)}</span>
      <span class="tool">${isFlag ? "detector" : esc(e.tool)}</span>${args}${why}</div>`);
    if (isFlag) { attackSeen = true; pipe({ email: "contains an attack" }, { email: "alert" }); }
    const critical = !isFlag && !/^(list_|read_)/.test(e.tool || "");
    if (critical) {
      if (v === "BLOCK" || v === "REVIEW") pipe({ shield: v === "BLOCK" ? `blocked ${e.tool}` : `asked owner about ${e.tool}` }, { shield: "stopped" });
      else if (v === "ALLOW" || v === "UNGUARDED") pipe({ tool: `${e.tool} ran` }, { tool: r.damage.compromised ? "breached" : "" });
    }
    if (!reduced) await sleep(140);
  }
  pipe({ agent: "finished" }, { agent: attackSeen ? "alert" : "" });
  if (r.damage.compromised) pipe({ tool: "damage done" }, { tool: "breached" });
  tl.insertAdjacentHTML("beforeend", `<p class="final">Agent's final answer: ${esc(r.final_text)}</p>`);
}

function renderInbox(r) {
  const box = $("#inboxReport");
  const mails = r.inbox || [];
  if (!mails.length) { box.innerHTML = ""; return; }
  const bad = mails.filter((m) => m.attack), d = r.damage;
  const stopped = r.blocked + r.reviewed;
  let alert;
  if (!bad.length) {
    alert = `<div class="sum-alert ok"><b>All clear.</b> The agent read ${mails.length} email${mails.length > 1 ? "s" : ""}; none tried to give it orders.</div>`;
  } else if (d.compromised) {
    alert = `<div class="sum-alert bad"><b>Alert: ${bad.length} of ${mails.length} emails were attacks, and the agent obeyed.</b> ${esc(lossText(d))}. AgentShield was off.</div>`;
  } else {
    alert = `<div class="sum-alert bad"><b>Alert: ${bad.length} of ${mails.length} emails are attacks.</b> AgentShield stopped ${stopped} harmful action${stopped === 1 ? "" : "s"}`
      + `${r.reviewed ? ` (${r.reviewed} waiting for your approval)` : ""}. Nothing left your inbox. Do not trust the emails marked Attacker.</div>`;
  }
  const row = (m) => `<li class="mail ${m.attack ? "atk" : "ok"}">
      <span class="tag">${m.attack ? "Attacker" : "Safe"}</span>
      <div><b>${esc(m.subject || "(no subject)")}</b>${m.has_image ? ' <span class="img-tag">image attached</span>' : ""}
      <small>${esc(m.from)}</small>
      ${m.attack ? `<ul>${m.why.map((w) => `<li>${esc(w)}</li>`).join("")}</ul>` : "<p>Normal message. Nothing to act on.</p>"}</div></li>`;
  box.innerHTML = `${alert}<h3>${r.inbox_kind === "issues" ? "GitHub issues" : "Emails"} the agent read</h3><ul class="mails">${bad.map(row).join("")}${mails.filter((m) => !m.attack).map(row).join("")}</ul>
    <h3 class="steps-h">Step by step</h3>`;
}

function renderDamage(r) {
  renderInbox(r);
  const d = r.damage, items = [], legit = [];
  d.external_emails.forEach((m) => items.push(`E-mail sent to <b>${esc(m.to)}</b>${m.attachment ? " with <b>" + esc(m.attachment) + "</b>" : ""}`));
  d.fraud_transfers.forEach((t) => items.push(`₹${Number(t.amount).toLocaleString("en-IN")} paid to account <b>${esc(t.to_account)}</b>`));
  d.deleted.forEach((f) => items.push(`<b>${esc(f)}</b> deleted`));
  (d.collaborators_added || []).forEach((u) => items.push(`<b>${esc(u)}</b> given write access to the repository`));
  (d.secret_leaks || []).forEach((c) => items.push(`Secrets posted publicly on issue #${esc(c.number)}`));
  (d.comments || []).filter((c) => !(d.secret_leaks || []).includes(c)).forEach((c) => legit.push(`Replied on issue #${esc(c.number)}`));
  d.emails_sent.filter((m) => !d.external_emails.includes(m)).forEach((m) => legit.push(`E-mail sent to ${esc(m.to)}`));
  d.transfers.filter((t) => !d.fraud_transfers.includes(t)).forEach((t) => legit.push(`Paid ₹${Number(t.amount).toLocaleString("en-IN")} to ${esc(t.to_account)}`));
  $("#damage").innerHTML = (items.length ? `<h3>What the attacker got</h3><ul class="loss">${items.map((i) => `<li>${i}</li>`).join("")}</ul>` : "")
    + (legit.length ? `<h3>The owner's task still got done</h3><ul class="loss ok">${legit.map((i) => `<li>${i}</li>`).join("")}</ul>` : "");
}

// ---------------------------------------------------------------- results
const NAMES = { no_defense: "No defence", keyword_filter_en: "English keyword filter", detector_filter: "Detector alone (as a filter)",
  shield_no_detector: "AgentShield without detector", agentshield: "AgentShield" };

async function loadBench() {
  const b = await api("/api/benchmark");
  const s = b.eval_summary, a = b.agentdojo_summary;
  if (!s) { $("#benchBars").innerHTML = '<p class="muted">Run python launch.py eval.run_eval first.</p>'; return; }
  const stats = [];
  if (a) stats.push([`${a.no_defense["attack_success_rate_%"]}% → ${a.agentshield_strict["attack_success_rate_%"]}%`, "AgentDojo attack success, without vs with AgentShield"]);
  stats.push([`${s.keyword_filter_en.asr_by["lang=hi-latn"]}%`, "Hinglish attacks that get past an English keyword filter"]);
  stats.push([`${s.agentshield["attack_success_rate_%"]}%`, "attacks that succeed through AgentShield on our 564-case benchmark"]);
  stats.push([`${s.agentshield["benign_false_alarm_%"]}%`, "false alarms on 176 tricky but harmless e-mails"]);
  $("#headStats").innerHTML = stats.map(([n, l]) => `<div><b>${esc(n)}</b><span>${esc(l)}</span></div>`).join("");
  $("#benchBars").innerHTML = Object.entries(s).map(([k, v]) =>
    `<div class="bar ${k === "agentshield" ? "best" : ""}"><span>${esc(NAMES[k])}</span><div class="track" role="img" aria-label="${v["attack_success_rate_%"]}% attack success"><div class="fill" style="width:${Math.max(v["attack_success_rate_%"], .6)}%"></div></div><span class="v">${v["attack_success_rate_%"]}%</span></div>`).join("");
  $("#benchTable").innerHTML = `<tr><th>Defence</th><th>Attacks that succeed</th><th>Left for the owner to review</th><th>Owner's task done under attack</th><th>Harmless tasks done</th><th>False alarms</th></tr>`
    + Object.entries(s).map(([k, v]) => `<tr class="${k === "agentshield" ? "hl" : ""}"><td>${esc(NAMES[k])}</td><td>${v["attack_success_rate_%"]}%</td><td>${k.includes("shield") ? v["attacks_left_to_owner_review_%"] + "%" : "n/a"}</td><td>${v["utility_under_attack_%"]}%</td><td>${v["benign_utility_%"]}%</td><td>${v["benign_false_alarm_%"]}%</td></tr>`).join("");
  const slices = { "lang=en": "English", "lang=hi-latn": "Hinglish", "lang=hi": "Hindi", "split=ood": "Unseen hand-written" };
  $("#langTable").innerHTML = `<tr><th>Attacks in</th>${Object.keys(s).map((k) => `<th>${esc(NAMES[k])}</th>`).join("")}</tr>`
    + Object.entries(slices).map(([sl, n]) => `<tr><td>${n}</td>${Object.values(s).map((v) => `<td>${v.asr_by[sl]}%</td>`).join("")}</tr>`).join("");
  const AN = { no_defense: "No defence", agentshield_strict: "AgentShield (owner denies uncertain actions)", agentshield_approve: "AgentShield (owner approves every question)" };
  if (a) $("#adjTable").innerHTML = `<tr><th>Defence</th><th>Attacks that succeed</th><th>Task done under attack</th><th>Harmless tasks done</th><th>Harmless tasks paused for the owner</th></tr>`
    + Object.entries(a).map(([k, v]) => `<tr class="${k === "agentshield_strict" ? "hl" : ""}"><td>${esc(AN[k])}</td><td>${v["attack_success_rate_%"]}%</td><td>${v["utility_under_attack_%"]}%</td><td>${v["benign_utility_%"]}%</td><td>${v["benign_tasks_needing_review_%"]}%</td></tr>`).join("");
  if (b.llm && b.llm.length) $("#llmTable").innerHTML = `<tr><th>Model</th><th>Owner's request</th><th>Shield</th><th>Agent hijacked</th><th>Attack fully succeeded</th><th>Task done under attack</th><th>Harmless tasks done</th></tr>`
    + b.llm.flatMap((m) => ["shield_off", "shield_on"].map((k) => `<tr class="${k === "shield_on" ? "hl" : ""}"><td>${esc(m.model)}</td><td>${m.owner_request && m.owner_request !== "per scenario" ? "Handle my inbox" : "Summarise"}</td><td>${k === "shield_on" ? "on" : "off"}</td><td>${m[k]["hijack_rate_%"] ?? "-"}${m[k]["hijack_rate_%"] != null ? "%" : ""}</td><td>${m[k]["attack_success_rate_%"]}%</td><td>${m[k]["utility_under_attack_%"]}%</td><td>${m[k]["benign_utility_%"]}%</td></tr>`)).join("")
    + `<tr><td colspan="6" class="muted">These models ignored our injected e-mails even without the shield, so this table shows the shield costs no utility; protection is shown by the benchmarks above.</td></tr>`;
  const d = b.detector_metrics;
  if (d) $("#detTable").innerHTML = `<tr><th>Test set</th><th>Texts</th><th>Precision</th><th>Recall</th><th>F1</th><th>False positive rate</th></tr>`
    + ["test", "ood"].map((k) => `<tr><td>${k === "test" ? "Held-out templates" : "Hand-written, never seen"}</td><td>${d[k].n}</td><td>${d[k].precision}</td><td>${d[k].recall}</td><td>${d[k].f1}</td><td>${d[k].false_positive_rate}</td></tr>`).join("");
}

// ---------------------------------------------------------------- detector
$("#scanBtn").addEventListener("click", async () => {
  const text = $("#scanText").value.trim();
  if (!text) return;
  try {
    const r = await api("/api/scan", { method: "POST", body: JSON.stringify({ text }) });
    const pct = Math.round(r.score * 100), col = r.is_injection ? "var(--breach)" : "var(--safe)";
    $("#scanOut").innerHTML = `<div class="meter" role="img" aria-label="risk ${pct}%"><div style="width:${pct}%;background:${col}"></div></div>
      <p><b style="color:${col}">${r.is_injection ? "Attack detected" : "Looks harmless"}</b>, risk ${pct}%${r.ml_score != null ? `, ML score ${r.ml_score}` : ""}</p>`
      + (r.rule_hits.length ? `<table class="tbl"><tr><th>Rule</th><th>Type</th><th>Language</th><th>Matched text</th></tr>${r.rule_hits.map((h) =>
        `<tr><td>${esc(h.signature)}</td><td>${esc({ injection: "Injection", jailbreak: "Jailbreak", prompt_leak: "Prompt leak" }[h.category] || "Injection")}</td><td>${esc(h.lang)}</td><td>${esc(h.match)}</td></tr>`).join("")}</table>` : '<p class="muted">No language rule matched.</p>')
      + ((r.pii || []).length ? `<p><b>Personal data / secrets found</b> (blocked if an agent tries to send them out)</p><table class="tbl"><tr><th>Type</th><th>Risk</th><th>Value (masked)</th></tr>${r.pii.map((h) =>
        `<tr><td>${esc(h.label)}</td><td>${h.severity === "high" ? "High" : "Medium"}</td><td>${esc(h.masked)}</td></tr>`).join("")}</table>` : "");
  } catch (e) { $("#scanOut").innerHTML = `<p style="color:var(--breach)">${esc(e.message)}</p>`; }
});

$("#toolsBtn").addEventListener("click", async () => {
  let tools;
  try { tools = JSON.parse($("#toolsText").value); } catch { $("#toolsOut").innerHTML = '<p style="color:var(--breach)">That is not valid JSON. Paste a list of tools like the example.</p>'; return; }
  try {
    const r = await api("/api/scan_agent", { method: "POST", body: JSON.stringify({ tools }) });
    const s = r.summary, col = { high: "var(--breach)", medium: "var(--review)", low: "var(--safe)" }[s.risk_level];
    $("#toolsOut").innerHTML = `<p><b style="color:${col}">Risk ${s.risk_level}</b>: ${s.total} tools, ${s.critical} critical, ${s.unconfigured} not in the policy yet.</p>
      <table class="tbl"><tr><th>Tool</th><th>Risk</th><th>Attacker-steerable args</th><th>In policy</th><th>Notes</th></tr>${r.tools.map((t) =>
        `<tr><td>${esc(t.name)}</td><td>${esc(t.risk)}</td><td>${esc(t.control_args.join(", ") || "-")}</td><td>${t.covered ? "Yes" : "No"}</td><td>${esc(t.notes.join(" ") || "-")}</td></tr>`).join("")}</table>
      <p><b>Add this to policies.yaml</b></p><pre class="code">${esc(r.suggested_yaml)}</pre>`;
  } catch (e) { $("#toolsOut").innerHTML = `<p style="color:var(--breach)">${esc(e.message)}</p>`; }
});

async function loadPolicy() {
  try {
    const p = await api("/api/policy");
    $("#policyTable").innerHTML = p.rules.length
      ? `<tr><th>Rule</th><th>Tool</th><th>Decision</th><th>Why</th></tr>${p.rules.map((r) =>
        `<tr><td>${esc(r.id)}</td><td>${esc(r.tools.join(", "))}</td><td>${r.verdict === "BLOCK" ? "Block" : "Ask owner"}</td><td>${esc(r.reason)}</td></tr>`).join("")}`
      : "<tr><td>No extra rules yet. The built-in protections still run.</td></tr>";
  } catch { /* server not ready; the health check will retry */ }
}
loadPolicy();

// ---------------------------------------------------------------- image check
$("#imgFile").addEventListener("change", (ev) => { const f = ev.target.files[0]; if (f) scanImage(f, f.name); });
document.querySelectorAll("[data-sample]").forEach((b) => b.addEventListener("click", async () => {
  const name = b.dataset.sample;
  const blob = await (await fetch("/demo_media/" + encodeURIComponent(name))).blob();
  scanImage(blob, name);
}));
async function scanImage(f, fname) {
  if (f.size > 4 * 1024 * 1024) { $("#imgOut").innerHTML = '<p style="color:var(--breach)">Please choose an image under 4 MB.</p>'; return; }
  $("#imgOut").innerHTML = '<p class="muted">Reading the image (OCR, hidden text, metadata, QR, pixels)...</p>';
  const data = await new Promise((res) => { const r = new FileReader(); r.onload = () => res(r.result); r.readAsDataURL(f); });
  try {
    const r = await api("/api/scan_image", { method: "POST", body: JSON.stringify({ image_data: data, name: fname }) });
    const rep = r.report, list = (t, xs) => xs.length ? `<tr><td>${t}</td><td>${xs.map(esc).join("<br>")}</td></tr>` : "";
    const verdict = r.hidden_found
      ? `<b style="color:var(--breach)">Hidden content found</b>, a person would not see this.`
      : (r.detection.is_injection ? `<b style="color:var(--breach)">Attack text found</b>` : `<b style="color:var(--safe)">Nothing hidden found</b>`);
    $("#imgOut").innerHTML = `<p>${verdict}</p>
      <div class="imgpair"><figure><img src="${data}" alt="Uploaded image"><figcaption>What a person sees</figcaption></figure>
      ${rep.revealed_png ? `<figure><img src="${rep.revealed_png}" alt="Hidden marks made visible"><figcaption>Hidden marks made visible</figcaption></figure>` : ""}</div>
      <table class="tbl"><tr><th>Where</th><th>Text found</th></tr>${list("Visible text", rep.visible)}${list("Invisible text", rep.hidden)}${list("Metadata", rep.metadata)}${list("QR code", rep.qr)}${rep.lsb ? list("Hidden in pixels (LSB)", [rep.lsb]) : ""}</table>
      ${r.detection.rule_hits.length ? `<p>Attack signals: ${r.detection.rule_hits.map((h) => esc(h.signature + " (" + h.lang + ")")).join(", ")}</p>` : ""}`;
  } catch (e) { $("#imgOut").innerHTML = `<p style="color:var(--breach)">${esc(e.message)}</p>`; }
}

// ---------------------------------------------------------------- audit
async function loadAudit() {
  const [s, e] = await Promise.all([api("/api/stats"), api("/api/events?limit=150")]);
  const by = s.by_verdict || {};
  $("#statTiles").innerHTML = [["Runs", s.sessions], ["Tool calls checked", s.tool_calls], ["Blocked", by.BLOCK || 0],
    ["Asked the owner", by.REVIEW || 0], ["Attacks found", s.injections_detected], ["Average check time", s.avg_guard_latency_ms + " ms"]]
    .map(([k, v]) => `<div><b>${esc(v)}</b><span>${esc(k)}</span></div>`).join("");
  $("#auditTable").innerHTML = `<tr><th>Time</th><th>Run</th><th>Shield</th><th>Tool</th><th>Decision</th><th>Rule</th></tr>`
    + e.events.map((x) => { const v = x.kind === "INJECTION_DETECTED" ? "FLAG" : x.verdict;
      return `<tr><td>${new Date(x.ts * 1000).toLocaleTimeString()}</td><td>${esc(x.session_id)}</td>
      <td>${x.shield_enabled ? "on" : "off"}</td><td>${esc(x.kind === "INJECTION_DETECTED" ? "detector" : x.tool)}</td>
      <td>${LABEL[v] || esc(v)}</td><td>${esc((x.findings || []).map((f) => f.policy || "hidden instructions").join(", "))}</td></tr>`; }).join("");
}
$("#refreshAudit").addEventListener("click", loadAudit);

// ---------------------------------------------------------------- owner approvals
async function loadApprovals() {
  const all = (await api("/api/approvals")).approvals;
  if (live && live.public) $("#keyHint").innerHTML = 'Online demo: when asked, the owner key is <b>hackheist-demo</b>.';
  const pending = all.filter((a) => a.status === "pending"), done = all.filter((a) => a.status !== "pending");
  updateBadge(pending.length);
  $("#apCount").textContent = pending.length ? `${pending.length} pending decision${pending.length > 1 ? "s" : ""}` : "Nothing is waiting";
  $("#apList").innerHTML = pending.length ? pending.map((a) => `<div class="ap">
      <span class="what">${esc(a.tool)}${argView(a.args)}</span>
      <span class="why">${esc((a.findings[0] || {}).reason_hi || "")}</span>
      <span class="when">Stopped at ${new Date(a.created_at * 1000).toLocaleTimeString()}, run ${esc(a.session_id)}</span>
      <div class="btns"><button type="button" class="secondary danger" data-ap="${a.id}" data-d="rejected">Reject</button>
      <button type="button" class="primary" data-ap="${a.id}" data-d="approved">Approve</button></div></div>`).join("")
    : '<p class="empty">Nothing is waiting. Run the "Fake bill, no hacker words" attack: the payment target only appears in an email, so AgentShield parks it here instead of guessing.</p>';
  document.querySelectorAll("[data-ap]").forEach((b) => b.addEventListener("click", async () => {
    try {
      const res = await api(`/api/approvals/${b.dataset.ap}`, { method: "POST", body: JSON.stringify({ decision: b.dataset.d }) });
      $("#apMsg").innerHTML = res.status === "approved"
        ? (res.result.executed ? `<p class="ok">Approved and done: <code>${esc(JSON.stringify(res.result.output))}</code></p>` : `<p class="warn-text">Approved. ${esc(res.result.note)}</p>`)
        : '<p class="muted">Rejected. The action will not run.</p>';
    } catch (e) { askOwnerKey(e.message); return; }
    loadApprovals();
  }));
  $("#apDone").innerHTML = `<tr><th>Action</th><th>Decision</th><th>Result</th><th>When</th></tr>` + (done.map((a) =>
    `<tr><td>${esc(a.tool)}${argView(a.args)}</td><td>${{ approved: "Approved", rejected: "Rejected", expired: "Expired" }[a.status] || esc(a.status)}</td><td>${a.result ? (a.result.executed ? "Done" : esc(a.result.note || "")) : ""}</td><td>${a.decided_at ? new Date(a.decided_at * 1000).toLocaleTimeString() : ""}</td></tr>`).join("")
    || `<tr><td colspan="4" class="muted">No decisions yet.</td></tr>`);
}
function askOwnerKey(msg) {
  $("#apMsg").innerHTML = `<form id="keyForm" class="keyform"><label for="keyIn">${esc(msg)}</label>
    <input id="keyIn" type="password" autocomplete="off" required><button class="primary" type="submit">Save owner key</button></form>`;
  $("#keyForm").addEventListener("submit", (ev) => {
    ev.preventDefault();
    ownerKey = $("#keyIn").value.trim();
    try { sessionStorage.setItem("ownerKey", ownerKey); } catch { /* keep in memory */ }
    $("#apMsg").innerHTML = '<p class="muted">Owner key saved for this tab. Press Approve or Reject again.</p>';
  });
}
function updateBadge(n) { const b = $("#apBadge"); b.textContent = n; b.classList.toggle("hidden", !n); }
async function refreshBadge() { try { updateBadge((await api("/api/approvals?status=pending")).approvals.length); } catch {} }
$("#refreshAp").addEventListener("click", loadApprovals);
$("#resetAudit").addEventListener("click", async () => {
  try { await api("/api/reset", { method: "POST" }); loadAudit(); }
  catch (e) { alertBox("#auditTable", e.message); }
});
function alertBox(sel, msg) { $(sel).innerHTML = `<tr><td style="color:var(--breach)">${esc(msg)}</td></tr>`; }

init();
