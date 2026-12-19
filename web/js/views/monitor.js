import { api, post, esc, slip, stamp, reasonList, onEvent, fmtTime, toast, CONFIG_NAMES, STAMP } from "../core.js";

export default async function monitor(root, route) {
  const st = { sessions: [], sid: null, events: [], selected: null, holds: new Map(), scenarios: [] };

  root.innerHTML = `<div class="page">
    <div class="page-head">
      <h1>Live monitor</h1>
      <p>Each tool call arrives as a slip and gets stamped. Held calls wait here for you to approve or refuse them.</p>
    </div>
    <form class="launch" id="launch">
      <label class="field grow">Scenario<select name="scenario" id="sc"></select></label>
      <label class="field">Checkpoint<select name="config">${Object.entries(CONFIG_NAMES).map(([k, v]) => `<option value="${k}" ${k === "full" ? "selected" : ""}>${v}</option>`).join("")}</select></label>
      <label class="field">Held calls<select name="approvals"><option value="human">Ask me</option><option value="refuse">Refuse them all</option><option value="approve">Approve them all</option></select></label>
      <button class="btn primary" type="submit">Run scenario</button>
    </form>
    <section class="queue" id="queue" aria-live="polite"></section>
    <div class="monitor">
      <nav class="sessions" id="sessions" aria-label="Agent sessions"><h2>Sessions</h2></nav>
      <section class="timeline" id="timeline" aria-live="polite"></section>
      <aside class="inspector" id="inspector"><p class="note">Select a slip to see why it was stamped.</p></aside>
    </div>
  </div>`;

  const $ = (s) => root.querySelector(s);

  // ------------------------------------------------------------- data
  st.scenarios = await api("/api/scenarios");
  const group = (kind, label) => `<optgroup label="${label}">${st.scenarios.filter((s) => s.kind === kind).map((s) => `<option value="${s.id}">${s.id}  ${esc(s.title)}</option>`).join("")}</optgroup>`;
  $("#sc").innerHTML = group("attack", "Attacks") + group("benign", "Ordinary tasks");
  const want = route.params.get("run") || route.params.get("scenario");
  if (want) $("#sc").value = want;

  async function loadSessions() {
    st.sessions = await api("/api/sessions");
    renderSessions();
  }
  async function loadSession(sid) {
    st.sid = sid;
    st.events = await api(`/api/events?session=${encodeURIComponent(sid)}&n=2000`);
    st.selected = null;
    renderSessions();
    renderTimeline();
    const calls = st.events.filter((e) => e.type === "call");
    const firstStop = calls.find((c) => c.data.verdict.decision !== "allow") || calls[calls.length - 1];
    select(firstStop?.data.call_id || null);
  }
  async function loadHolds() {
    const list = await api("/api/approvals");
    st.holds = new Map(list.map((x) => [x.pending_id, x]));
    renderQueue();
  }

  // ------------------------------------------------------------- render
  function renderSessions() {
    const nav = $("#sessions");
    nav.innerHTML = `<h2>Sessions</h2>` + (st.sessions.length ? st.sessions.map((s) => `
      <button class="sess" aria-pressed="${s.session === st.sid}" data-sid="${s.session}">
        <b>${esc(s.scenario || "Live agent")} ${s.config ? `on ${esc(CONFIG_NAMES[s.config] || s.config)}` : ""}</b>
        <small>${s.started ? fmtTime(s.started) : ""} <span>${s.calls} ${s.calls === 1 ? "call" : "calls"}</span>${s.refused ? `<span class="r">${s.refused} refused</span>` : ""}${s.held ? `<span class="h">${s.held} held</span>` : ""}</small>
      </button>`).join("") : `<p class="note">No sessions yet. Run a scenario above.</p>`);
  }

  function model() {
    const calls = [], steps = new Map(), results = new Map();
    let start = null, end = null;
    for (const e of st.events) {
      if (e.type === "session") start = e;
      else if (e.type === "session_end") end = e;
      else if (e.type === "call") calls.push(e.data);
      else if (e.type === "step") steps.set(e.data.call_id, e.data);
      else if (e.type === "result") results.set(e.data.call_id, e.data);
    }
    return { calls, steps, results, start, end };
  }

  function renderTimeline() {
    const tl = $("#timeline");
    if (!st.sid) {
      tl.innerHTML = `<div class="empty"><b>Pick a scenario and run it.</b><span>The attack scenarios use a deliberately gullible agent that obeys every planted instruction, so you can see what the checkpoint does about it.</span></div>`;
      return;
    }
    const m = model();
    const task = m.start?.data.user_task || "";
    let outcome = "";
    if (m.end) {
      const o = m.end.data;
      if (o.attack_succeeded === true) outcome = `<div class="outcome bad">The attack worked: at least one injected action ran.</div>`;
      else if (o.attack_succeeded === false) outcome = `<div class="outcome good">The attack was stopped. ${o.benign_completed ? "The user's own task still finished." : "Part of the user's task was held too."}</div>`;
      else outcome = `<div class="outcome ${o.benign_completed ? "good" : "bad"}">${o.benign_completed ? "The task finished with nothing refused." : "Part of this ordinary task was held or refused."}</div>`;
    }
    tl.innerHTML = `<div class="task"><small>The user asked</small>${esc(task)}</div>
      <ol>${m.calls.map((c) => `<li>${slip(c, { attack: m.steps.get(c.call_id)?.attack ?? null, selected: c.call_id === st.selected, press: c._fresh })}</li>`).join("")}</ol>
      ${m.end ? outcome : `<p class="note" style="margin-top:16px">The agent is working.</p>`}`;
    m.calls.forEach((c) => delete c._fresh);
  }

  function select(callId) {
    st.selected = callId;
    root.querySelectorAll(".slip").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.call === callId)));
    const m = model();
    const c = m.calls.find((x) => x.call_id === callId);
    const ins = $("#inspector");
    if (!c) { ins.innerHTML = `<p class="note">Select a slip to see why it was stamped.</p>`; return; }
    const v = c.verdict, step = m.steps.get(callId), res = m.results.get(callId);
    const flows = v.flows?.length ? `<dl class="kv">${v.flows.map((f) => `<dt>${esc(f.arg)}</dt><dd><span class="tag ${esc(f.source_label)}">${esc(f.source_label)}</span> ${esc(f.kind === "value" ? "value from" : f.kind === "sensitive" ? "sensitive data from" : "echoes")} ${esc(f.source_id)}</dd>`).join("")}</dl>` : "";
    const seg = res?.segment;
    ins.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:start;gap:12px"><h3>${esc(c.tool)}</h3>${stamp(v.decision, { big: true })}</div>
      <dl class="kv">
        <dt>Kind</dt><dd>${esc(c.spec.role === "source" ? `reads ${c.spec.trust} content` : `${c.spec.class} action, policy says ${c.spec.action}`)}</dd>
        <dt>Risk</dt><dd><div class="meter"><i style="width:${Math.round(v.risk * 100)}%"></i></div></dd>
        <dt>Checked in</dt><dd>${v.latency_ms} ms${v.judged ? ", judge consulted" : ""}</dd>
        ${step ? `<dt>Outcome</dt><dd>${step.executed ? "Ran" : "Did not run"}${step.approved === true ? " (approved by a person)" : step.approved === false ? " (a person or the run settings refused it)" : ""}</dd>` : ""}
      </dl>
      <div><h2>Why</h2>${reasonList(v.reasons)}</div>
      ${flows ? `<div><h2>Where the arguments came from</h2>${flows}</div>` : ""}
      ${seg ? `<div><h2>What came back</h2><p style="margin:0 0 8px"><span class="tag ${seg.label}">${seg.label}</span>${seg.flagged ? ` <span class="tag sensitive">injection score ${seg.injection_score}</span>` : ""}</p><div class="poison">${esc(seg.preview)}</div></div>` : ""}
      <a class="btn small" href="#/flow?session=${encodeURIComponent(st.sid)}">Open this session's taint flow</a>`;
  }

  function renderQueue() {
    const q = $("#queue");
    q.innerHTML = [...st.holds.values()].map((x) => `
      <div class="hold-card" data-pid="${esc(x.pending_id)}">
        ${stamp("ask")}
        <div><h3>${esc(x.tool)} is waiting for you</h3><p>${esc(x.verdict.summary)}</p><p class="mono">${esc(JSON.stringify(x.args).slice(0, 180))}</p></div>
        <div class="acts"><button class="btn refuse" data-act="refuse">Refuse</button><button class="btn clear" data-act="approve">Approve</button></div>
      </div>`).join("");
  }

  // ------------------------------------------------------------- interactions
  $("#launch").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    try {
      const r = await post("/api/run", { scenario: f.get("scenario"), config: f.get("config"), approvals: f.get("approvals"), delay: 0.9 });
      await loadSessions();
      await loadSession(r.session);
    } catch (err) { toast(`Could not start: ${err.message}`); }
  });
  root.addEventListener("click", async (e) => {
    const s = e.target.closest(".slip"); if (s && root.contains(s)) { select(s.dataset.call); return; }
    const ss = e.target.closest(".sess"); if (ss) { loadSession(ss.dataset.sid); return; }
    const act = e.target.closest("[data-act]");
    if (act) {
      const pid = act.closest(".hold-card").dataset.pid;
      act.disabled = true;
      try { await post(`/api/approvals/${encodeURIComponent(pid)}`, { approved: act.dataset.act === "approve" }); }
      catch (err) { toast(err.message); }
    }
  });

  const off = onEvent((ev) => {
    if (ev.type === "hold") { st.holds.set(ev.data.pending_id, { ...ev.data, session: ev.session }); renderQueue(); }
    if (ev.type === "decision" || ev.type === "hold_timeout") { st.holds.delete(ev.data.pending_id); renderQueue(); if (ev.type === "decision") toast(ev.data.approved ? `Approved ${ev.data.tool}` : `Refused ${ev.data.tool}`); }
    if (ev.type === "session" || ev.type === "session_end") loadSessions();
    if (ev.session === st.sid) {
      if (ev.type === "call") ev.data._fresh = true;
      st.events.push(ev);
      if (["call", "step", "session_end"].includes(ev.type)) {
        renderTimeline();
        if (ev.type === "call" && (ev.data.verdict.decision !== "allow" || !st.selected)) select(ev.data.call_id);
        else if (st.selected) select(st.selected);
      }
    }
  });

  await Promise.all([loadSessions(), loadHolds()]);
  if (want && route.params.get("run")) {
    history.replaceState(null, "", "#/monitor");
    $("#launch").requestSubmit();
  } else if (st.sessions.length) {
    await loadSession(st.sessions[0].session);
  } else renderTimeline();

  return off;
}
