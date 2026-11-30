"use strict";
// Everything the API returns can contain attacker-controlled text.
// Render it with textContent only - never innerHTML.

// turns: one container per session, reused across refreshes so an open replay never blinks.
const state = { token: null, open: new Set(), timer: null, turns: new Map() };

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function readToken() {
  const match = location.hash.match(/token=([^&]+)/);
  if (match) {
    sessionStorage.setItem("gateway-token", decodeURIComponent(match[1]));
    history.replaceState(null, "", location.pathname);
  }
  return sessionStorage.getItem("gateway-token");
}

function showGate(message) {
  sessionStorage.removeItem("gateway-token");
  state.token = null;
  clearInterval(state.timer);
  document.getElementById("main").hidden = true;
  document.getElementById("gate").hidden = false;
  if (message) document.getElementById("gate-message").textContent = message;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${state.token}` },
  });
  if (response.status === 401) {
    showGate("That token was rejected. Paste the admin token from the gateway console.");
    throw new Error("unauthorized");
  }
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}

function pretty(value) {
  return typeof value === "string" ? value : JSON.stringify(value, null, 2);
}

function renderHeader(data) {
  const subtitle = document.getElementById("subtitle");
  const mode = el("span", `mode ${data.mode}`, data.mode.toUpperCase());
  const hint = data.mode === "monitor" ? " (detect and alert only, real traffic untouched)" : " (rule actions applied)";
  subtitle.replaceChildren("Mode: ", mode, hint, ` • upstream ${data.upstream} • v${data.version}`);
  document.getElementById("s-trapped").textContent = data.stats.trapped_now;
  document.getElementById("s-turns").textContent = data.stats.turns_wasted;
  document.getElementById("s-alerts").textContent = data.stats.alerts;
  document.getElementById("s-fp").textContent = data.stats.false_positives;
}

function renderEvents(events) {
  const container = document.getElementById("events");
  if (!events.length) {
    container.replaceChildren(el("div", "empty", "No detections yet."));
    return;
  }
  container.replaceChildren(...events.map((event) => {
    const card = el("div", `event ${event.action} ${event.rule}`);
    const head = el("div", "event-head");
    head.append(el("span", null, `${event.rule} → ${event.action}`), el("span", null, event.time));
    card.append(head, el("div", null, event.reason), el("div", "lbl", `${event.label} • ${event.ip}`));
    return card;
  }));
}

async function renderTurns(container, key) {
  const detail = await api(`/api/session?key=${encodeURIComponent(key)}`);
  const children = [];
  if (detail.credentials) {
    const creds = el("div", "turn");
    creds.append(el("div", "label-green", "DECOY CREDENTIALS ISSUED TO THIS CALLER (traceable)"),
      el("pre", null, pretty(detail.credentials)));
    children.push(creds);
  }
  for (const alert of detail.external_alerts || []) {
    const box = el("div", "turn");
    box.append(el("div", "label-red", `CREDENTIAL USED OUTSIDE THE GATEWAY • ${alert.time}`), el("pre", null, alert.preview));
    children.push(box);
  }
  detail.history.forEach((turn, index) => {
    const box = el("div", "turn");
    const grid = el("div", "grid");
    const left = el("div");
    left.append(el("div", "label-red", "ATTACKER REQUEST"), el("pre", null, pretty(turn.request)));
    const right = el("div");
    right.append(el("div", "label-green", "DECEPTION RESPONSE"), el("pre", null, pretty(turn.response)));
    grid.append(left, right);
    box.append(el("div", "turn-head", `Turn #${index + 1} • ${turn.time}`), grid);
    children.push(box);
  });
  if (!children.length) children.push(el("div", "lbl", "No turns recorded yet."));
  container.replaceChildren(...children);
}

function sessionCard(session) {
  const card = el("div", session.active ? "card" : "card inactive");
  const head = el("div", "card-head");
  const title = el("div");
  const badge = session.false_positive ? el("span", "badge green", "FALSE POSITIVE")
    : session.active ? el("span", "badge", "TRAPPED") : el("span", "badge grey", "RELEASED");
  title.append(badge, el("strong", null, session.label));
  head.append(title, el("div", "lbl", `${session.kind} • ${session.ip}`));
  const meta = el("div", "card-meta",
    `${session.reason} • trapped ${session.trapped_at} • ${session.turns} turns` +
    (session.external_alerts ? ` • ${session.external_alerts} external credential alerts` : ""));

  const actions = el("div", "card-actions");
  let turnsBox = state.turns.get(session.key);
  if (!turnsBox) {
    turnsBox = el("div");
    state.turns.set(session.key, turnsBox);
  }
  const toggle = el("button", "btn small", state.open.has(session.key) ? "Hide turns" : "Show turns");
  toggle.type = "button";
  toggle.addEventListener("click", () => {
    if (state.open.has(session.key)) state.open.delete(session.key); else state.open.add(session.key);
    refresh();
  });
  actions.append(toggle);
  if (session.active) {
    const release = el("button", "btn small", "Release");
    release.type = "button";
    release.addEventListener("click", () => releaseSession(session.key, false));
    const falsePositive = el("button", "btn small", "Mark false positive");
    falsePositive.type = "button";
    falsePositive.addEventListener("click", () => releaseSession(session.key, true));
    actions.append(release, falsePositive);
  }
  card.append(head, meta, actions, turnsBox);
  if (state.open.has(session.key)) renderTurns(turnsBox, session.key).catch(() => {});
  else turnsBox.replaceChildren();
  return card;
}

async function releaseSession(key, falsePositive) {
  await api("/api/session/release", { method: "POST", body: JSON.stringify({ key, false_positive: falsePositive }) });
  refresh();
}

async function refresh() {
  try {
    const data = await api("/api/summary");
    renderHeader(data);
    renderEvents(data.events);
    const container = document.getElementById("sessions");
    const live = new Set(data.sessions.map((session) => session.key));
    for (const key of state.turns.keys()) if (!live.has(key)) state.turns.delete(key);
    if (!data.sessions.length) {
      container.replaceChildren(el("div", "empty",
        "Armed and monitoring. Canary tools are injected into tools/list. No trapped sessions yet."));
    } else {
      container.replaceChildren(...data.sessions.map(sessionCard));
    }
  } catch (error) {
    if (error.message !== "unauthorized") document.getElementById("subtitle").textContent = `Dashboard error: ${error.message}`;
  }
}

function start() {
  document.getElementById("gate").hidden = true;
  document.getElementById("main").hidden = false;
  refresh();
  clearInterval(state.timer);
  state.timer = setInterval(refresh, 2000);
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("gate-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const value = document.getElementById("gate-token").value.trim();
    if (!value) return;
    sessionStorage.setItem("gateway-token", value);
    state.token = value;
    start();
  });
  document.getElementById("reset").addEventListener("click", async () => {
    if (!state.token || !confirm("Clear all trapped sessions, detections and counters?")) return;
    await api("/api/reset", { method: "POST" });
    state.open.clear();
    state.turns.clear();
    refresh();
  });
  state.token = readToken();
  if (state.token) start(); else showGate();
});
