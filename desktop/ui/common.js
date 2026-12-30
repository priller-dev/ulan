// Shared by both windows: talking to the backend, password prompts, helpers.
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

export { invoke, listen };

export const TYPES = {
  forti: "FortiGate",
  globalprotect: "GlobalProtect",
  openvpn: "OpenVPN",
  tailscale: "Tailscale",
  netbird: "NetBird",
};

// The engine's report, with every list present even if the engine left it out.
export async function getStatus() {
  const r = (await invoke("status")) || {};
  return { statuses: r.statuses || [], overlaps: r.overlaps || [], local: r.local || [] };
}

export const BUSY = ["connecting", "needs input", "reconnecting", "stopping"];

export function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) if (c != null && c !== false && c !== "") e.append(c);
  return e;
}

// look sorts a state into on, busy, failed or off, for colours.
export function look(state) {
  return state === "on" ? "on" : state === "failed" ? "failed" : BUSY.includes(state) ? "busy" : "off";
}

export function dot(state) {
  return el("span", { class: "dot " + look(state), title: state });
}

// The logo: five network nodes making a U. `state` colours and animates it.
export function logo(size, state = "") {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", size);
  svg.setAttribute("height", size);
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", "logo " + (state ? look(state) : ""));
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", "M6 5.9 L6 9.6 M7.5 13.88 L10.5 17.63 M13.5 17.63 L16.5 13.88 M18 9.6 L18 5.9");
  path.setAttribute("stroke-linecap", "round");
  svg.append(path);
  for (const [cx, cy] of [[6, 3.5], [6, 12], [12, 19.5], [18, 12], [18, 3.5]]) {
    const c = document.createElementNS(ns, "circle");
    c.setAttribute("cx", cx); c.setAttribute("cy", cy); c.setAttribute("r", 2.2);
    svg.append(c);
  }
  svg.setAttribute("stroke-width", size > 40 ? 1.5 : 1.7);
  return svg;
}

export function formatBytes(n) {
  if (!n) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(units.length - 1, Math.floor(Math.log10(n) / 3));
  const v = n / 1000 ** i;
  return (v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)) + " " + units[i];
}

// ago turns a time into "2h 14m", "5d 3h" or "just now".
export function ago(since) {
  const s = Math.max(0, Math.floor((Date.now() - new Date(since)) / 1000));
  if (s < 60) return "just now";
  const m = Math.floor(s / 60), h = Math.floor(m / 60), d = Math.floor(h / 24);
  if (d) return `${d}d ${h % 24}h`;
  if (h) return `${h}h ${m % 60}m`;
  return `${m}m`;
}

// The words shown for a state.
export function stateWord(state) {
  return { on: "Connected", off: "Off", failed: "Failed", connecting: "Connecting…", reconnecting: "Reconnecting…",
    stopping: "Disconnecting…", "needs input": "Waiting for you" }[state] || state;
}

let toastTimer;
export function toast(message) {
  let t = document.querySelector(".toast");
  if (!t) document.body.append((t = el("div", { class: "toast" })));
  t.textContent = message;
  t.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add("hidden"), 6000);
}

export const engineDown = (err) => String(err).includes("ENGINE_DOWN");

// windowReady tells the app this window can show questions.
export async function windowReady() {
  await invoke("window_ready");
}

// The backend asks this window for a password while a connection waits.
// handleQuestions shows the engine's questions; it resolves once listening,
// which the app takes as the window being ready for a connect from a link.
export async function handleQuestions() {
  await listen("question", ({ payload: q }) => {
    if (q.kind === "trust-server") return trustDialog(q);
    const input = el("input", { type: "password", autofocus: true });
    const keep = el("input", { type: "checkbox", checked: true });
    const finish = (value) => {
      invoke("answer", { id: q.id, value, remember: keep.checked });
      modal.remove();
    };
    const modal = el("div", { class: "modal" },
      el("div", {},
        el("strong", {}, q.name),
        el("span", {}, q.prompt),
        input,
        el("label", { class: "row" }, keep, "Save in Keychain"),
        el("div", { class: "row" },
          el("span", { class: "grow" }),
          el("button", { onclick: () => finish(null) }, "Cancel"),
          el("button", { class: "primary", onclick: () => finish(input.value) }, "Connect"))));
    input.addEventListener("keydown", (e) => e.key === "Enter" && finish(input.value));
    document.body.append(modal);
    input.focus();
  });
}

// The answer to a trust question is the fingerprint itself, or nothing.
function trustDialog(q) {
  const finish = (value) => {
    document.removeEventListener("keydown", onKey);
    invoke("answer", { id: q.id, value, remember: false });
    modal.remove();
  };
  // Escape cancels, and focus starts on Cancel: a stray Enter must never trust.
  const onKey = (e) => e.key === "Escape" && finish(null);
  const cancel = el("button", { onclick: () => finish(null) }, "Cancel");
  const modal = el("div", { class: "modal" },
    el("div", {},
      el("strong", {}, q.name),
      el("span", {}, q.prompt),
      el("p", { class: "mono" }, q.fingerprint),
      el("div", { class: "row" },
        el("span", { class: "grow" }),
        cancel,
        el("button", { class: "primary", onclick: () => finish(q.fingerprint) }, "Trust and connect"))));
  document.body.append(modal);
  document.addEventListener("keydown", onKey);
  cancel.focus();
}

export async function toggle(s, after) {
  try {
    if (s.state === "off" || s.state === "failed") await invoke("connect", { name: s.name });
    else await invoke("disconnect", { name: s.name });
  } catch (e) {
    if (String(e) !== "cancelled") toast(String(e));
  }
  after();
}
