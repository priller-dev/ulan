import { invoke, listen, el, dot, logo, look, toast, TYPES, BUSY, engineDown, windowReady, handleQuestions, toggle, getStatus, formatBytes, ago, stateWord } from "./common.js";
import { setupPanel, checkOf, fixFor, outputFor, WIZARD_TYPES } from "./setup.js";
import { opensWizard, blocksApp } from "./setuprules.js";

const TUNNELS = ["forti", "globalprotect", "openvpn"];
const SERVICES = ["tailscale", "netbird"];

// Form fields; `types` lists the VPN types that use each one.
const FIELDS = [
  { key: "server", label: "Server", types: ["forti", "globalprotect"], placeholder: "vpn.company.com or vpn.company.com:10443" },
  { key: "config", label: "Config file (.ovpn)", types: ["openvpn"], file: ["ovpn", "conf"] },
  { key: "user", label: "User name", types: TUNNELS },
  { key: "password", label: "Password", types: TUNNELS, secret: "password", help: "Saved only in your Keychain. Leave empty to be asked when connecting." },
  { key: "cert", label: "Client certificate", types: ["forti", "globalprotect"], file: ["p12", "pfx", "pem", "crt"] },
  { key: "key_locked", label: "The certificate or key has a password", types: TUNNELS, check: true },
  { key: "key_password", label: "Certificate password", types: TUNNELS, secret: "key-password", showIf: "key_locked" },
  { key: "account", label: "Account", types: ["tailscale"], choices: true, help: "Leave empty to use whichever account is active." },
  { key: "account", label: "Profile", types: ["netbird"], choices: true, help: "Leave empty to use the active NetBird profile." },
  { key: "traffic", label: "Traffic", types: TUNNELS, options: [["", "All traffic, as the server asks"], ["split", "Only office networks"]],
    help: "“Only office networks” keeps your normal internet direct. Sites that only accept the office address then need “Also route”." },
  { key: "extra_routes", label: "Also route these networks", types: TUNNELS, list: true, placeholder: "203.0.113.7/32, 10.20.0.0/16",
    help: "Sent through this VPN in either mode." },
  { key: "key", label: "Private key (if separate)", types: ["forti", "globalprotect"], file: ["pem", "key"], advanced: true },
  { key: "gateway", label: "Gateway (GlobalProtect) or realm (Forti)", types: ["forti", "globalprotect"], advanced: true },
  { key: "server_cert", label: "Trusted server fingerprint", types: ["forti", "globalprotect"], placeholder: "pin-sha256:…", advanced: true,
    help: "Only for servers with a private certificate. The error message shows the value to ask your admin about." },
  { key: "check", label: "Check address", types: TUNNELS, placeholder: "10.0.0.10:443", advanced: true,
    help: "Something that only answers inside the VPN. With it, “on” means traffic really works." },
  { key: "match_domains", label: "Domains to look up through the VPN", types: TUNNELS, list: true, placeholder: "corp.example, intranet.lan", advanced: true },
];

let report = { statuses: [], overlaps: [], local: [] }, profiles = [];
let selected = null, editing = null, down = false;
let view = null; // the details of the selected VPN, kept between refreshes
let setup = null, panel = null; // the setup state, and the wizard or Setup view when open
const traffic = {}; // name → { rx, tx, t, rxRate, txRate }

const $ = (id) => document.getElementById(id);
const OK_LINE = /Initialization Sequence Completed|connected|established|Running/i;

async function refresh() {
  const was = down;
  try {
    [report, profiles] = await Promise.all([getStatus(), invoke("profiles").then((p) => p || [])]);
    down = false;
  } catch (e) {
    down = engineDown(e);
    if (!down) toast(String(e));
  }
  measure();
  // also once a form closes while the engine is still down
  if (was !== down || (down && !panel && !editing)) await checkSetup();
  render();
}

// checkSetup opens the wizard when the engine is missing, stopped or older,
// or this Mac was never set up.
async function checkSetup() {
  try { setup = await invoke("setup_state"); } catch (e) { return toast(String(e)); }
  if (panel) return panel.redraw(true);
  if (opensWizard(setup.mode, !!editing)) openSetup(true);
}

function openSetup(full) {
  if (panel) panel.close();
  editing = null;
  panel = setupPanel(setup, { full, connected: () => report.statuses.filter((s) => s.state === "on").length, onFinish: () => { panel = null; view = null; refresh(); } });
  render();
}

// measure works out traffic rates from the change since the last report.
function measure() {
  const now = Date.now();
  for (const s of report.statuses) {
    const was = traffic[s.name];
    if (s.state !== "on" || !s.rx_bytes) { delete traffic[s.name]; continue; }
    const t = { rx: s.rx_bytes, tx: s.tx_bytes || 0, t: now, rxRate: null, txRate: null };
    if (was && was.rx <= t.rx && now > was.t) {
      const dt = (now - was.t) / 1000;
      t.rxRate = (t.rx - was.rx) / dt;
      t.txRate = (t.tx - was.tx) / dt;
    }
    traffic[s.name] = t;
  }
}

function statusOf(name) {
  return report.statuses.find((s) => s.name === name);
}

const busy = (s) => s.state === "on" || BUSY.includes(s.state);
const switchFor = (s) => el("button", {
  class: "switch" + (s.state === "on" ? " on" : BUSY.includes(s.state) ? " busy" : ""),
  title: busy(s) ? "Disconnect" : "Connect",
  onclick: (e) => { e.stopPropagation(); flip(s); },
});

function flip(s) {
  toggle(s, refresh);
  setTimeout(refresh, 300);
}

// The sub line of a VPN in a list.
function subLine(s) {
  if (s.state === "on") return s.interface ? [s.interface, ...(s.addresses || []).slice(0, 1)].join(" · ") : "Connected";
  if (s.state === "failed") return "Failed" + (s.detail ? " · " + s.detail : "");
  if (BUSY.includes(s.state)) return s.detail || stateWord(s.state);
  return TYPES[s.type] || s.type;
}

function render() {
  const on = report.statuses.filter((s) => s.state === "on").length;
  $("summary").textContent = report.statuses.length ? `${on} of ${report.statuses.length} connected` : "";
  const items = report.statuses.map((s) =>
    el("div", { class: "item" + (s.name === selected && !editing ? " selected" : ""), onclick: () => { selected = s.name; editing = null; onDrop = null; render(); } },
      dot(s.state),
      el("div", { class: "grow" }, el("div", { class: "name" }, s.name), el("div", { class: "sub" }, subLine(s))),
      switchFor(s)));
  if (editing && !editing.name) items.unshift(draftItem());
  $("list").replaceChildren(...items);
  const lan = report.local[0];
  $("local").replaceChildren(
    lan ? el("span", {}, `This Mac · ${lan.subnets[0]} on ${lan.interface}`) : null,
    el("span", { class: "row" }, el("span", { class: "grow" }, down ? "Engine not running" : "Engine running"),
      el("button", { class: "link", onclick: async () => { await checkSetup(); if (!panel) openSetup(false); } }, "Setup")));

  const content = $("content");
  if (panel) {
    if (!content.contains(panel.root)) content.replaceChildren(panel.root);
    return;
  }
  if (editing) return; // the form keeps its own state; saving says if the engine is down
  if (down) { view = null; return content.replaceChildren(engineHelp()); }
  const s = selected && statusOf(selected);
  if (!s) { view = null; return content.replaceChildren(overview()); }
  if (!view || view.name !== s.name) {
    view = details(s);
    content.replaceChildren(view.root);
    view.load();
  }
  view.update(s);
}

// While the form adds a VPN, a dashed row stands in for it.
const draftItem = () => el("div", { class: "item draft" }, el("span", { class: "dot new" }),
  el("div", { class: "grow" }, el("div", { class: "name" }, editing.draftName || "new VPN"), el("div", { class: "sub" }, "New · " + (TYPES[editing.type] || ""))));

function engineHelp() {
  return el("div", { class: "empty" }, el("div", {},
    logo(56, "off"),
    el("h2", {}, "The engine is not running"),
    el("p", { class: "muted" }, "It needs administrator rights to change routes."),
    el("button", { class: "primary", onclick: () => checkSetup().then(() => panel || openSetup(true)) }, "Set it up")));
}

// groupOverlaps merges the overlaps of each pair into one, listing every
// clashing network of both sides.
function groupOverlaps(list) {
  const groups = new Map();
  for (const o of list) {
    const key = JSON.stringify([o.a, o.b, o.live]);
    const g = groups.get(key) || { a: o.a, b: o.b, live: o.live, aNets: [], bNets: [] };
    if (!g.aNets.includes(o.a_net)) g.aNets.push(o.a_net);
    if (!g.bNets.includes(o.b_net)) g.bNets.push(o.b_net);
    groups.set(key, g);
  }
  return [...groups.values()];
}

function overlapBanners(list) {
  return groupOverlaps(list).map((o) => el("div", { class: "banner" + (o.live ? " bad" : "") },
    el("strong", {}, o.live ? "Overlap now: " : "Possible overlap: "),
    `${o.a} `, el("span", { class: "mono" }, o.aNets.join(", ")), ` and ${o.b} `, el("span", { class: "mono" }, o.bNets.join(", ")),
    o.live ? ". Traffic for these addresses goes to only one of them." : ", if both are on."));
}

function overview() {
  if (report.statuses.length === 0)
    return el("div", { class: "empty" }, el("div", {}, logo(56, "off"), el("h2", {}, "No VPNs yet"), el("p", { class: "muted" }, "Add your first one."),
      el("button", { class: "primary", onclick: () => openForm() }, "Add VPN")));
  const on = report.statuses.filter((s) => s.state === "on");
  return el("div", { class: "overview", style: "display:flex;flex-direction:column;gap:14px" },
    el("h1", {}, on.length ? `${on.length} connected` : "Nothing connected"),
    el("p", { class: "muted", style: "margin:0" }, "Select a VPN to see its tunnel, routes and output."),
    ...overlapBanners(report.overlaps),
    ...report.statuses.map((s) => el("div", { class: "ovrow", onclick: () => { selected = s.name; render(); } },
      dot(s.state),
      el("div", { class: "grow" }, el("div", { style: "font-size:14px;font-weight:500" }, s.name), el("div", { class: "muted", style: "font-size:12px" }, subLine(s))),
      switchFor(s))));
}

function mode(s) {
  if (SERVICES.includes(s.type)) return "mesh";
  if (s.full_tunnel) return "all traffic";
  return s.routes?.length ? "office networks only" : "";
}

// facts lists the cards for a VPN; a card with nothing to say for its type is left out.
function facts(s) {
  const on = s.state === "on";
  const svc = SERVICES.includes(s.type);
  const p = profiles.find((x) => x.name === s.name) || {};
  const tr = traffic[s.name];
  const dash = "—";
  const cards = [
    { k: "Tunnel interface", v: s.interface || dash, s: s.mtu ? `MTU ${s.mtu}` : on ? "" : "appears when on" },
    { k: "Address", v: (s.addresses || [])[0] || dash, s: s.interface && s.addresses?.length ? `on ${s.interface}` : "" },
    !svc && { k: "Server", v: p.server || s.server_addr || dash,
      s: p.server && s.server_addr ? s.server_addr : p.config ? "from " + p.config.split("/").pop() : "" },
    !svc && { k: "Connected for", v: on && s.since ? ago(s.since) : dash, s: `reconnects today: ${s.reconnects || 0}` },
    !svc && { k: "DNS", v: (s.dns || []).join(", ") || dash, s: s.domains?.length ? "for " + s.domains.join(", ") : s.dns?.length ? "all names" : "" },
    { k: "Traffic", v: on && tr && tr.rxRate !== null ? `↓ ${formatBytes(tr.rxRate)}/s` : dash, s: on && tr ? (tr.txRate !== null ? `↑ ${formatBytes(tr.txRate)}/s · ` : "") + `${formatBytes(tr.rx)} in` : "" },
    !svc && { k: "Encryption", v: s.cipher || dash, s: s.tls || "" },
    { k: "Route mode", v: mode(s) ? mode(s)[0].toUpperCase() + mode(s).slice(1) : dash,
      s: s.full_tunnel ? "local network stays local" : s.routes?.length ? `${s.routes.length} network${s.routes.length > 1 ? "s" : ""}` : "" },
  ];
  return cards.filter(Boolean).map((c) => el("div", { class: "fact" },
    el("span", { class: "k" }, c.k), el("span", { class: "v", title: c.v }, c.v), el("span", { class: "s", title: c.s }, c.s)));
}

// details builds the view of one VPN. update refreshes it from a new status;
// the output panel inside it keeps its lines and scroll position.
function details(first) {
  const name = first.name;
  const badge = el("div", { class: "badge" });
  const title = el("h1", {}, name);
  const kind = el("div", { class: "kind" });
  const state = el("div", { class: "state" });
  const why = el("div", { class: "why" });
  const go = el("button", {});
  const edit = el("button", { onclick: () => openForm(profiles.find((p) => p.name === name)) }, "Edit");
  const banners = el("div", { style: "display:grid;gap:8px" });
  const cards = el("div", { class: "facts" });
  const chips = el("div", { class: "chips" });
  const out = el("div", { class: "out" });
  const caret = el("span", { class: "caret" });
  const lines = [];
  let lastSeq = -1, tab = "all", current = first, loading = false;

  const tabs = [["all", "Output"], ["engine", "Ulan events"]].map(([id, label]) => {
    const b = el("button", { class: "tab" + (id === tab ? " active" : ""), onclick: () => {
      tab = id;
      tabs.forEach((t) => t.classList.toggle("active", t === b));
      paint(true);
    } }, label);
    return b;
  });

  const lineEl = (l, fresh) => {
    const ok = l.kind === "program" && l.level === "info" && OK_LINE.test(l.text);
    const cls = l.kind === "engine" ? "engine" : l.level !== "info" ? l.level : ok ? "ok" : "";
    const t = new Date(l.time).toLocaleTimeString([], { hour12: false });
    return el("div", { class: `line ${cls}${fresh ? " fresh" : ""}` }, el("span", { class: "t" }, t), l.text);
  };
  const shown = (l) => tab === "all" || l.kind === "engine";
  const atBottom = () => out.scrollTop + out.clientHeight >= out.scrollHeight - 24;
  const placeCaret = () => { if (BUSY.includes(current.state)) out.append(caret); else caret.remove(); };

  // paint redraws the panel; with `all` it rebuilds, else it adds `added`.
  function paint(all, added = []) {
    const pinned = all || atBottom();
    if (all) {
      const ls = lines.filter(shown);
      out.replaceChildren(...(ls.length ? ls.map((l) => lineEl(l, false))
        : [el("div", { class: "empty-out" }, "No output yet. It shows up here when the VPN connects.")]));
    } else {
      out.querySelector(".empty-out")?.remove();
      out.append(...added.filter(shown).map((l) => lineEl(l, true)));
      const ls = out.querySelectorAll(".line");
      for (let i = 0; i < ls.length - 500; i++) ls[i].remove();
    }
    placeCaret();
    if (pinned) out.scrollTop = out.scrollHeight;
  }

  async function load() {
    if (loading) return;
    loading = true;
    try {
      const got = await invoke("output", { name, after: lastSeq >= 0 ? lastSeq : null });
      if (got.length) {
        lastSeq = got[got.length - 1].seq;
        lines.push(...got);
        if (lines.length > 500) lines.splice(0, lines.length - 500);
        paint(lines.length === got.length, got);
      } else if (lastSeq < 0) {
        paint(true);
      }
    } catch (e) {
      if (!engineDown(e)) console.warn(e);
    } finally {
      loading = false;
    }
  }

  const copy = el("button", { class: "small ghost", onclick: async () => {
    await navigator.clipboard.writeText(lines.filter(shown).map((l) => `${new Date(l.time).toLocaleTimeString([], { hour12: false })}  ${l.text}`).join("\n"));
    toast("Copied");
  } }, "Copy");
  const full = el("button", { class: "small ghost", onclick: () => invoke("open_log").catch((e) => toast(String(e))) }, "Full log");

  const root = el("div", { style: "display:flex;flex-direction:column;gap:16px;flex:1;min-height:0" },
    el("div", { class: "hero" }, badge,
      el("div", { class: "grow", style: "display:flex;flex-direction:column;gap:4px" }, title, kind, state, why),
      go, edit),
    banners, cards, chips,
    el("div", { class: "console" },
      el("div", { class: "bar" }, ...tabs, el("span", { class: "grow" }), copy, full),
      out));

  function update(s) {
    current = s;
    const lk = look(s.state);
    badge.replaceChildren(logo(50, s.state));
    kind.textContent = [TYPES[s.type] || s.type, mode(s)].filter(Boolean).join(" · ");
    state.className = "state " + lk;
    state.textContent = stateWord(s.state) + (s.state === "on" && s.since ? " · " + ago(s.since) : "");
    why.textContent = s.state === "failed" || s.state === "needs input" || (BUSY.includes(s.state) && s.detail) ? s.detail || "" : "";
    go.className = busy(s) ? "stop" : "primary";
    go.textContent = busy(s) ? "Disconnect" : "Connect";
    go.onclick = () => flip(s);
    const mine = report.overlaps.filter((o) => o.a === s.name || o.b === s.name);
    banners.replaceChildren(...overlapBanners(mine));
    cards.replaceChildren(...facts(s));
    const clash = new Set(mine.map((o) => (o.a === s.name ? o.a_net : o.b_net)));
    chips.replaceChildren(
      el("span", { class: "label", style: "padding:0;margin-right:4px" }, s.routes_known ? "Routes (last time)" : "Routes"),
      ...(s.routes?.length ? s.routes.map((n) => el("span", { class: "chip" + (clash.has(n) ? " clash" : "") }, n))
        : [el("span", { class: "muted", style: "font-size:12px" }, "Shown after the first connection.")]),
      ...(s.kept_outside?.length ? [el("span", { class: "label", style: "padding:0 0 0 8px", title: "These stay outside the VPN" }, "Kept outside"),
        ...s.kept_outside.map((n) => el("span", { class: "chip out" }, n))] : []));
    placeCaret();
  }

  return { name, root, update, load };
}

// The output panel asks for new lines once a second while it can be seen.
setInterval(() => {
  if (view && !editing && !down && document.visibilityState === "visible") view.load();
}, 1000);

const TYPE_HINTS = { openvpn: ".ovpn file", globalprotect: "Palo Alto", forti: "FortiGate SSL", tailscale: "uses its app", netbird: "uses its app" };
const TYPE_ORDER = ["openvpn", "globalprotect", "forti", "tailscale", "netbird"];
// Shown in the form's main column; the rest go under "More options".
const BASIC = new Set(["server", "config", "user", "password", "account", "traffic"]);

const slugify = (s) => String(s || "").toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "");

let onDrop = null; // the open form's handler for a dropped file
window.__TAURI__.webview?.getCurrentWebview?.().onDragDropEvent((e) => { if (editing) onDrop?.(e.payload); });

async function openForm(profile) {
  if (panel?.full && blocksApp(panel.mode)) return toast("Finish setting up first");
  if (panel) { panel.close(); panel = null; }
  const original = profile?.name;
  editing = profile || { type: "openvpn" };
  selected = original || null;
  view = null;
  const data = { ...editing };
  for (const f of FIELDS) if (f.list) data[f.key] = (editing[f.key] || []).join(", ");
  let named = !!original, more = false, peek = null;
  render();

  const content = $("content");
  const nameInput = el("input", { value: data.name || "", placeholder: "office", oninput: () => { named = true; changed(); } });
  const nameHelp = el("span", { class: "help" });
  const types = el("div", { class: "types" });
  const notice = el("div", { class: "notice" });
  const fields = el("div", { class: "fields" });

  // paintNotice says when the chosen type's program is missing or not working,
  // with the same fix as Setup.
  async function paintNotice(refetch) {
    if (refetch) { try { setup = await invoke("setup_state"); } catch { /* keep the last state */ } }
    const c = setup && WIZARD_TYPES.includes(data.type) ? checkOf(setup, data.type) : null;
    if (!c || c.status === "ok") return notice.replaceChildren();
    const name = TYPES[data.type];
    const text = c.status === "login" ? `${name} isn't logged in on this Mac.`
      : c.status === "missing" ? `${name} needs ${c.name === "tailscale" ? "the Tailscale app" : c.name}, which isn't installed.`
        : `${c.name} doesn't work: ${c.detail || "unknown error"}`;
    notice.replaceChildren(el("div", { class: "banner row" }, el("span", { class: "grow" }, text), fixFor(c, setup, paintNotice)),
      outputFor(c.name) || "");
  }
  const preview = el("div", { class: "box" });
  const go = el("button", { type: "button", class: "primary go", onclick: () => save(true) }, "Save and connect");

  const suggest = (name) => { if (!named && name) nameInput.value = slugify(name); };
  // changed refreshes everything that follows the form's values.
  function changed() {
    const n = nameInput.value.trim() || "new VPN";
    if (editing && !original) { editing.draftName = nameInput.value.trim(); editing.type = data.type; }
    document.querySelectorAll(".item.draft .name").forEach((e) => (e.textContent = n));
    document.querySelectorAll(".item.draft .sub").forEach((e) => (e.textContent = "New · " + TYPES[data.type]));
    paintPreview();
  }

  function paintTypes() {
    types.replaceChildren(...TYPE_ORDER.map((t) => el("button", {
      type: "button", class: "tcard" + (t === data.type ? " active" : ""), disabled: !!original && t !== data.type,
      onclick: () => { if (data.type !== t) { data.type = t; peek = null; if (!named) nameInput.value = ""; build(); } },
    }, el("b", {}, TYPES[t]), el("span", {}, TYPE_HINTS[t]))));
  }

  async function build() {
    paintTypes();
    paintNotice();
    if (!original) paintNotice(true);
    const t = data.type;
    const mine = FIELDS.filter((f) => f.types.includes(t));
    const parts = [el("label", { class: "field" }, "Name", nameInput, nameHelp)];
    nameHelp.textContent = (original ? "" : `Filled in from the ${t === "openvpn" ? "config file" : SERVICES.includes(t) ? "account" : "server name"}. `) +
      "Lowercase, also used by the ulan command.";
    if (t === "openvpn") parts.push(dropZone());
    if (mine.some((f) => f.key === "server")) {
      const f = FIELDS.find((x) => x.key === "server");
      const input = el("input", { class: "mono", value: data.server || "", placeholder: f.placeholder,
        oninput: (e) => { data.server = e.target.value; suggest(e.target.value.split(/[.:]/)[0]); changed(); } });
      parts.push(el("label", { class: "field" }, "Server", input));
    }
    const user = mine.find((f) => f.key === "user"), pass = mine.find((f) => f.key === "password");
    if (user) parts.push(el("div", { class: "pair" }, await field(user, data, original), await field(pass, data, original)));
    const acct = mine.find((f) => f.key === "account");
    if (acct) parts.push(await accountPicker(acct));
    if (mine.some((f) => f.key === "traffic")) parts.push(trafficToggle());
    const adv = mine.filter((f) => !BASIC.has(f.key));
    if (adv.length) {
      const box = el("div", { class: "adv" + (more ? "" : " hidden") });
      for (const f of adv) box.append(await field(f, data, original));
      const toggleMore = el("button", { type: "button", class: "more", onclick: () => {
        more = !more; box.classList.toggle("hidden", !more); toggleMore.textContent = more ? "▾ Fewer options" : "▸ More options";
      } }, more ? "▾ Fewer options" : "▸ More options");
      parts.push(toggleMore, box);
    }
    fields.replaceChildren(...parts);
    showIfs();
    changed();
  }

  const showIfs = () => fields.querySelectorAll("[data-show-if]").forEach((n) => n.classList.toggle("hidden", !data[n.dataset.showIf]));
  fields.addEventListener("change", () => { showIfs(); changed(); });
  fields.addEventListener("input", () => paintPreview());

  function dropZone() {
    const title = el("b", {}), sub = el("small", {});
    const icon = el("span", {});
    icon.innerHTML = '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/></svg>';
    const zone = el("button", { type: "button", class: "drop", onclick: async () => {
      const path = await window.__TAURI__.dialog.open({ multiple: false, filters: [{ name: "OpenVPN config", extensions: ["ovpn", "conf"] }] });
      if (path) use(path);
    } }, icon, el("span", {}, title, sub));
    const paint = () => {
      zone.classList.toggle("done", !!data.config);
      title.textContent = data.config ? data.config.split("/").pop() : "Drop your .ovpn file here, or click to choose";
      sub.textContent = peek ? [peek.server && `Server ${peek.server}`, `${peek.proto.toUpperCase()} ${peek.port}`, peek.password ? "asks for a password" : "no password"].filter(Boolean).join(" · ")
        : data.config ? data.config : "Ulan reads the server and login type from it";
    };
    const use = async (path) => {
      data.config = path;
      try { peek = await invoke("peek_ovpn", { path }); suggest(peek.name); } catch (e) { peek = null; toast(String(e)); }
      paint(); changed();
    };
    onDrop = (p) => {
      if (p.type === "over" || p.type === "enter") zone.classList.add("over");
      else zone.classList.remove("over");
      if (p.type === "drop" && p.paths?.length) use(p.paths[0]);
    };
    if (data.config && !peek) invoke("peek_ovpn", { path: data.config }).then((v) => { peek = v; paint(); changed(); }).catch(() => {});
    paint();
    return el("div", { class: "field" }, "Config file", zone);
  }

  async function accountPicker(f) {
    let opts = [];
    const help = el("span", { class: "help" }, `Found by asking the ${TYPES[data.type]} app on this Mac. No login needed here.`);
    try { opts = await invoke("choices", { kind: data.type }); } catch (e) { help.textContent = String(e); }
    const all = [{ value: "", label: `Active ${f.label.toLowerCase()}`, sub: "whichever is in use when connecting" },
      ...opts.map((o) => ({ value: o.value, label: o.label, sub: o.value !== o.label ? o.value : "" }))];
    if (data.account && !all.some((o) => o.value === data.account)) all.push({ value: data.account, label: data.account, sub: "not found now" });
    const box = el("div", { class: "pickers" });
    const paint = () => box.replaceChildren(...all.map((o) => el("button", { type: "button", class: "pick" + ((data.account || "") === o.value ? " active" : ""),
      onclick: () => { data.account = o.value; paint(); changed(); } },
      el("span", { class: "radio" }), el("span", {}, o.label, o.sub ? el("small", {}, o.sub) : null))));
    paint();
    suggest(data.type === "tailscale" ? "tailnet" : "netbird");
    return el("div", { class: "field" }, f.label, box, help);
  }

  function trafficToggle() {
    const f = FIELDS.find((x) => x.key === "traffic");
    const seg = el("div", { class: "seg" });
    const paint = () => seg.replaceChildren(...[["", "All traffic"], ["split", "Only office networks"]].map(([v, label]) =>
      el("button", { type: "button", class: (data.traffic || "") === v ? "active" : "", onclick: () => { data.traffic = v; paint(); changed(); } }, label)));
    paint();
    return el("div", { class: "field" }, "Traffic", seg, el("span", { class: "help" }, f.help));
  }

  function paintPreview() {
    const t = data.type, n = nameInput.value.trim() || "this VPN";
    const svc = SERVICES.includes(t), split = data.traffic === "split";
    const lan = report.local[0];
    const says = svc
      ? [["#4ADE80", `Turns ${TYPES[t]} on and off for you, using its own app.`], ["#4ADE80", `Routes and DNS stay as ${TYPES[t]} sets them.`]]
      : [
        ["#93C5FD", split ? `Only the office networks go through ${n}. Your normal internet stays direct.` : `Traffic goes through ${n} as the server asks: all of it, or only its networks.`],
        lan && ["#93C5FD", `Your local network (${lan.subnets[0]}) stays local.`],
        data.extra_routes && ["#93C5FD", `Also through ${n}: ${data.extra_routes}.`],
        ["#FBBF24", data.password ? "The password goes to your Keychain." : data.passwordSaved ? "The saved password is used from your Keychain." : "You are asked for the password when connecting, and can save it then."],
        ["#FBBF24", "If the connection drops, Ulan reconnects up to 2 times."],
      ];
    const internet = svc || split ? 'stroke="#3A4766" stroke-dasharray="2 4"' : 'class="flow" stroke="#4C6FFF"';
    const svg = el("div", {});
    svg.innerHTML = `<svg width="218" height="64" viewBox="0 0 218 64" font-family="-apple-system, sans-serif">
      <rect x="1" y="16" width="46" height="32" rx="8" fill="#121A2B" stroke="#3A4766"/><text x="24" y="36" text-anchor="middle" fill="#B6C2D4" font-size="10">Mac</text>
      <line x1="48" y1="32" x2="86" y2="32" class="flow" stroke="#4C6FFF" stroke-width="2"/>
      <rect x="87" y="12" width="44" height="40" rx="11" fill="#17204A" stroke="#4C6FFF"/><text x="109" y="36" text-anchor="middle" fill="#E6EAF2" font-size="10">VPN</text>
      <line x1="132" y1="32" x2="170" y2="14" class="flow" stroke="#4C6FFF" stroke-width="2"/>
      <line x1="132" y1="32" x2="170" y2="50" ${internet} stroke-width="2"/>
      <rect x="171" y="2" width="46" height="24" rx="6" fill="#121A2B" stroke="#3A4766"/><text x="194" y="18" text-anchor="middle" fill="#B6C2D4" font-size="9">${svc ? "peers" : "office"}</text>
      <rect x="171" y="38" width="46" height="24" rx="6" fill="#121A2B" stroke="#3A4766"/><text x="194" y="54" text-anchor="middle" fill="#B6C2D4" font-size="9">internet</text></svg>`;
    preview.replaceChildren(svg, ...says.filter(Boolean).map(([c, text]) => el("div", { class: "say" }, el("i", { style: `color:${c}` }, "●"), el("span", {}, text))));
  }

  async function save(connectAfter) {
    const p = { name: nameInput.value.trim(), type: data.type };
    for (const f of FIELDS) {
      if (!f.types.includes(data.type) || f.secret) continue;
      const v = data[f.key];
      if (f.list) { const d = String(v || "").split(",").map((x) => x.trim()).filter(Boolean); if (d.length) p[f.key] = d; }
      else if (f.check) { if (v) p[f.key] = true; }
      else if (v) p[f.key] = String(v).trim();
    }
    try {
      await invoke("save_profile", { profile: p, oldName: original || null, password: data.password || null, keyPassword: data.key_password || null });
    } catch (e) { return toast(String(e)); }
    if (connectAfter) {
      go.disabled = true;
      go.replaceChildren(el("span", { class: "spin" }), "Connecting…");
      try {
        await invoke("connect", { name: p.name });
        go.classList.add("done");
        go.replaceChildren("✓ Connected");
        await new Promise((r) => setTimeout(r, 900));
      } catch (e) {
        if (String(e) !== "cancelled") toast(String(e));
      }
    } else toast("Saved");
    onDrop = null;
    editing = null; selected = p.name;
    refresh();
  }
  async function remove() {
    if (!confirm(`Delete ${original}? Its saved passwords and output are removed too.`)) return;
    try { await invoke("delete_profile", { name: original }); onDrop = null; editing = null; selected = null; refresh(); } catch (e) { toast(String(e)); }
  }
  async function forget() {
    await invoke("forget_secrets", { name: original });
    toast("Saved passwords removed");
  }
  const cancel = () => { onDrop = null; editing = null; render(); };

  content.replaceChildren(
    el("div", { class: "formhead" }, el("h1", {}, original ? `Edit ${original}` : "Add a VPN"),
      el("span", { class: "muted" }, original ? "Changes apply the next time it connects." : "Pick the kind, fill in what it asks for. Nothing connects until you say so.")),
    types,
    notice,
    el("form", { class: "formbody", onsubmit: (e) => { e.preventDefault(); save(false); } }, fields,
      el("div", { class: "preview" }, el("span", { class: "label", style: "padding:0" }, "What will happen"), preview)),
    el("div", { class: "formfoot" },
      original ? el("button", { type: "button", class: "danger", onclick: remove }, "Delete") : null,
      original ? el("button", { type: "button", class: "ghost", onclick: forget }, "Forget saved passwords") : null,
      el("span", { class: "grow muted", style: "font-size:12px" }, original || SERVICES.includes(data.type) ? "" : "Passwords go only to your Keychain."),
      el("button", { type: "button", class: "ghost", onclick: cancel }, "Cancel"),
      el("button", { type: "button", onclick: () => save(false) }, "Save"),
      go));
  await build();
  if (!original) nameInput.focus();
}

async function field(f, data, original) {
  const help = f.help && !["traffic"].includes(f.key) ? el("span", { class: "help" }, f.help) : null;
  const set = (v) => (data[f.key] = v);
  if (f.check) {
    const box = el("input", { type: "checkbox", checked: !!data[f.key], onchange: (e) => set(e.target.checked) });
    return el("label", { class: "field check wide" }, box, f.label);
  }
  const input = el("input", { type: f.secret ? "password" : "text", class: f.file || f.list || f.key === "server_cert" || f.key === "check" ? "mono" : "",
    value: f.secret ? "" : data[f.key] || "", placeholder: f.placeholder || "", oninput: (e) => set(e.target.value) });
  if (f.secret) input.placeholder = "Kept in your Keychain";
  if (f.secret && original && (await invoke("has_secret", { name: original, kind: f.secret }))) {
    input.placeholder = "Saved · type to replace";
    if (f.key === "password") data.passwordSaved = true;
  }
  const row = f.file
    ? el("div", { class: "filerow" }, input, el("button", { type: "button", onclick: async () => {
        const path = await window.__TAURI__.dialog.open({ multiple: false, filters: [{ name: f.label, extensions: f.file }] });
        if (path) { input.value = path; set(path); }
      } }, "Choose…"))
    : input;
  return el("label", { class: "field" + (f.file || f.list ? " wide" : ""), "data-show-if": f.showIf || false }, f.label, row, f.secret ? null : help);
}

$("add").addEventListener("click", () => openForm());
listen("select", ({ payload: name }) => { selected = name; editing = null; render(); });
listen("vpn-event", refresh);
await handleQuestions();
await windowReady();
$("brandlogo").replaceChildren(logo(22));
await refresh();
await checkSetup();
setInterval(() => document.visibilityState === "visible" && refresh(), 2500);
