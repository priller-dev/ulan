// The setup wizard and the Setup view: the VPN types in use, the engine, the
// programs those types need, and whether each type works.
import { invoke, listen, el, logo, toast, TYPES } from "./common.js";
import { updateWarning } from "./setuprules.js";

export const WIZARD_TYPES = ["forti", "globalprotect", "openvpn", "tailscale"];
const BREWABLE = ["openconnect", "openvpn"];
const BLURB = {
  forti: "openconnect", globalprotect: "openconnect", openvpn: "openvpn", tailscale: "the Tailscale app",
};

export const checkOf = (state, type) => (state.checks || []).find((c) => (c.types || []).includes(type));

// The checks for some types, once each.
function checksFor(state, types) {
  return (state.checks || []).filter((c) => (c.types || []).some((t) => types.includes(t)));
}

// Homebrew installs, shared by the wizard and the Add form: their output stays
// while the windows redraw.
const brew = {}; // formula → { running, error, lines, details, pre }
function brewOf(f) {
  if (!brew[f]) {
    const pre = el("div", { class: "out brewout" });
    const details = el("details", { class: "brewlog" }, el("summary", {}, "Output"), pre);
    brew[f] = { running: false, error: "", details, pre };
  }
  return brew[f];
}
listen("brew-line", ({ payload }) => {
  const b = brewOf(payload.formula);
  const stick = b.pre.scrollTop + b.pre.clientHeight >= b.pre.scrollHeight - 4;
  b.pre.append(el("div", { class: "line" }, payload.line));
  if (stick) b.pre.scrollTop = b.pre.scrollHeight;
});

export async function installFormula(f, redraw) {
  const b = brewOf(f);
  if (b.running) return;
  Object.assign(b, { running: true, error: "" });
  b.pre.replaceChildren();
  b.details.open = true;
  redraw();
  try {
    await invoke("brew_install", { formula: f });
  } catch (e) {
    b.error = String(e);
  }
  b.running = false;
  if (!b.error) b.details.open = false;
  await redraw(true);
}

// fixFor is the one thing to do about a check that isn't ok, or null.
// redraw(refetch) redraws, fetching the state again when asked.
export function fixFor(c, state, redraw) {
  if (!c || c.status === "ok") return null;
  if (BREWABLE.includes(c.name)) {
    const b = brewOf(c.name);
    if (!state.brew) return el("span", { class: "muted" }, "Needs Homebrew: brew.sh");
    return el("span", { class: "fix" },
      el("button", { class: "small", disabled: b.running, onclick: () => installFormula(c.name, redraw) },
        b.running ? "Installing…" : b.error ? "Try again" : c.status === "failed" ? "Install again" : `Install ${c.name}`));
  }
  if (c.name === "tailscale") {
    return c.status === "missing"
      ? el("button", { class: "small", onclick: () => invoke("open_url", { url: "https://tailscale.com/download" }).catch(toast) }, "Get Tailscale")
      : el("button", { class: "small", onclick: () => invoke("open_app", { name: "Tailscale" }).catch(toast) }, "Open Tailscale");
  }
  return c.fix ? el("span", { class: "muted mono" }, c.fix) : null;
}

// The output panel of a formula, when it has run.
export function outputFor(name) {
  const b = brew[name];
  if (!b || (!b.running && !b.error && !b.pre.childElementCount)) return null;
  return el("div", { class: "brewbox" }, b.error ? el("div", { class: "why" }, b.error) : null, b.details);
}

const mark = (status) => el("span", { class: "mark " + (status === "ok" ? "ok" : status === "login" ? "warn" : "bad") },
  status === "ok" ? "✓" : status === "login" ? "!" : "✗");

// setupPanel draws the wizard (full) or the Setup view. onFinish closes it.
export function setupPanel(initial, { full, onFinish, connected = () => 0 }) {
  let state = initial;
  let types = new Set((full ? state.types : [...state.types, ...(state.vpn_types || [])]).filter((t) => WIZARD_TYPES.includes(t)));
  let chosen = !full || state.types.length > 0; // step 1 done
  const engine = { busy: false, note: "", error: "" };
  const root = el("div", { class: "setup" });
  let alive = true;

  async function redraw(refetch) {
    if (refetch) {
      try { state = await invoke("setup_state"); } catch (e) { toast(String(e)); }
    }
    if (!alive) return;
    // a restart or update done elsewhere (Terminal, another window)
    if (full && ["restart", "update"].includes(initial.mode) && state.mode === "none") return finish(false);
    draw();
  }
  const onFocus = () => redraw(true); // back from the browser or the Tailscale app
  window.addEventListener("focus", onFocus);

  async function installEngine() {
    Object.assign(engine, { busy: true, note: "Waiting for your password…", error: "" });
    draw();
    try {
      await invoke("install_engine");
      engine.note = "Starting…";
      draw();
      for (let i = 0; i < 15; i++) {
        state = await invoke("setup_state");
        if (state.answering && state.mode !== "update") break;
        await new Promise((r) => setTimeout(r, 1000));
      }
      engine.note = state.answering ? "" : "Installed, but it isn't answering yet.";
    } catch (e) {
      engine.note = "";
      if (String(e) === "cancelled") engine.note = "Cancelled. Install when you're ready.";
      else engine.error = String(e);
    }
    engine.busy = false;
    if (!full && state.mode === "none") return finish(false);
    if (["restart", "update"].includes(initial.mode) && state.mode === "none") return finish(false);
    draw();
  }

  function finish(save) {
    alive = false;
    window.removeEventListener("focus", onFocus);
    if (save) invoke("save_setup", { types: [...types], done: true }).catch((e) => toast(String(e)));
    onFinish();
  }

  function stepTypes(n) {
    const cards = WIZARD_TYPES.map((t) => el("button", {
      class: "tcard" + (types.has(t) ? " active" : ""),
      onclick: () => {
        types.has(t) ? types.delete(t) : types.add(t);
        if (!full || chosen) invoke("save_setup", { types: [...types], done: !full }).catch((e) => toast(String(e)));
        draw();
      },
    }, el("b", {}, TYPES[t]), el("span", {}, "uses " + BLURB[t])));
    return section(n, full ? "Which VPNs do you use?" : "VPN types", chosen ? "done" : "now",
      el("p", { class: "muted" }, full ? "Ulan sets up only what these need. You can add others later." : "Types you use. Saved VPNs' types are always included."),
      el("div", { class: "types four" }, cards),
      full && !chosen ? el("div", { class: "row" }, el("button", { class: "primary", disabled: types.size === 0, onclick: () => {
        chosen = true;
        invoke("save_setup", { types: [...types], done: false }).catch((e) => toast(String(e)));
        draw();
      } }, "Continue")) : null);
  }

  function stepEngine(n) {
    const mode = state.mode;
    const needs = !state.answering || mode === "update";
    const title = mode === "update" ? "Update the engine" : mode === "restart" ? "Start the engine again" : "Engine";
    if (!needs) {
      return section(n, title, "done", el("div", { class: "row" }, mark("ok"),
        el("span", {}, "Running"), el("span", { class: "muted mono" }, state.engine_version || "")));
    }
    const why = mode === "update"
      ? `This Ulan comes with engine ${state.bundled_version}; the running one is ${state.engine_version || "older"}.`
      : mode === "restart"
        ? "The engine isn't running (after an upgrade, Homebrew removes it). Starting it again installs it from this app."
        : "Ulan changes routes through a small background engine, which needs administrator rights. macOS asks for your password once.";
    const label = mode === "update" ? "Update the engine" : mode === "restart" ? "Start the engine" : "Install the engine";
    const warn = mode === "update" ? updateWarning(connected()) : null;
    return section(n, title, chosen ? "now" : "later",
      el("p", { class: "muted" }, why),
      warn ? el("p", { class: "warnline" }, warn) : null,
      el("div", { class: "row" },
        el("button", { class: "primary", disabled: engine.busy || !chosen, onclick: installEngine }, label),
        mode === "update" && full && !engine.busy ? el("button", { class: "ghost", onclick: () => finish(false) }, "Not now") : null,
        engine.busy ? el("span", { class: "dot busy" }) : null,
        engine.note ? el("span", { class: "muted" }, engine.note) : null),
      engine.error ? el("div", { class: "why" }, engine.error) : null);
  }

  function stepPrograms(n) {
    const ready = chosen && state.answering;
    const list = ready ? checksFor(state, [...types]) : [];
    const missing = list.filter((c) => BREWABLE.includes(c.name) && c.status !== "ok");
    const rows = list.map((c) => el("div", { class: "prog" },
      el("div", { class: "row" }, mark(c.status === "login" ? "ok" : c.status),
        el("b", { class: "mono" }, c.name),
        el("span", { class: "muted mono grow ell" }, c.status === "login" ? "installed" : c.status === "missing" ? "not installed" : c.detail || ""),
        c.status === "login" ? null : fixFor(c, state, redraw)),
      outputFor(c.name)));
    return section(n, "Programs", !ready ? "later" : missing.length ? "now" : "done",
      !ready ? el("p", { class: "muted" }, "After the engine.") : null,
      ready && !state.brew && missing.length ? el("div", { class: "banner" }, "Ulan installs programs with Homebrew, which isn't on this Mac. Install it from brew.sh, then Check again.") : null,
      rows,
      ready && state.brew && missing.length > 1 ? el("div", { class: "row" }, el("button", { class: "small", onclick: async () => {
        for (const c of missing) await installFormula(c.name, redraw);
      } }, "Install all")) : null);
  }

  function stepCheck(n) {
    const ready = chosen && state.answering;
    const rows = ready ? [...types].map((t) => {
      const c = checkOf(state, t);
      const status = c ? c.status : "failed";
      const text = !c ? "the engine can't check this yet" : status === "ok" ? "works" : status === "login" ? "not logged in" : c.detail || "not installed";
      return el("div", { class: "row prog" }, mark(status), el("b", {}, TYPES[t]), el("span", { class: "muted grow ell" }, text),
        status === "ok" ? null : fixFor(c, state, redraw));
    }) : [];
    const allOk = ready && [...types].every((t) => checkOf(state, t)?.status === "ok");
    return section(n, "Check", !ready ? "later" : allOk ? "done" : "now",
      !ready ? el("p", { class: "muted" }, "After the programs.") : null,
      rows,
      ready ? el("div", { class: "row" },
        el("button", { class: "small ghost", onclick: () => redraw(true) }, "Check again")) : null);
  }

  function draw() {
    const onlyEngine = full && ["restart", "update"].includes(initial.mode);
    const allOk = state.answering && [...types].every((t) => checkOf(state, t)?.status === "ok");
    const head = el("div", { class: "setuphead" }, logo(30, state.answering ? "" : "off"),
      el("div", { class: "grow" }, el("h1", {}, full ? (onlyEngine ? "Ulan's engine" : "Set up Ulan") : "Setup"),
        el("div", { class: "muted" }, full ? (onlyEngine ? (initial.mode === "update" ? "A newer engine came with this app. Your VPNs work meanwhile." : "One step before your VPNs are back.") : "A few steps, then your VPNs.") : "What your VPN types need, and whether it works.")),
      full ? null : el("button", { class: "small", onclick: () => finish(false) }, "Close"));
    const steps = onlyEngine
      ? [stepEngine(1)]
      : full ? [stepTypes(1), stepEngine(2), stepPrograms(3), stepCheck(4)]
        : [stepEngine(1), stepPrograms(2), stepCheck(3), stepTypes(4)];
    const foot = full && !onlyEngine && chosen && state.answering
      ? el("div", { class: "formfoot" },
        el("span", { class: "grow muted" }, allOk ? "Everything works." : "You can finish later from Setup, at the bottom of the sidebar."),
        allOk ? null : el("button", { class: "ghost", onclick: () => finish(true) }, "Skip for now"),
        el("button", { class: "primary", disabled: !allOk, onclick: () => finish(true) }, "Open Ulan"))
      : null;
    root.replaceChildren(...[head, ...steps, foot].filter(Boolean));
  }

  draw();
  return { root, full, mode: initial.mode, redraw, close: () => { alive = false; window.removeEventListener("focus", onFocus); } };
}

function section(n, title, phase, ...body) {
  return el("section", { class: "step " + phase },
    el("div", { class: "stephead" }, el("span", { class: "num" }, phase === "done" ? "✓" : String(n)), el("h2", {}, title)),
    el("div", { class: "stepbody" }, ...body));
}
