import { menuHint } from "./setuprules.js";
import { invoke, listen, el, dot, logo, toast, TYPES, BUSY, engineDown, windowReady, handleQuestions, toggle, getStatus, ago, stateWord } from "./common.js";

const $ = (id) => document.getElementById(id);

function subLine(s) {
  if (s.state === "on") return s.since ? `Connected · ${ago(s.since)}` : "Connected";
  if (s.state === "failed") return "Failed" + (s.detail ? " · " + s.detail : "");
  if (BUSY.includes(s.state)) return s.detail || stateWord(s.state);
  return TYPES[s.type] || s.type;
}

// setupHint replaces the list while Ulan still needs setting up.
async function setupHint() {
  let s;
  try { s = await invoke("setup_state"); } catch { return false; }
  if (!menuHint(s.mode)) return false;
  const what = s.mode === "update" ? "Ulan's engine needs an update." : s.mode === "restart" ? "Ulan's engine isn't running." : "Ulan isn't set up yet.";
  $("summary").textContent = "";
  $("warn").replaceChildren();
  $("list").replaceChildren(el("div", { class: "setuphint" }, logo(36, "off"), el("b", {}, "Finish setup in Ulan"), el("span", { class: "muted" }, what)));
  return true;
}

let hinted = false;
async function refresh() {
  if (hinted && (hinted = await setupHint())) return;
  let report;
  try {
    report = await getStatus();
  } catch (e) {
    if (engineDown(e) && (hinted = await setupHint())) return;
    $("summary").textContent = engineDown(e) ? "engine not running" : "error";
    $("list").replaceChildren();
    $("warn").replaceChildren();
    if (!engineDown(e)) toast(String(e));
    return;
  }
  const on = report.statuses.filter((s) => s.state === "on").length;
  $("summary").textContent = on ? `${on} connected` : "Nothing connected";
  const live = report.overlaps.filter((o) => o.live);
  $("warn").replaceChildren(...(live.length ? [el("div", { class: "banner bad" }, `${live.length} overlapping network${live.length > 1 ? "s" : ""}. Open for details.`)] : []));
  $("list").replaceChildren(...report.statuses.map((s) =>
    el("div", { class: "item", title: "Show details", onclick: () => invoke("open_main", { name: s.name }) },
      dot(s.state),
      el("div", { class: "grow" }, el("div", { class: "name" }, s.name), el("div", { class: "sub" }, subLine(s))),
      el("button", { class: "switch" + (s.state === "on" ? " on" : BUSY.includes(s.state) ? " busy" : ""),
        title: s.state === "on" || BUSY.includes(s.state) ? "Disconnect" : "Connect",
        onclick: (e) => { e.stopPropagation(); toggle(s, refresh); setTimeout(refresh, 300); } }))));
  if (!report.statuses.length) $("list").replaceChildren(el("p", { class: "muted" }, "No VPNs yet."));
}

$("open").addEventListener("click", () => invoke("open_main"));
$("quit").addEventListener("click", () => invoke("quit"));
listen("vpn-event", refresh);
listen("mini-shown", refresh);
await handleQuestions();
await windowReady();
$("brandlogo").replaceChildren(logo(20));
hinted = await setupHint();
await refresh();
setInterval(() => document.visibilityState === "visible" && refresh(), 2500);
