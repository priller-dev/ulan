// When setup gets in the way, and when it doesn't. No imports, so the tests in
// desktop/tests run it without a window.

// opensWizard: a stopped or older engine waits while a form is open (saving
// says the engine is down), so a restart never throws away what was typed.
export function opensWizard(mode, editing) {
  if (mode === "none") return false;
  return !(editing && (mode === "restart" || mode === "update"));
}

// blocksApp: only a missing or stopped engine takes the window over; an older
// one still works, so updating can wait.
export const blocksApp = (mode) => mode === "full" || mode === "restart";

// menuHint: the menu bar replaces its list only when the VPNs can't work.
export const menuHint = blocksApp;

// updateWarning: installing restarts the engine, which drops connected VPNs.
export function updateWarning(connected) {
  if (!connected) return null;
  return connected === 1 ? "Your connected VPN disconnects for a moment." : `Your ${connected} connected VPNs disconnect for a moment.`;
}
