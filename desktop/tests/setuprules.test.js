// Run by make test with macOS's jsc: jsc -m desktop/tests/setuprules.test.js
import { opensWizard, blocksApp, menuHint, updateWarning } from "../ui/setuprules.js";

const eq = (got, want, what) => { if (got !== want) throw new Error(`${what}: got ${got}, want ${want}`); };

eq(opensWizard("none", false), false, "nothing to do");
eq(opensWizard("full", false), true, "never set up");
eq(opensWizard("restart", false), true, "engine stopped");
eq(opensWizard("update", false), true, "engine older");
// an engine restart must not throw away an open form
eq(opensWizard("restart", true), false, "restart while editing");
eq(opensWizard("update", true), false, "update while editing");
eq(opensWizard("full", true), true, "first run while editing");

// an update can wait: the old engine still works
eq(blocksApp("update"), false, "update blocks");
eq(blocksApp("restart"), true, "restart blocks");
eq(blocksApp("full"), true, "full blocks");

eq(menuHint("update"), false, "menu hint on update");
eq(menuHint("restart"), true, "menu hint on restart");
eq(menuHint("full"), true, "menu hint on full");
eq(menuHint("none"), false, "menu hint on none");

eq(updateWarning(0), null, "nothing connected");
eq(updateWarning(1), "Your connected VPN disconnects for a moment.", "one connected");
eq(updateWarning(3), "Your 3 connected VPNs disconnect for a moment.", "three connected");
print("setuprules ok");
