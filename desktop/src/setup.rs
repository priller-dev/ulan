// First-run setup: whether the wizard shows, installing the engine through the
// macOS admin prompt, and installing programs with Homebrew as the user.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager};

/// The VPN types the wizard offers.
const TYPES: [&str; 4] = ["forti", "globalprotect", "openvpn", "tailscale"];
const DAEMON_PLIST: &str = "/Library/LaunchDaemons/app.ulan.engine.plist";
const BREWS: [&str; 2] = ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"];

/// Whether version a is newer than b, as dotted numbers; a "-dev" style
/// suffix is ignored and anything unreadable counts as 0.0.0.
pub fn version_newer(a: &str, b: &str) -> bool {
    fn parts(v: &str) -> [u64; 3] {
        let core = v.split('-').next().unwrap_or("");
        let mut out = [0; 3];
        for (i, p) in core.split('.').enumerate() {
            match (i < 3, p.parse()) {
                (true, Ok(n)) => out[i] = n,
                _ => return [0; 3],
            }
        }
        out
    }
    parts(a) > parts(b)
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Mode {
    None,
    Full,
    Restart,
    Update,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Mode::None => "none",
            Mode::Full => "full",
            Mode::Restart => "restart",
            Mode::Update => "update",
        }
    }
}

/// What the app shows on start. `engine` is the running engine's version
/// (None when it is too old to say); `bundled` is the copy inside the app
/// (None in a dev build, which then never offers an update).
pub fn wizard_mode(installed: bool, answering: bool, bundled: Option<&str>, engine: Option<&str>, done: bool, has_vpns: bool) -> Mode {
    if !answering {
        // done without an engine: brew upgrade removed it, so only reinstall
        return if installed || done { Mode::Restart } else { Mode::Full };
    }
    if let Some(b) = bundled {
        if version_newer(b, engine.unwrap_or("0.0.0")) {
            return Mode::Update;
        }
    }
    if !done && !has_vpns {
        return Mode::Full;
    }
    Mode::None
}

/// The AppleScript that runs `<bin> install -user <uid>` as root behind the
/// standard macOS password dialog. The path is quoted for the shell, then
/// the whole command for AppleScript's string.
pub fn admin_script(bin: &str, uid: u32) -> String {
    let cmd = format!("'{}' install -user {uid}", bin.replace('\'', r"'\''"));
    let quoted = cmd.replace('\\', r"\\").replace('"', r#"\""#);
    format!("do shell script \"{quoted}\" with administrator privileges")
}

pub fn brew_path(exists: impl Fn(&str) -> bool) -> Option<&'static str> {
    BREWS.into_iter().find(|p| exists(p))
}

/// The only formulas the app installs, whatever the window asks for.
pub fn allowed_formula(f: &str) -> bool {
    matches!(f, "openconnect" | "openvpn")
}

/// The person's choices, kept in the app's data folder.
pub struct Setup {
    pub types: Vec<String>,
    pub done: bool,
}

pub fn parse_setup(text: &str) -> Setup {
    let v: Value = serde_json::from_str(text).unwrap_or(Value::Null);
    let types = v["types"]
        .as_array()
        .map(|a| a.iter().filter_map(|t| t.as_str()).filter(|t| TYPES.contains(t)).map(String::from).collect())
        .unwrap_or_default();
    Setup { types, done: v["done"] == true }
}

pub fn setup_text(s: &Setup) -> String {
    json!({"types": s.types, "done": s.done}).to_string()
}

/// What the engine's doctor request said.
pub struct Doctor {
    pub answering: bool,
    pub version: Option<String>, // None: too old to have doctor
    pub checks: Value,
    pub error: Option<String>, // doctor itself failed: no version to compare
}

pub fn read_doctor(res: Result<Value, String>) -> Doctor {
    let none = |answering, error| Doctor { answering, version: None, checks: json!([]), error };
    match res {
        Err(e) if e == "ENGINE_DOWN" => none(false, None),
        Err(e) if e.contains("unknown command") => none(true, None),
        Err(e) => none(true, Some(e)),
        Ok(v) => Doctor {
            answering: true,
            version: v["version"].as_str().map(String::from),
            checks: if v["checks"].is_array() { v["checks"].clone() } else { json!([]) },
            error: None,
        },
    }
}

/// osascript's error when the person closes the password dialog.
pub fn cancelled(stderr: &str) -> bool {
    stderr.contains("(-128)")
}

fn setup_file(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(app.path().app_data_dir().map_err(|e| e.to_string())?.join("setup.json"))
}

fn read_setup(app: &AppHandle) -> Setup {
    let text = setup_file(app).ok().and_then(|p| std::fs::read_to_string(p).ok()).unwrap_or_default();
    parse_setup(&text)
}

fn write_setup(app: &AppHandle, s: &Setup) -> Result<(), String> {
    let p = setup_file(app)?;
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(p, setup_text(s)).map_err(|e| e.to_string())
}

/// The ulan copy inside the app, next to its own program.
fn bundled() -> Option<PathBuf> {
    let p = std::env::current_exe().ok()?.parent()?.join("ulan");
    p.is_file().then_some(p)
}

fn bundled_version(bin: &Path) -> Option<String> {
    let out = Command::new(bin).arg("version").output().ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    text.split_whitespace().last().map(String::from)
}

#[tauri::command]
pub async fn setup_state(app: AppHandle) -> Result<Value, String> {
    crate::blocking(move || {
        let installed = Path::new(DAEMON_PLIST).exists();
        let doc = read_doctor(crate::call(json!({"cmd": "doctor"}), |_, _| Ok(())));
        let (answering, engine, checks) = (doc.answering, doc.version, doc.checks);
        let mut vpn_types: Vec<String> = Vec::new();
        if answering {
            if let Ok(v) = crate::call(json!({"cmd": "profiles"}), |_, _| Ok(())) {
                for p in v["profiles"].as_array().into_iter().flatten() {
                    if let Some(t) = p["type"].as_str() {
                        if !vpn_types.iter().any(|x| x == t) {
                            vpn_types.push(t.to_string());
                        }
                    }
                }
            }
        }
        let bundled_v = bundled().and_then(|b| bundled_version(&b));
        let mut setup = read_setup(&app);
        let has_vpns = !vpn_types.is_empty();
        if answering && !setup.done && has_vpns {
            setup = Setup { types: vpn_types.iter().filter(|t| TYPES.contains(&t.as_str())).cloned().collect(), done: true };
            let _ = write_setup(&app, &setup);
        }
        // when doctor failed, there is no engine version to compare
        let compare = if doc.error.is_some() { None } else { bundled_v.as_deref() };
        let mode = wizard_mode(installed, answering, compare, engine.as_deref(), setup.done, has_vpns);
        Ok(json!({
            "mode": mode.as_str(),
            "answering": answering,
            "types": setup.types,
            "vpn_types": vpn_types,
            "done": setup.done,
            "brew": brew_path(|p| Path::new(p).exists()),
            "engine_version": engine,
            "bundled_version": bundled_v,
            "checks": checks,
            "error": doc.error,
        }))
    })
    .await
}

#[tauri::command]
pub async fn install_engine() -> Result<(), String> {
    crate::blocking(|| {
        let bin = bundled().ok_or("this build has no ulan inside it: build the app with make app")?;
        let home = std::env::var("HOME").map_err(|e| e.to_string())?;
        let uid = std::fs::metadata(home).map_err(|e| e.to_string())?.uid();
        let out = Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(admin_script(&bin.to_string_lossy(), uid))
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            return Ok(());
        }
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if cancelled(&err) { "cancelled".into() } else { err })
    })
    .await
}

/// Runs brew install <formula> as the user, sending each output line to the
/// windows as "brew-line".
#[tauri::command]
pub async fn brew_install(app: AppHandle, formula: String) -> Result<(), String> {
    if !allowed_formula(&formula) {
        return Err(format!("{formula} is not something Ulan installs"));
    }
    crate::blocking(move || {
        let brew = brew_path(|p| Path::new(p).exists()).ok_or("Homebrew isn't installed: see brew.sh")?;
        let mut child = Command::new(brew)
            .args(["install", &formula])
            .env("HOMEBREW_NO_AUTO_UPDATE", "1")
            .env("NONINTERACTIVE", "1")
            .env("PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        let last = Arc::new(Mutex::new(String::new()));
        let mut readers = Vec::new();
        let pipes: Vec<Box<dyn std::io::Read + Send>> =
            vec![Box::new(child.stdout.take().unwrap()), Box::new(child.stderr.take().unwrap())];
        for pipe in pipes {
            let (app, formula, last) = (app.clone(), formula.clone(), last.clone());
            readers.push(std::thread::spawn(move || {
                for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                    if !line.trim().is_empty() {
                        *last.lock().unwrap() = line.clone();
                    }
                    let _ = app.emit("brew-line", json!({"formula": formula, "line": line}));
                }
            }));
        }
        let status = child.wait().map_err(|e| e.to_string())?;
        for r in readers {
            let _ = r.join();
        }
        if status.success() {
            Ok(())
        } else {
            let line = last.lock().unwrap().clone();
            Err(if line.is_empty() { format!("brew install {formula} failed") } else { line })
        }
    })
    .await
}

#[tauri::command]
pub fn save_setup(app: AppHandle, types: Vec<String>, done: bool) -> Result<(), String> {
    let types = types.into_iter().filter(|t| TYPES.contains(&t.as_str())).collect();
    write_setup(&app, &Setup { types, done })
}

#[tauri::command]
pub fn open_url(url: String) -> Result<(), String> {
    if url != "https://tailscale.com/download" {
        return Err("not a page Ulan opens".into());
    }
    Command::new("/usr/bin/open").arg(url).spawn().map(|_| ()).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn open_app(name: String) -> Result<(), String> {
    if name != "Tailscale" {
        return Err("not an app Ulan opens".into());
    }
    Command::new("/usr/bin/open").args(["-a", &name]).spawn().map(|_| ()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_newer_cases() {
        assert!(version_newer("0.3.0", "0.2.0"));
        assert!(!version_newer("0.2.0", "0.2.0-dev"));
        assert!(!version_newer("0.2.0-dev", "0.2.0"));
        assert!(version_newer("0.2.1-dev", "0.2.0"));
        assert!(version_newer("0.10.0", "0.9.9"));
        assert!(!version_newer("x", "0.1.0"));
        assert!(version_newer("0.1.0", "x"));
    }

    #[test]
    fn wizard_mode_cases() {
        // never installed
        assert_eq!(wizard_mode(false, false, Some("0.2.0"), None, false, false), Mode::Full);
        // brew upgrade removes the engine: a Mac that finished setup only restarts it
        assert_eq!(wizard_mode(false, false, Some("0.2.0"), None, true, false), Mode::Restart);
        // installed, stopped: only restart, even with setup never done
        assert_eq!(wizard_mode(true, false, Some("0.2.0"), None, false, false), Mode::Restart);
        // bundled copy newer than the engine
        assert_eq!(wizard_mode(true, true, Some("0.3.0"), Some("0.2.0"), true, true), Mode::Update);
        // an old engine without doctor reports no version
        assert_eq!(wizard_mode(true, true, Some("0.2.0"), None, true, true), Mode::Update);
        // a dev build has no bundled copy: never an update
        assert_eq!(wizard_mode(true, true, None, Some("0.1.0"), true, true), Mode::None);
        // never set up, no VPNs
        assert_eq!(wizard_mode(true, true, Some("0.2.0"), Some("0.2.0"), false, false), Mode::Full);
        // VPNs saved: no wizard
        assert_eq!(wizard_mode(true, true, Some("0.2.0"), Some("0.2.0"), false, true), Mode::None);
        assert_eq!(wizard_mode(true, true, Some("0.2.0"), Some("0.2.0"), true, false), Mode::None);
    }

    #[test]
    fn admin_script_quotes() {
        let s = admin_script(r#"/A b/it's "x"\/ulan"#, 501);
        assert_eq!(
            s,
            r#"do shell script "'/A b/it'\\''s \"x\"\\/ulan' install -user 501" with administrator privileges"#
        );
    }

    #[test]
    fn admin_script_round_trips_through_shell() {
        // What AppleScript hands the shell, once its own escapes are undone.
        let bin = r#"/A b/it's "x"\/ulan"#;
        let s = admin_script(bin, 7);
        let inner = s.strip_prefix("do shell script \"").unwrap().strip_suffix("\" with administrator privileges").unwrap();
        let shell = inner.replace("\\\"", "\"").replace("\\\\", "\\");
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("printf '%s|' {shell}"))
            .output()
            .unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("{bin}|install|-user|7|"));
    }

    #[test]
    fn brew_path_prefers_apple_silicon() {
        assert_eq!(brew_path(|_| true), Some("/opt/homebrew/bin/brew"));
        assert_eq!(brew_path(|p| p.starts_with("/usr/local")), Some("/usr/local/bin/brew"));
        assert_eq!(brew_path(|_| false), None);
    }

    #[test]
    fn allowed_formula_only_two() {
        assert!(allowed_formula("openconnect"));
        assert!(allowed_formula("openvpn"));
        for f in ["netbird", "", "openvpn; rm -rf ~", "--cask", "tailscale"] {
            assert!(!allowed_formula(f), "{f}");
        }
    }

    #[test]
    fn parse_setup_bad_is_empty() {
        for t in ["", "{", "[]", r#"{"types":3}"#, "null"] {
            let s = parse_setup(t);
            assert!(s.types.is_empty() && !s.done, "{t}");
        }
    }

    #[test]
    fn parse_setup_round_trip() {
        let s = Setup { types: vec!["forti".into(), "openvpn".into()], done: true };
        let back = parse_setup(&setup_text(&s));
        assert_eq!(back.types, s.types);
        assert!(back.done);
        // unknown types are dropped
        assert_eq!(parse_setup(r#"{"types":["forti","bogus"],"done":false}"#).types, vec!["forti"]);
    }

    #[test]
    fn read_doctor_cases() {
        let down = read_doctor(Err("ENGINE_DOWN".into()));
        assert!(!down.answering);
        let old = read_doctor(Err(r#"unknown command "doctor""#.into()));
        assert!(old.answering && old.version.is_none() && old.error.is_none());
        // a current engine whose doctor failed is not an old engine
        let broken = read_doctor(Err("profiles: bad file".into()));
        assert!(broken.answering && broken.error.is_some());
        let ok = read_doctor(Ok(json!({"version": "0.2.0", "checks": [{"name": "openvpn"}]})));
        assert_eq!(ok.version.as_deref(), Some("0.2.0"));
        assert_eq!(ok.checks.as_array().unwrap().len(), 1);
    }

    #[test]
    fn cancelled_detects_128() {
        assert!(cancelled("0:12: execution error: User canceled. (-128)"));
        assert!(!cancelled("0:12: execution error: something else (-60005)"));
    }
}
