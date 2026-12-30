// The desktop app is a thin client: every decision is made by the engine,
// reached over its local socket. This file only relays requests, asks the
// user for passwords, and keeps them in the Keychain.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, PhysicalPosition, Rect, RunEvent, State, WindowEvent};

mod setup;

const NAME: &str = "Ulan";
const SLUG: &str = "ulan"; // the command, the URL scheme, file names
const BUNDLE_ID: &str = "app.ulan"; // also the Keychain service of saved passwords

fn socket_path() -> String {
    std::env::var("ULAN_SOCKET").unwrap_or(format!("/var/run/{SLUG}.sock"))
}

/// Answers waiting for a password prompt, by prompt id.
type Waiting = HashMap<u64, mpsc::Sender<Option<(String, bool)>>>;

#[derive(Default)]
struct Pending {
    main_ready: AtomicBool, // the main window listens for questions
    next: AtomicU64,
    waiting: Mutex<Waiting>,
    mini_hidden_at: Mutex<Option<Instant>>,
}

/// Sends one request to the engine. `on_message` sees every message before the
/// final one and may write answers back.
fn call(req: Value, mut on_message: impl FnMut(&Value, &mut UnixStream) -> Result<(), String>) -> Result<Value, String> {
    let mut stream = UnixStream::connect(socket_path()).map_err(|_| "ENGINE_DOWN".to_string())?;
    let mut line = req.to_string();
    line.push('\n');
    stream.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    loop {
        let mut buf = String::new();
        if reader.read_line(&mut buf).map_err(|e| e.to_string())? == 0 {
            return Err("lost contact with the engine".into());
        }
        let msg: Value = serde_json::from_str(&buf).map_err(|e| e.to_string())?;
        if msg["done"] == true {
            return match msg["error"].as_str() {
                Some(e) if !e.is_empty() => Err(e.to_string()),
                _ => Ok(msg),
            };
        }
        on_message(&msg, &mut stream)?;
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())?
}

async fn simple(req: Value) -> Result<Value, String> {
    blocking(move || call(req, |_, _| Ok(()))).await
}

fn keychain_account(name: &str, kind: &str) -> String {
    format!("{name}/{kind}")
}

fn keychain_get(name: &str, kind: &str) -> Option<String> {
    let pw = security_framework::passwords::get_generic_password(BUNDLE_ID, &keychain_account(name, kind)).ok()?;
    String::from_utf8(pw).ok()
}

fn keychain_set(name: &str, kind: &str, secret: &str) -> Result<(), String> {
    security_framework::passwords::set_generic_password(BUNDLE_ID, &keychain_account(name, kind), secret.as_bytes())
        .map_err(|e| e.to_string())
}

/// Moves a renamed VPN's saved passwords to its new name.
fn keychain_move(old: &str, new: &str) -> Result<(), String> {
    for kind in ["password", "key-password"] {
        if let Some(s) = keychain_get(old, kind) {
            keychain_set(new, kind, &s)?;
        }
    }
    keychain_delete(old);
    Ok(())
}

fn keychain_delete(name: &str) {
    for kind in ["password", "key-password"] {
        let _ = security_framework::passwords::delete_generic_password(BUNDLE_ID, &keychain_account(name, kind));
    }
}

/// Each window calls this once its question dialog listens.
#[tauri::command]
fn window_ready(window: tauri::Window, pending: State<Pending>) {
    if window.label() == "main" {
        pending.main_ready.store(true, Ordering::Relaxed);
    }
}

#[tauri::command]
async fn status() -> Result<Value, String> {
    Ok(simple(json!({"cmd": "status"})).await?["report"].take())
}

#[tauri::command]
async fn profiles() -> Result<Value, String> {
    let mut v = simple(json!({"cmd": "profiles"})).await?;
    Ok(if v["profiles"].is_null() { json!([]) } else { v["profiles"].take() })
}

#[tauri::command]
async fn choices(kind: String) -> Result<Value, String> {
    let mut v = simple(json!({"cmd": "choices", "type": kind})).await?;
    Ok(if v["choices"].is_null() { json!([]) } else { v["choices"].take() })
}

/// Saves a profile, and any secrets typed into the form, which go only to the Keychain.
#[tauri::command]
async fn save_profile(profile: Value, old_name: Option<String>, password: Option<String>, key_password: Option<String>) -> Result<(), String> {
    let name = profile["name"].as_str().unwrap_or_default().to_string();
    simple(json!({"cmd": "save", "profile": profile, "old_name": old_name.clone().unwrap_or_default()})).await?;
    if let Some(old) = old_name.filter(|o| *o != name) {
        keychain_move(&old, &name)?;
    }
    if let Some(p) = password.filter(|p| !p.is_empty()) {
        keychain_set(&name, "password", &p)?;
    }
    if let Some(p) = key_password.filter(|p| !p.is_empty()) {
        keychain_set(&name, "key-password", &p)?;
    }
    Ok(())
}

#[tauri::command]
async fn delete_profile(name: String) -> Result<(), String> {
    simple(json!({"cmd": "delete", "name": name})).await?;
    keychain_delete(&name);
    Ok(())
}

#[tauri::command]
fn has_secret(name: String, kind: String) -> bool {
    keychain_get(&name, &kind).is_some()
}

#[tauri::command]
fn forget_secrets(name: String) {
    keychain_delete(&name);
}

#[tauri::command]
async fn disconnect(name: String) -> Result<(), String> {
    simple(json!({"cmd": "disconnect", "name": name})).await.map(|_| ())
}

/// Connects, asking the window that started it for any missing password.
#[tauri::command]
async fn connect(app: AppHandle, window: tauri::Window, name: String) -> Result<(), String> {
    connect_as(app, window.label().to_string(), name).await
}

/// Connects; questions go to the window `label`.
async fn connect_as(app: AppHandle, label: String, name: String) -> Result<(), String> {
    blocking(move || {
        let pending = app.state::<Pending>();
        let mut remember: Vec<(String, String)> = Vec::new();
        let result = call(json!({"cmd": "connect", "name": name}), |msg, stream| {
            if !msg["event"].is_null() {
                let _ = app.emit("vpn-event", msg["event"].clone());
                return Ok(());
            }
            let Some(q) = msg.get("question").filter(|q| !q.is_null()) else { return Ok(()) };
            let kind = q["kind"].as_str().unwrap_or_default().to_string();
            // Only passwords live in the Keychain; a trust answer is asked every time.
            let secret = kind == "password" || kind == "key-password";
            let saved = if secret { keychain_get(&name, &kind) } else { None };
            let answer = match saved {
                Some(saved) => saved,
                None => {
                    let id = pending.next.fetch_add(1, Ordering::Relaxed);
                    let (tx, rx) = mpsc::channel();
                    pending.waiting.lock().unwrap().insert(id, tx);
                    let ask = json!({"id": id, "name": name, "kind": kind, "prompt": q["prompt"],
                        "fingerprint": q["fingerprint"]});
                    let _ = app.emit_to(label.as_str(), "question", ask);
                    let got = rx.recv_timeout(Duration::from_secs(300)).ok().flatten();
                    pending.waiting.lock().unwrap().remove(&id);
                    let (answer, keep) = got.ok_or("cancelled")?;
                    if keep && secret {
                        remember.push((kind.clone(), answer.clone()));
                    }
                    answer
                }
            };
            let mut line = json!({"cmd": "answer", "answer": answer}).to_string();
            line.push('\n');
            stream.write_all(line.as_bytes()).map_err(|e| e.to_string())
        });
        if result.is_ok() {
            for (kind, secret) in &remember {
                keychain_set(&name, kind, secret)?;
            }
        }
        result.map(|_| ())
    })
    .await
}

#[tauri::command]
fn answer(pending: State<Pending>, id: u64, value: Option<String>, remember: bool) {
    if let Some(tx) = pending.waiting.lock().unwrap().remove(&id) {
        let _ = tx.send(value.map(|v| (v, remember)));
    }
}

/// What a <slug>:// link asks for. The command line uses these when nobody
/// can type in its terminal; see the agent command line design.
#[derive(Debug, PartialEq)]
enum Link {
    Connect(String),
    Forget(String),
    Move(String, String),
}

/// A profile name: lowercase letters, digits, - and _, up to 32.
fn is_profile_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
}

fn parse_link(url: &str, slug: &str) -> Option<Link> {
    let rest = url.strip_prefix(slug)?.strip_prefix("://")?;
    let parts: Vec<&str> = rest.split('/').collect();
    if !parts[1..].iter().all(|p| is_profile_name(p)) {
        return None;
    }
    match parts.as_slice() {
        ["connect", n] => Some(Link::Connect(n.to_string())),
        ["forget", n] => Some(Link::Forget(n.to_string())),
        ["move", a, b] => Some(Link::Move(a.to_string(), b.to_string())),
        _ => None,
    }
}

/// A move link is acted on only in the state a rename leaves: the new name
/// is a saved VPN with no saved passwords yet, and the old one is gone. Any
/// other move could overwrite or shuffle passwords between VPNs.
fn move_allowed(old: &str, new: &str, saved: &[String], new_has_secrets: bool) -> bool {
    saved.iter().any(|n| n == new) && !saved.iter().any(|n| n == old) && !new_has_secrets
}

fn saved_names() -> Result<Vec<String>, String> {
    let v = call(json!({"cmd": "profiles"}), |_, _| Ok(()))?;
    Ok(v["profiles"].as_array().map(|ps| ps.iter().filter_map(|p| p["name"].as_str().map(String::from)).collect()).unwrap_or_default())
}

/// Acts on a link. A connect shows the main window and waits until it can
/// show the password dialog, which matters when the link started the app.
fn handle_link(app: &AppHandle, url: &str) {
    let Some(link) = parse_link(url, SLUG) else {
        eprintln!("ignored link {url}");
        return;
    };
    match link {
        // Keychain work runs off the event loop, in case macOS asks first.
        Link::Forget(name) => {
            eprintln!("forgetting saved passwords for {name}, asked by a link");
            std::thread::spawn(move || keychain_delete(&name));
        }
        Link::Move(old, new) => {
            std::thread::spawn(move || {
                let has = ["password", "key-password"].iter().any(|k| keychain_get(&new, k).is_some());
                match saved_names() {
                    Ok(saved) if move_allowed(&old, &new, &saved, has) => {
                        if let Err(e) = keychain_move(&old, &new) {
                            eprintln!("moving saved passwords from {old} to {new}: {e}");
                        }
                    }
                    Ok(_) => eprintln!("refused to move saved passwords from {old} to {new}: not a rename"),
                    Err(e) => eprintln!("refused to move saved passwords from {old} to {new}: {e}"),
                }
            });
        }
        Link::Connect(name) => {
            show_main(app);
            let app = app.clone();
            std::thread::spawn(move || {
                for _ in 0..150 {
                    if app.state::<Pending>().main_ready.load(Ordering::Relaxed) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                if let Err(e) = tauri::async_runtime::block_on(connect_as(app, "main".into(), name.clone())) {
                    eprintln!("connecting {name} from a link: {e}");
                }
            });
        }
    }
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// Shows the main window, on one VPN's details if `name` is given.
#[tauri::command]
fn open_main(app: AppHandle, name: Option<String>) {
    if let Some(m) = app.get_webview_window("mini") {
        let _ = m.hide();
    }
    show_main(&app);
    if let Some(n) = name {
        let _ = app.emit_to("main", "select", n);
    }
}

#[tauri::command]
fn quit(app: AppHandle) {
    app.exit(0);
}

/// The kept output of one VPN: its program's lines and the engine's actions.
#[tauri::command]
async fn output(name: String, after: Option<i64>) -> Result<Value, String> {
    let mut req = json!({"cmd": "output", "name": name});
    if let Some(a) = after {
        req["after"] = json!(a);
    }
    let mut v = simple(req).await?;
    Ok(if v["lines"].is_null() { json!([]) } else { v["lines"].take() })
}

/// Opens the engine's full log in the Console app.
#[tauri::command]
async fn open_log() -> Result<(), String> {
    let path = format!("/var/log/{SLUG}.log");
    blocking(move || {
        let out = std::process::Command::new("/usr/bin/open").args(["-a", "Console", &path]).output().map_err(|e| e.to_string())?;
        if out.status.success() {
            return Ok(());
        }
        let why = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if why.is_empty() { format!("could not open {path} in Console") } else { why })
    })
    .await
}

/// Reads what the add form can show about an OpenVPN config file. It runs off
/// the main thread, since the file may sit on a slow or cloud volume.
#[tauri::command]
async fn peek_ovpn(path: String) -> Result<Value, String> {
    blocking(move || {
        use std::io::Read;
        let p = std::path::Path::new(&path);
        let mut bytes = Vec::new();
        std::fs::File::open(p).map_err(|e| e.to_string())?.take(1 << 20).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
        Ok(peek_bytes(&bytes, stem))
    })
    .await
}

/// Config files may have comments in any encoding; only ASCII keywords matter.
fn peek_bytes(bytes: &[u8], stem: &str) -> Value {
    parse_ovpn(&String::from_utf8_lossy(bytes), stem)
}

fn parse_ovpn(text: &str, stem: &str) -> Value {
    let (mut server, mut port, mut proto, mut password) = (String::new(), 1194u64, String::from("udp"), false);
    let mut proto_from_remote = false;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.first().copied() {
            Some("remote") if server.is_empty() && f.len() > 1 => {
                server = f[1].to_string();
                if let Some(n) = f.get(2).and_then(|p| p.parse().ok()) {
                    port = n;
                }
                if let Some(p) = f.get(3) {
                    proto = if p.starts_with("tcp") { "tcp".into() } else { "udp".into() };
                    proto_from_remote = true;
                }
            }
            Some("proto") if !proto_from_remote && f.len() > 1 => {
                proto = if f[1].starts_with("tcp") { "tcp".into() } else { "udp".into() };
            }
            Some("auth-user-pass") => password = true,
            _ => {}
        }
    }
    let mut name = String::new();
    for c in stem.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            name.push(c);
        } else if !name.ends_with('-') {
            name.push('-');
        }
    }
    let name = name.trim_matches('-').to_string();
    json!({"server": server, "port": port, "proto": proto, "password": password, "name": name})
}

/// Shows the mini window under the menu bar icon, or hides it.
fn toggle_mini(app: &AppHandle, rect: Rect) {
    let Some(w) = app.get_webview_window("mini") else { return };
    if w.is_visible().unwrap_or(false) {
        let _ = w.hide();
        return;
    }
    // A click on the icon first takes focus away, which hides the window; do
    // not show it again for that same click.
    let pending = app.state::<Pending>();
    if let Some(t) = *pending.mini_hidden_at.lock().unwrap() {
        if t.elapsed() < Duration::from_millis(300) {
            return;
        }
    }
    let scale = w.scale_factor().unwrap_or(1.0);
    let pos = rect.position.to_physical::<f64>(scale);
    let size = rect.size.to_physical::<f64>(scale);
    if let Ok(win) = w.outer_size() {
        let x = pos.x + size.width / 2.0 - win.width as f64 / 2.0;
        let _ = w.set_position(PhysicalPosition::new(x, pos.y + size.height + 6.0));
    }
    let _ = w.show();
    let _ = w.set_focus();
    let _ = w.emit("mini-shown", ());
}

const TRAY_OFF: &[u8] = include_bytes!("../icons/tray-off.png");
const TRAY_ON: &[u8] = include_bytes!("../icons/tray-on.png");

/// Whether any VPN is on, from a status report.
fn any_on(report: &Value) -> bool {
    report["statuses"].as_array().is_some_and(|l| l.iter().any(|s| s["state"] == "on"))
}

/// Keeps the menu bar icon in step with the VPNs: filled nodes while any is on.
fn watch_tray(app: AppHandle) {
    std::thread::spawn(move || {
        let mut shown = false;
        loop {
            let on = call(json!({"cmd": "status"}), |_, _| Ok(())).is_ok_and(|m| any_on(&m["report"]));
            if on != shown {
                if let (Some(tray), Ok(img)) = (app.tray_by_id("tray"), tauri::image::Image::from_bytes(if on { TRAY_ON } else { TRAY_OFF })) {
                    let _ = tray.set_icon(Some(img));
                    let _ = tray.set_icon_as_template(true);
                    shown = on;
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    });
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Pending::default())
        .invoke_handler(tauri::generate_handler![
            window_ready, status, profiles, choices, save_profile, delete_profile, has_secret, forget_secrets,
            connect, disconnect, answer, open_main, quit, output, open_log, peek_ovpn,
            setup::setup_state, setup::install_engine, setup::brew_install, setup::save_setup,
            setup::open_url, setup::open_app
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            if let Some(main) = app.get_webview_window("main") {
                let _ = main.set_title(NAME);
                let w = main.clone();
                main.on_window_event(move |e| {
                    if let WindowEvent::CloseRequested { api, .. } = e {
                        api.prevent_close();
                        let _ = w.hide();
                    }
                });
            }
            if let Some(mini) = app.get_webview_window("mini") {
                let w = mini.clone();
                let h = handle.clone();
                mini.on_window_event(move |e| {
                    if let WindowEvent::Focused(false) = e {
                        let _ = w.hide();
                        *h.state::<Pending>().mini_hidden_at.lock().unwrap() = Some(Instant::now());
                    }
                });
            }
            let open = MenuItem::with_id(app, "open", format!("Open {NAME}"), true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", format!("Quit {NAME}"), true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &quit])?;
            TrayIconBuilder::with_id("tray")
                .icon(tauri::image::Image::from_bytes(TRAY_OFF)?)
                .icon_as_template(true)
                .tooltip(NAME)
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, e| match e.id.as_ref() {
                    "open" => show_main(app),
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, e| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, rect, .. } = e {
                        toggle_mini(tray.app_handle(), rect);
                    }
                })
                .build(app)?;
            watch_tray(app.handle().clone());
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("failed to start")
        .run(|app, e| {
            match e {
                RunEvent::Reopen { .. } => show_main(app),
                RunEvent::Opened { urls } => urls.iter().for_each(|u| handle_link(app, u.as_str())),
                _ => {}
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_link_accepts_the_three_actions() {
        assert_eq!(parse_link("demo://connect/work", "demo"), Some(Link::Connect("work".into())));
        assert_eq!(parse_link("demo://forget/office", "demo"), Some(Link::Forget("office".into())));
        assert_eq!(parse_link("demo://move/work/job_2", "demo"), Some(Link::Move("work".into(), "job_2".into())));
    }

    #[test]
    fn move_only_right_after_a_rename() {
        let saved = vec!["job".to_string(), "home".to_string()];
        assert!(move_allowed("work", "job", &saved, false));
        assert!(!move_allowed("work", "home", &saved, true), "would overwrite home's password");
        assert!(!move_allowed("home", "job", &saved, false), "home is still a saved VPN");
        assert!(!move_allowed("work", "nope", &saved, false), "nope is not a saved VPN");
    }

    #[test]
    fn parse_link_refuses_others() {
        for bad in [
            "other://connect/work",
            "demo://delete/work",
            "demo://connect/../x",
            "demo://connect/Work",
            "demo://connect/",
            "demo://move/a",
            "demo://connect/work/extra",
            "demo://forget/a/b",
            "demo://connect/work?x=1",
        ] {
            assert_eq!(parse_link(bad, "demo"), None, "{bad}");
        }
    }

    #[test]
    fn parse_ovpn_reads_remote_and_auth() {
        let v = parse_ovpn("client\nproto tcp\nremote vpn.example.com 443\nauth-user-pass\n", "My Office");
        assert_eq!(v["server"], "vpn.example.com");
        assert_eq!(v["port"], 443);
        assert_eq!(v["proto"], "tcp");
        assert_eq!(v["password"], true);
        assert_eq!(v["name"], "my-office");
    }

    #[test]
    fn parse_ovpn_defaults() {
        let v = parse_ovpn("# remote commented.example.com\nremote 203.0.113.9\n", "--Lab__1--");
        assert_eq!(v["server"], "203.0.113.9");
        assert_eq!(v["port"], 1194);
        assert_eq!(v["proto"], "udp");
        assert_eq!(v["password"], false);
        assert_eq!(v["name"], "lab-1");
    }

    #[test]
    fn peek_reads_files_that_are_not_utf8() {
        let mut bytes = b"# caf\xe9 config\nremote vpn.example.org 1195\n".to_vec();
        bytes.extend_from_slice(b"auth-user-pass\n");
        let v = peek_bytes(&bytes, "cafe");
        assert_eq!(v["server"], "vpn.example.org");
        assert_eq!(v["port"], 1195);
        assert_eq!(v["password"], true);
    }

    #[test]
    fn parse_ovpn_proto_on_remote_line() {
        let v = parse_ovpn("remote gw.example.net 8443 tcp-client\n", "x");
        assert_eq!(v["port"], 8443);
        assert_eq!(v["proto"], "tcp");
    }
}
