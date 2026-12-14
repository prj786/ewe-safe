//! The Safe window's backend: one Tauri command per docs/PROTOCOL.md verb,
//! each a call to `ewe-safed` through safe-client (the CLI's client), and
//! the daemon's events forwarded to the webview.
//!
//! - Every call runs off the UI thread and has the protocol's wait; nothing
//!   waits forever. A daemon that isn't there answers `daemon-unavailable`,
//!   a JSON reply the page shows as it is.
//! - Secrets from the page (`password`, `new_password`, `password_value`,
//!   `notes`) go into the request and are wiped once it is sent
//!   (`safe_client::scrub`). What Tauri's IPC kept of them is out of reach;
//!   the page drops its copy as soon as the call returns.
//! - `reveal` is the only command that returns a secret, and only when the
//!   page asks for that one field.
//! - Events: `safe-event` carries the daemon's events (never a title, a
//!   username or a value); `safe-daemon` says whether the daemon can be
//!   reached, on every change.

//! - Launch: `ewe-safe-app` opens the window (one instance; a second
//!   launch hands its arguments to it as `safe-args`); `--show <id>`,
//!   `--new` and `--import` open those views; `--unlock` is a separate,
//!   compact process that only unlocks (app_id `ewe-safe-unlock`, which
//!   ewe's hyprland.lua floats at 560×200) and exits once the safe is open.
//! - `--confirm --reason TEXT` is a card fill's fresh check (docs/SYSTEM.md
//!   §4): the same compact process, "Type your password to fill …". It exits
//!   0 once the daemon's `confirm` succeeds, 1 if the window is closed.
//! - `--ssh` opens the window on the SSH page (docs/GATE.md S28), for the
//!   SSH plugin and the shell.
//! - `--approve` is the SSH agent's question, the same kind of compact
//!   process (and app_id, so it floats the same): "Allow ssh (from git) to
//!   use GitHub key?". The daemon names the app and the key in
//!   `EWE_SAFE_APPROVE_APP` and `EWE_SAFE_APPROVE_KEY`. Allow = the line
//!   `allow` on stdout and exit 0; anything else is Deny — a window closed
//!   by the compositor exits 1 (0.5.4: it exited 0 before, read as Allow).
//! - Every compact prompt exits 1 when its window is closed without an
//!   answer (`ExitRequested` with no code).

mod crash;
mod keyring;
mod pointer;
mod ssh;
mod tools;

use std::sync::Mutex;
use std::time::Duration;

use serde_json::{Map, Value, json};
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroize;

/// The keys each verb may send (PROTOCOL.md); anything else from the page
/// is dropped before it reaches the daemon.
const ITEM_KEYS: &[&str] = &[
    "kind",
    "title",
    "username",
    "url",
    "app",
    "tag",
    "folder",
    "generate",
    "length",
    "words",
    "password_value",
    "notes",
    "clear_url",
    "remove_app",
    "remove_tag",
    "remove_passkey",
    // a card's and an address's fields (the card's secrets: safe-client
    // wipes every string in `card` once the request is sent)
    "card",
    "address",
];
const PLACE_KEYS: &[&str] = &["place", "location", "url", "user"];

/// Whether the daemon answered its event stream last time we looked.
#[derive(Default)]
struct Daemon(Mutex<Value>);

async fn call(verb: &'static str, args: Map<String, Value>) -> Value {
    call_wait(verb, args, safe_client::wait_for(verb)).await
}

/// `call` with at least `wait`: for verbs safe-client may not know yet (the
/// SSH gate's), so the window never gives up before the daemon does.
async fn call_wait(verb: &'static str, args: Map<String, Value>, wait: Duration) -> Value {
    let wait = wait.max(safe_client::wait_for(verb));
    tauri::async_runtime::spawn_blocking(move || safe_client::call(verb, Value::Object(args), wait))
        .await
        .unwrap_or_else(|_| {
            json!({"ok": false, "error": "internal", "message": "The call to ewe Safe’s service failed."})
        })
}

/// `src` limited to `keys`, the null ones left out; a string that is
/// dropped is wiped first (it may be a secret sent under the wrong key).
fn only(src: Map<String, Value>, keys: &[&str]) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in src {
        if keys.contains(&k.as_str()) && !v.is_null() {
            out.insert(k, v);
        } else if let Value::String(mut s) = v {
            s.zeroize();
        }
    }
    out
}

fn with(pairs: &[(&str, Option<Value>)]) -> Map<String, Value> {
    pairs
        .iter()
        .filter_map(|(k, v)| v.clone().map(|v| (k.to_string(), v)))
        .collect()
}

/// A secret from the page into the args: moved, never copied; safe-client
/// wipes it once the request is sent (or couldn't be).
fn put_secret(args: &mut Map<String, Value>, key: &str, value: String) {
    args.insert(key.to_string(), Value::String(value));
}

#[tauri::command]
async fn status() -> Value {
    call("status", Map::new()).await
}

#[tauri::command]
async fn summary() -> Value {
    call("summary", Map::new()).await
}

#[tauri::command]
async fn ping() -> Value {
    call("ping", Map::new()).await
}

#[tauri::command]
async fn version() -> Value {
    call("version", Map::new()).await
}

#[tauri::command]
async fn init(place: Map<String, Value>, password: String) -> Value {
    let mut a = only(place, PLACE_KEYS);
    put_secret(&mut a, "password", password);
    call("init", a).await
}

#[tauri::command]
async fn open(place: Map<String, Value>, password: String) -> Value {
    let mut a = only(place, PLACE_KEYS);
    put_secret(&mut a, "password", password);
    call("open", a).await
}

#[tauri::command]
async fn unlock(password: String) -> Value {
    let mut a = Map::new();
    put_secret(&mut a, "password", password);
    call("unlock", a).await
}

/// Login unlock (docs/SYSTEM.md §2): the login password opens the safe.
#[tauri::command]
async fn unlock_login(login_password: String) -> Value {
    let mut a = Map::new();
    put_secret(&mut a, "login_password", login_password);
    call("unlock", a).await
}

#[tauri::command]
async fn login_status() -> Value {
    call("login-status", Map::new()).await
}

/// Turn login unlock on. The window checks the login password with
/// `unix_chkpwd` first (the daemon can't), then seals the safe under it;
/// `password` (the master) is needed only while the safe is locked.
#[tauri::command]
async fn login_enable(login_password: String, password: Option<String>) -> Value {
    let check = {
        let pw = login_password.clone();
        blocking(move || tools::check_login_password(&pw)).await
    };
    if check.get("ok").and_then(Value::as_bool) != Some(true) {
        return check;
    }
    let mut a = Map::new();
    put_secret(&mut a, "login_password", login_password);
    if let Some(p) = password {
        put_secret(&mut a, "password", p);
    }
    call("login-enable", a).await
}

#[tauri::command]
async fn login_disable() -> Value {
    call("login-disable", Map::new()).await
}

/// Check a login password on its own, for the Settings dialog's feedback.
#[tauri::command]
async fn check_login_password(login_password: String) -> Value {
    blocking(move || tools::check_login_password(&login_password)).await
}

/// `confirm` (docs/SYSTEM.md §4): type your password again for a card fill.
/// The master password, or the login password when login unlock is on.
#[tauri::command]
async fn confirm(password: Option<String>, login_password: Option<String>) -> Value {
    let mut a = Map::new();
    if let Some(p) = login_password {
        put_secret(&mut a, "login_password", p);
    } else if let Some(p) = password {
        put_secret(&mut a, "password", p);
    }
    call("confirm", a).await
}

#[tauri::command]
async fn lock() -> Value {
    call("lock", Map::new()).await
}

#[tauri::command]
async fn list(kind: Option<String>, tag: Option<String>, deleted: Option<bool>) -> Value {
    let a = with(&[
        ("kind", kind.map(Value::from)),
        ("tag", tag.map(Value::from)),
        ("deleted", deleted.map(Value::from)),
    ]);
    call("list", a).await
}

#[tauri::command]
async fn search(text: String) -> Value {
    call("search", with(&[("text", Some(Value::from(text)))])).await
}

/// `match` (a Rust keyword, hence the name).
#[tauri::command]
async fn match_items(
    class: Option<String>,
    title: Option<String>,
    url: Option<String>,
    query: Option<String>,
    limit: Option<u64>,
) -> Value {
    let a = with(&[
        ("class", class.map(Value::from)),
        ("title", title.map(Value::from)),
        ("url", url.map(Value::from)),
        ("query", query.map(Value::from)),
        ("limit", limit.map(Value::from)),
    ]);
    call("match", a).await
}

#[tauri::command]
async fn show(id: String, reveal_notes: Option<bool>) -> Value {
    let a = with(&[
        ("id", Some(Value::from(id))),
        ("reveal_notes", reveal_notes.map(Value::from)),
    ]);
    call("show", a).await
}

/// The one command that returns a secret: one field of one item, on demand.
#[tauri::command]
async fn reveal(id: String, field: String) -> Value {
    let a = with(&[
        ("id", Some(Value::from(id))),
        ("field", Some(Value::from(field))),
    ]);
    call("reveal", a).await
}

#[tauri::command]
async fn copy(id: String, field: String, clear_after: Option<u64>) -> Value {
    let a = with(&[
        ("id", Some(Value::from(id))),
        ("field", Some(Value::from(field))),
        ("clear_after", clear_after.map(Value::from)),
        // the daemon runs wl-copy on the display this window is on
        ("wayland_display", wayland_display().map(Value::from)),
    ]);
    call("copy", a).await
}

/// This window's Wayland display as an absolute socket path, so the daemon
/// reaches it whatever its own runtime directory is.
fn wayland_display() -> Option<String> {
    let d = std::env::var("WAYLAND_DISPLAY")
        .ok()
        .filter(|d| !d.is_empty())?;
    if d.starts_with('/') {
        return Some(d);
    }
    match std::env::var("XDG_RUNTIME_DIR") {
        Ok(r) if !r.is_empty() => Some(format!("{r}/{d}")),
        _ => Some(d),
    }
}

#[tauri::command]
async fn add(item: Map<String, Value>) -> Value {
    call("add", only(item, ITEM_KEYS)).await
}

#[tauri::command]
async fn edit(id: String, item: Map<String, Value>) -> Value {
    let mut a = only(item, ITEM_KEYS);
    a.insert("id".into(), Value::from(id));
    call("edit", a).await
}

/// `convert --from-1password`: the notes an earlier import made from
/// 1Password's cards and identities become cards and addresses.
#[tauri::command]
async fn convert(dry_run: Option<bool>) -> Value {
    let a = with(&[
        ("from_1password", Some(Value::from(true))),
        ("dry_run", dry_run.map(Value::from)),
    ]);
    call("convert", a).await
}

#[tauri::command]
async fn rm(id: String) -> Value {
    call("rm", with(&[("id", Some(Value::from(id)))])).await
}

#[tauri::command]
async fn restore(id: String) -> Value {
    call("restore", with(&[("id", Some(Value::from(id)))])).await
}

#[tauri::command]
async fn generate(
    length: Option<u64>,
    words: Option<u64>,
    no_symbols: Option<bool>,
    no_digits: Option<bool>,
) -> Value {
    let a = with(&[
        ("length", length.map(Value::from)),
        ("words", words.map(Value::from)),
        ("no_symbols", no_symbols.map(Value::from)),
        ("no_digits", no_digits.map(Value::from)),
    ]);
    call("generate", a).await
}

#[tauri::command]
async fn sync() -> Value {
    call("sync", Map::new()).await
}

#[tauri::command]
async fn place() -> Value {
    call("place", Map::new()).await
}

/// `password` is the current one, needed only while the safe is locked.
#[tauri::command]
async fn passwd(password: Option<String>, new_password: String) -> Value {
    let mut a = Map::new();
    if let Some(p) = password {
        put_secret(&mut a, "password", p);
    }
    put_secret(&mut a, "new_password", new_password);
    call("passwd", a).await
}

/// `import` (PROTOCOL.md, docs/IMPORT.md): a file the daemon reads itself
/// (same uid), or `op` (the 1Password app's CLI) with no file. It can take
/// minutes: `op`'s first call waits for the user to approve Safe.
#[tauri::command]
async fn import_items(
    format: String,
    file: Option<String>,
    dry_run: Option<bool>,
    folder: Option<String>,
    skip_duplicates: Option<bool>,
    vault: Option<String>,
) -> Value {
    let a = with(&[
        ("format", Some(Value::from(format))),
        ("file", file.map(Value::from)),
        ("dry_run", dry_run.map(Value::from)),
        ("folder", folder.map(Value::from)),
        ("skip_duplicates", skip_duplicates.map(Value::from)),
        // PROTOCOL.md: `vault` is a list (repeatable on the CLI)
        ("vault", vault.map(|v| Value::from(vec![v]))),
    ]);
    tauri::async_runtime::spawn_blocking(move || {
        safe_client::call("import", Value::Object(a), safe_client::wait_for("import"))
    })
    .await
    .unwrap_or_else(|_| json!({"ok": false, "error": "internal", "message": "The import failed."}))
}

/// The SSH agent's question, from the daemon's environment: the app, the
/// key's name, the app's full paths, and whether both are system programs
/// (a same-uid program can take any name: the paths say which it is).
#[derive(Clone, Debug, Default, PartialEq)]
struct Approve {
    app: String,
    key: String,
    path: String,
    system: bool,
    /// The server the key goes to, when ssh told the agent (GATE.md S27);
    /// empty when unknown.
    host: String,
    /// The request came through a forwarded agent connection.
    forwarded: bool,
    /// `ssh_confirm = once`: the answer holds until the computer turns off.
    once: bool,
}

/// What this process was started with (see the module notes).
#[derive(Clone, Debug, Default, PartialEq)]
struct Launch {
    unlock: bool,
    /// The SSH agent's question.
    approve: Option<Approve>,
    /// A card fill's confirm (docs/SYSTEM.md §4): the reason to show.
    confirm: Option<String>,
    show: Option<String>,
    new: bool,
    import: bool,
    /// The SSH page (GATE.md S28).
    ssh: bool,
}

impl Launch {
    fn parse<I: IntoIterator<Item = String>>(args: I) -> Launch {
        let mut l = Launch::default();
        let mut confirm = false;
        let mut reason: Option<String> = None;
        let mut it = args.into_iter().skip(1);
        while let Some(a) = it.next() {
            match a.as_str() {
                "--unlock" => l.unlock = true,
                "--approve" => {
                    let env = |k: &str| std::env::var(k).unwrap_or_default();
                    l.approve = Some(Approve {
                        app: env("EWE_SAFE_APPROVE_APP"),
                        key: env("EWE_SAFE_APPROVE_KEY"),
                        path: env("EWE_SAFE_APPROVE_PATH"),
                        system: env("EWE_SAFE_APPROVE_SYSTEM") == "1",
                        host: env("EWE_SAFE_APPROVE_HOST"),
                        forwarded: env("EWE_SAFE_APPROVE_FORWARDED") == "1",
                        once: env("EWE_SAFE_APPROVE_ONCE") == "1",
                    });
                }
                "--confirm" => confirm = true,
                "--reason" => reason = it.next().filter(|r| r.len() <= 200),
                "--new" => l.new = true,
                "--import" => l.import = true,
                "--ssh" => l.ssh = true,
                "--show" => l.show = it.next().filter(|id| id.len() <= 64),
                _ => {}
            }
        }
        if confirm {
            l.confirm = Some(reason.unwrap_or_default());
        }
        l
    }

    /// A compact process of its own: no single instance, a small window.
    fn compact(&self) -> bool {
        self.unlock || self.approve.is_some() || self.confirm.is_some()
    }

    fn json(&self) -> Value {
        let mode = if self.approve.is_some() {
            "approve"
        } else if self.confirm.is_some() {
            "confirm"
        } else if self.unlock {
            "unlock"
        } else {
            "main"
        };
        json!({
            "mode": mode,
            "approve": self.approve.as_ref().map(|a| json!({"app": a.app, "key": a.key, "path": a.path, "system": a.system, "host": a.host, "forwarded": a.forwarded, "once": a.once})),
            "reason": self.confirm,
            "show": self.show,
            "new": self.new,
            "import": self.import,
            "ssh": self.ssh,
        })
    }
}

#[tauri::command]
fn launch_args(l: tauri::State<'_, Launch>) -> Value {
    l.json()
}

#[tauri::command]
async fn theme_tokens() -> Value {
    blocking(tools::theme_tokens).await
}

#[tauri::command]
async fn theme_key() -> Value {
    blocking(|| Value::from(tools::theme_key())).await
}

#[tauri::command]
async fn settings_get() -> Value {
    blocking(tools::settings_get).await
}

#[tauri::command]
async fn settings_set(key: String, value: Value) -> Value {
    blocking(move || tools::settings_set(&key, &value)).await
}

#[tauri::command]
async fn passwords_provider() -> Value {
    blocking(tools::passwords_provider).await
}

#[tauri::command]
async fn use_safe_for_passwords() -> Value {
    blocking(tools::use_safe_for_passwords).await
}

#[tauri::command]
async fn cloud_status() -> Value {
    blocking(tools::cloud_status).await
}

#[tauri::command]
async fn window_classes() -> Value {
    blocking(tools::window_classes).await
}

#[tauri::command]
async fn open_url(url: String) -> Value {
    blocking(move || tools::open_url(&url)).await
}

#[tauri::command]
async fn open_ewe_sync() -> Value {
    blocking(tools::open_ewe_sync).await
}

/// A service's page (GATE.md S24) in ewe browser, else the default browser.
#[tauri::command]
async fn open_page(url: String) -> Value {
    blocking(move || tools::open_page(&url)).await
}

/// Your ewe computers (RFC-009): `ewe-remote status --offline`.
#[tauri::command]
async fn remote_status() -> Value {
    blocking(tools::remote_status).await
}

/// A terminal on one of your ewe computers: `ewe-remote terminal <id>`.
#[tauri::command]
async fn remote_terminal(id: String) -> Value {
    blocking(move || tools::remote_terminal(&id)).await
}

/// A terminal that runs `ssh <alias>` (kitty, on its own).
#[tauri::command]
async fn ssh_terminal(alias: String) -> Value {
    blocking(move || tools::ssh_terminal(&alias)).await
}

/// A file picker (the desktop portal): a 1Password export, a CSV, a .kdbx.
/// `kind` picks the filter; the path, or null when cancelled.
#[tauri::command]
async fn pick_file(app: AppHandle, kind: String) -> Value {
    let (name, exts): (&str, &[&str]) = match kind.as_str() {
        "1pux" => ("1Password export", &["1pux"]),
        "csv" => ("CSV file", &["csv"]),
        "kdbx" => ("KeePass file", &["kdbx"]),
        // a private key has no extension (id_ed25519): no filter, from ~/.ssh
        "ssh-key" => ("", &[]),
        _ => return json!({"ok": false, "error": "bad-request", "message": "Unknown file kind."}),
    };
    let picked = tauri::async_runtime::spawn_blocking(move || {
        let mut d = app.dialog().file();
        if exts.is_empty() {
            if let Some(home) = std::env::var_os("HOME") {
                d = d.set_directory(std::path::PathBuf::from(home).join(".ssh"));
            }
        } else {
            d = d.add_filter(name, exts);
        }
        d.blocking_pick_file()
    })
    .await
    .ok()
    .flatten()
    .and_then(|p| p.into_path().ok());
    match picked {
        Some(p) => json!({"ok": true, "path": p.to_string_lossy()}),
        None => json!({"ok": true, "path": null}),
    }
}

/// Print the page (the Emergency Kit); the page's print styles show only
/// the kit.
#[tauri::command]
fn print_page(window: tauri::WebviewWindow) -> Value {
    match window.print() {
        Ok(()) => json!({"ok": true}),
        Err(e) => json!({"ok": false, "error": "failed", "message": e.to_string()}),
    }
}

/// The unlock-only window is done (the safe is open, or the user gave up).
/// `--approve`'s Allow is the line `allow` on stdout AND exit 0 — the daemon
/// takes nothing less (agent.rs `window_allowed`), so a prompt that ends any
/// other way is Deny.
#[tauri::command]
fn quit_app(app: AppHandle, code: i32, launch: tauri::State<'_, Launch>) {
    if code == 0 && launch.approve.is_some() {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "allow");
        let _ = out.flush();
    }
    app.exit(code);
}

async fn blocking<F: FnOnce() -> Value + Send + 'static>(f: F) -> Value {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .unwrap_or_else(
            |_| json!({"ok": false, "error": "internal", "message": "The call failed."}),
        )
}

/// The last thing the event stream said about the daemon, for a page that
/// loads after the first `safe-daemon` event was sent.
#[tauri::command]
fn daemon_state(d: tauri::State<'_, Daemon>) -> Value {
    d.0.lock().map(|v| v.clone()).unwrap_or(Value::Null)
}

fn set_daemon(app: &AppHandle, v: Value) {
    let d = app.state::<Daemon>();
    let mut cur = match d.0.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if *cur != v {
        *cur = v.clone();
        let _ = app.emit("safe-daemon", v);
    }
}

/// Subscribe, forward, and when the daemon goes away try again: 1 s, then
/// doubling up to 30 s. Subscribing also starts a socket-activated daemon.
fn forward_events(app: AppHandle) {
    let mut backoff = Duration::from_secs(1);
    loop {
        match safe_client::subscribe() {
            Ok(mut ev) => {
                set_daemon(&app, json!({"available": true}));
                backoff = Duration::from_secs(1);
                loop {
                    match ev.next(Duration::from_secs(30)) {
                        safe_client::Next::Event(v) => {
                            let _ = app.emit("safe-event", v);
                        }
                        safe_client::Next::Quiet => continue,
                        safe_client::Next::Closed => break,
                    }
                }
                set_daemon(
                    &app,
                    json!({
                        "available": false,
                        "error": "daemon-unavailable",
                        "message": "ewe Safe’s service stopped. Trying again…",
                    }),
                );
            }
            Err(mut v) => {
                if let Value::Object(m) = &mut v {
                    m.remove("ok");
                    m.insert("available".into(), Value::from(false));
                }
                set_daemon(&app, v);
            }
        }
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

pub fn run() {
    crash::log_panics();
    let launch = Launch::parse(std::env::args());
    // The Wayland app_id is GTK's program name, set before GTK starts:
    // `ewe-safe` (ewe-safe.desktop) for the window, `ewe-safe-unlock` for
    // the compact prompt (hyprland.lua floats that class at 560×200).
    gtk::glib::set_prgname(Some(if launch.compact() {
        "ewe-safe-unlock"
    } else {
        "ewe-safe"
    }));

    let mut builder = tauri::Builder::default();
    if !launch.compact() {
        // one window: a second launch (the launcher, the picker, the plugin)
        // brings it back and hands over what it was asked to show
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.show();
                let _ = w.set_focus();
            }
            let _ = app.emit("safe-args", Launch::parse(args).json());
        }));
    }
    let unlock_only = launch.unlock;
    let compact = launch.compact();
    let approve = launch.approve.is_some();
    let confirm_only = launch.confirm.is_some();
    builder
        .plugin(tauri_plugin_dialog::init())
        .manage(Daemon::default())
        .manage(launch)
        .setup(move |app| {
            let w = if approve {
                WebviewWindowBuilder::new(app, "approve", WebviewUrl::App("index.html".into()))
                    .title("Allow the SSH key? — ewe Safe")
                    .inner_size(560.0, 200.0)
                    .resizable(false)
                    .decorations(false)
                    .center()
            } else if confirm_only {
                WebviewWindowBuilder::new(app, "confirm", WebviewUrl::App("index.html".into()))
                    .title("Confirm it’s you — ewe Safe")
                    .inner_size(560.0, 200.0)
                    .resizable(false)
                    .decorations(false)
                    .center()
            } else if unlock_only {
                WebviewWindowBuilder::new(app, "unlock", WebviewUrl::App("index.html".into()))
                    .title("Unlock ewe Safe")
                    .inner_size(560.0, 200.0)
                    .resizable(false)
                    .decorations(false)
                    .center()
            } else {
                // No minimum size: Hyprland gives a tiled window the size of
                // its tile whatever the window asks for, and a window that
                // insists on more is drawn squeezed into the tile (cropped
                // on a scale-1 screen) while the pointer is not, so every
                // hover and click lands beside what is drawn. The page takes
                // any size. (The prompts above are floated at their own
                // fixed size and keep it.)
                WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                    .title("ewe Safe")
                    .inner_size(1040.0, 680.0)
                    .decorations(false)
                    .center()
            };
            // every window, the prompts too: a lit button after the pointer
            // left is the same bug
            pointer::forget_hover_on_leave(&w.build()?);
            let handle = app.handle().clone();
            std::thread::Builder::new()
                .name("safe-events".into())
                .spawn(move || forward_events(handle))?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            import_items,
            launch_args,
            theme_tokens,
            theme_key,
            settings_get,
            settings_set,
            passwords_provider,
            use_safe_for_passwords,
            cloud_status,
            window_classes,
            open_url,
            open_ewe_sync,
            open_page,
            remote_status,
            remote_terminal,
            ssh_terminal,
            pick_file,
            print_page,
            quit_app,
            status,
            summary,
            ping,
            version,
            init,
            open,
            unlock,
            unlock_login,
            login_status,
            login_enable,
            login_disable,
            check_login_password,
            confirm,
            lock,
            list,
            search,
            match_items,
            show,
            reveal,
            copy,
            add,
            edit,
            rm,
            restore,
            generate,
            sync,
            place,
            passwd,
            daemon_state,
            ssh::ssh_add,
            ssh::ssh_new,
            ssh::ssh_adopt,
            ssh::ssh_enable,
            ssh::ssh_disable,
            ssh::ssh_status,
            ssh::ssh_takeover,
            ssh::ssh_services,
            ssh::ssh_connect,
            ssh::ssh_test,
            ssh::ssh_hosts,
            ssh::ssh_host_set,
            ssh::ssh_host_remove,
            ssh::ssh_sign,
            convert,
            keyring::keyring_status,
            keyring::keyring_repair,
            keyring::keyring_list,
        ])
        .build(tauri::generate_context!())
        .expect("error while building the ewe Safe window")
        .run(move |_app, event| {
            // A compact prompt answers with its exit code (0 = unlocked,
            // confirmed, allowed). A window closed by the compositor (Super+Q)
            // or by anything but the page's own answer asks to exit with no
            // code, and Tauri would end the process with 0 — Allow, for
            // `--approve` (0.5.3 and earlier). That is no answer: exit 1.
            if compact && let tauri::RunEvent::ExitRequested { code: None, .. } = event {
                std::process::exit(1);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_keeps_the_protocol_keys() {
        let m = json!({"title": "A", "password_value": "p", "evil": 1, "notes": null})
            .as_object()
            .cloned()
            .unwrap();
        let a = only(m, ITEM_KEYS);
        assert_eq!(
            Value::Object(a),
            json!({"title": "A", "password_value": "p"})
        );
        // a card's and an address's objects go through whole
        let m = json!({"kind": "card", "card": {"number": "4242"}, "address": {"city": "x"}})
            .as_object()
            .cloned()
            .unwrap();
        assert_eq!(only(m, ITEM_KEYS).len(), 3);
        assert!(safe_client::SECRET_OBJECTS.contains(&"card"));
    }

    #[test]
    fn with_leaves_out_what_is_missing() {
        let a = with(&[("kind", Some(Value::from("login"))), ("tag", None)]);
        assert_eq!(Value::Object(a), json!({"kind": "login"}));
    }

    #[test]
    fn launch_reads_the_window_arguments() {
        let p = |a: &[&str]| Launch::parse(a.iter().map(|s| s.to_string()));
        assert_eq!(p(&["ewe-safe-app"]), Launch::default());
        assert!(p(&["ewe-safe-app", "--unlock"]).unlock);
        assert_eq!(
            p(&["ewe-safe-app", "--show", "4f9c0d1e"]).show.as_deref(),
            Some("4f9c0d1e")
        );
        assert!(p(&["ewe-safe-app", "--new"]).new);
        assert!(p(&["ewe-safe-app", "--import"]).import);
        let s = p(&["ewe-safe-app", "--ssh"]);
        assert!(s.ssh && !s.compact());
        assert_eq!(s.json()["ssh"], true);
        // an over-long id is not an id
        assert_eq!(p(&["ewe-safe-app", "--show", &"x".repeat(65)]).show, None);
        assert_eq!(p(&["ewe-safe-app", "--unlock"]).json()["mode"], "unlock");
        let a = p(&["ewe-safe-app", "--approve"]);
        assert!(a.compact() && !a.unlock);
        assert_eq!(a.json()["mode"], "approve");
    }

    #[test]
    fn every_secret_key_the_page_can_send_is_one_safe_client_scrubs() {
        for k in [
            "password",
            "new_password",
            "password_value",
            "notes",
            "passphrase",
            "private_key",
        ] {
            assert!(safe_client::SECRET_KEYS.contains(&k), "{k}");
        }
    }
}
