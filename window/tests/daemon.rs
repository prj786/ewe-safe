//! The window against a real `ewe-safed`, sandboxed the way the CLI's
//! end-to-end tests do it (crates/cli/tests/e2e.rs): its own XDG
//! directories and HOME, a short runtime dir (a socket path over 108 bytes
//! fails), no logind (`EWE_SAFE_NO_LOGIND`), a cheap key derivation
//! (`EWE_SAFE_KDF_ITERATIONS`), a fake `ewe-conf`, a fake `wl-copy` that
//! writes to a file, `EWE_SAFE_OP` naming a fake `op`, an empty environment
//! otherwise (no session bus, no Wayland display of the person's). Nothing
//! touches the person's safe, keyring, ewe.conf, clipboard or daemon.
//!
//! The daemon is the root workspace's (`../target/debug/ewe-safed`); the
//! test builds it when it isn't there (`cargo build -p ewe-safed`).

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::*;
use safe_window::Message;
use safe_window::back::events::{self, Event, SafeEvent};
use safe_window::back::{Api, ItemArgs, PlaceArgs};
use safe_window::launch::Launch;
use safe_window::parts::detail::Msg as D;
use safe_window::screens::{ScreenMsg, items, unlock};
use safe_window::secret::Secret;
use serde_json::{Value, json};

/// Test values only, never a real secret.
const MASTER: &str = "correct horse battery";
const BANK_PW: &str = "hunter2-bank-Zq9";
const BANK_NOTES: &str = "recovery-code-7781";

static N: AtomicUsize = AtomicUsize::new(0);

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn daemon_exe() -> PathBuf {
    let p = repo().join("target/debug/ewe-safed");
    if !p.exists() {
        let ok = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .args(["build", "-q", "-p", "ewe-safed"])
            .current_dir(repo())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(
            ok && p.exists(),
            "no {}: run `cargo build -p ewe-safed` in the repo root",
            p.display()
        );
    }
    p
}

fn write_exec(path: &Path, body: &str) {
    std::fs::write(path, body).expect("script");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

struct Sandbox {
    root: PathBuf,
    run: PathBuf,
    daemon: Option<Child>,
}

impl Sandbox {
    fn new() -> Sandbox {
        let n = N.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("safe-window-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // the socket path must stay short (sun_path)
        let run = PathBuf::from(format!("/tmp/sw-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&run);
        for d in ["state", "config", "data", "home", "bin"] {
            std::fs::create_dir_all(root.join(d)).expect("mkdir");
        }
        std::fs::create_dir_all(&run).expect("mkdir");
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let bin = root.join("bin");
        let r = root.display();
        // ewe-conf: `get safe` answers nothing set, `set` is written to a file
        write_exec(
            &bin.join("ewe-conf"),
            "#!/bin/sh\nif [ \"$1\" = get ]; then echo '{\"error\": \"no-key\"}'; exit 1; fi\necho '{\"ok\": true}'\n",
        );
        write_exec(
            &bin.join("wl-copy"),
            &format!(
                "#!/bin/sh\nif [ \"$1\" = --clear ]; then rm -f {r}/clip; else cat > {r}/clip; fi\n"
            ),
        );
        write_exec(
            &bin.join("wl-paste"),
            &format!("#!/bin/sh\ncat {r}/clip 2>/dev/null\n"),
        );
        // never the real 1Password CLI
        write_exec(&bin.join("op"), "#!/bin/sh\necho 'fake op' >&2\nexit 1\n");
        Sandbox {
            root,
            run,
            daemon: None,
        }
    }

    fn socket(&self) -> PathBuf {
        self.run.join("ewe-safe.sock")
    }

    fn env(&self) -> Vec<(String, String)> {
        let p = |d: &str| self.root.join(d).display().to_string();
        vec![
            ("HOME".into(), p("home")),
            ("PATH".into(), format!("{}:/usr/bin:/bin", p("bin"))),
            ("XDG_RUNTIME_DIR".into(), self.run.display().to_string()),
            ("XDG_STATE_HOME".into(), p("state")),
            ("XDG_CONFIG_HOME".into(), p("config")),
            ("XDG_DATA_HOME".into(), p("data")),
            ("EWE_SAFE_NO_LOGIND".into(), "1".into()),
            ("EWE_SAFE_KDF_ITERATIONS".into(), "2".into()),
            ("EWE_SAFE_OP".into(), format!("{}/op", p("bin"))),
            ("WAYLAND_DISPLAY".into(), "wayland-test".into()),
        ]
    }

    fn start(&mut self) {
        let log = std::fs::File::create(self.root.join("daemon.log")).expect("log");
        let child = Command::new(daemon_exe())
            .env_clear()
            .envs(self.env())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("ewe-safed");
        self.daemon = Some(child);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(15) {
            if self.call("ping", json!({}))["ok"] == true {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "the daemon didn't answer: {}",
            std::fs::read_to_string(self.root.join("daemon.log")).unwrap_or_default()
        );
    }

    /// A request straight to the sandbox's socket (the test's own setup).
    fn call(&self, verb: &str, args: Value) -> Value {
        match safe_client::Connection::open_at(&self.socket()) {
            Ok(mut c) => c.call(verb, args, safe_client::SLOW),
            Err(v) => v,
        }
    }

    fn api(&self) -> Api {
        Api::sandboxed(self.socket(), Some("wayland-test".into()))
    }

    fn clip(&self) -> String {
        std::fs::read_to_string(self.root.join("clip")).unwrap_or_default()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        if let Some(mut c) = self.daemon.take() {
            // SIGTERM by pid, as systemd stops the service
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(c.id().to_string())
                .status();
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = c.try_wait() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_dir_all(&self.run);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A sandbox with a safe on "this computer", one login in it, locked.
fn a_safe() -> (Sandbox, String) {
    let mut s = Sandbox::new();
    s.start();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let api = s.api();
    let made = rt.block_on(api.init(
        PlaceArgs {
            place: "local".into(),
            ..PlaceArgs::default()
        },
        Secret::new(MASTER.into()),
    ));
    assert!(made.ok(), "init: {made:?}");
    let added = rt.block_on(
        api.add(
            ItemArgs::new()
                .set("kind", "login")
                .set("title", "Bank")
                .set("username", "sam")
                .set("url", vec!["https://bank.example.com"])
                .secret("password_value", Secret::new(BANK_PW.into()))
                .secret("notes", Secret::new(BANK_NOTES.into())),
        ),
    );
    assert!(added.ok(), "add: {added:?}");
    let id = added
        .get("item_id")
        .as_str()
        .expect("an item id")
        .to_string();
    assert!(rt.block_on(api.lock()).ok());
    (s, id)
}

#[test]
fn the_back_end_against_a_real_daemon() {
    let (s, id) = a_safe();
    let api = s.api();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // the events, from the sandbox's socket, on their own thread
    let (tx, rx) = std::sync::mpsc::channel::<Event>();
    let sock = s.socket();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    let pump = std::thread::spawn(move || {
        events::pump(
            Some(&sock),
            |e| tx.send(e).is_ok(),
            || !stop2.load(Ordering::SeqCst),
        );
    });
    let first = rx.recv_timeout(Duration::from_secs(10)).expect("an event");
    assert!(
        matches!(first, Event::Daemon(ref d) if d.available),
        "{first:?}"
    );

    let st = rt.block_on(api.status());
    assert_eq!(
        (st.get("set_up").clone(), st.get("locked").clone()),
        (json!(true), json!(true))
    );

    // the wrong password, then the right one
    let wrong = rt.block_on(api.unlock(Secret::new("not-it".into())));
    assert_eq!(wrong.error(), "wrong-key", "{wrong:?}");
    let right = rt.block_on(api.unlock(Secret::new(MASTER.into())));
    assert!(right.ok(), "{right:?}");
    // the unlock's event (a `sync` or another may come first on a busy box)
    loop {
        match rx.recv_timeout(Duration::from_secs(10)).expect("unlocked") {
            Event::Safe(SafeEvent::Unlocked) => break,
            Event::Safe(SafeEvent::Locked(_)) => panic!("locked, not unlocked"),
            _ => continue,
        }
    }

    // the list: the summary, never the password or the notes
    let list = rt.block_on(api.list(None, None, false));
    let items = safe_window::back::items_of(&list);
    assert_eq!(items.len(), 1);
    assert_eq!(
        (items[0].title.as_str(), items[0].username.as_str()),
        ("Bank", "sam")
    );
    assert!(!list.0.to_string().contains(BANK_PW) && !list.0.to_string().contains(BANK_NOTES));

    // show: the notes, apart
    let shown = rt.block_on(api.show(id.clone(), false)).expect("show");
    assert_eq!(shown.notes.expose(), BANK_NOTES);
    assert!(!format!("{shown:?}").contains(BANK_NOTES));

    // reveal: the one call that returns a secret
    let pw = rt
        .block_on(api.reveal(id.clone(), "password".into()))
        .expect("reveal");
    assert_eq!(pw.value.expose(), BANK_PW);

    // copy: the daemon runs (the sandbox's) wl-copy, the window gets no value
    let copied = rt.block_on(api.copy(id.clone(), "password".into(), None));
    assert!(copied.ok(), "{copied:?}");
    assert!(!copied.0.to_string().contains(BANK_PW));
    let start = Instant::now();
    while s.clip() != BANK_PW && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(s.clip(), BANK_PW);

    // lock: an event, then nothing more comes out
    assert!(rt.block_on(api.lock()).ok());
    let locked = loop {
        match rx.recv_timeout(Duration::from_secs(10)).expect("locked") {
            Event::Safe(SafeEvent::Locked(r)) => break r,
            _ => continue,
        }
    };
    assert_eq!(locked, "user");
    let after = rt.block_on(api.reveal(id.clone(), "password".into()));
    assert_eq!(
        after.err().map(|r| r.error().to_string()).as_deref(),
        Some("locked")
    );

    stop.store(true, Ordering::SeqCst);
    drop(rx);
    let _ = pump.join();
}

#[test]
fn the_window_unlocks_lists_reveals_and_locks_a_real_daemon() {
    let (s, id) = a_safe();
    let mut run = Runner::new();
    let mut a = safe_window::Safe::new(s.api(), false, Launch::default());
    let t = a.start();
    run.push(t);
    run.run(&mut a, SOON, |a| a.cx.status.is_some());
    assert!(a.cx.locked() && a.cx.set_up());
    assert_eq!(
        safe_window::screens::showing(&a),
        safe_window::screens::Showing::Unlock
    );

    // a wrong password: said, the field empty
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Unlock(unlock::Msg::Input(Secret::new(
            "not-it".into(),
        )))),
    );
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Unlock(unlock::Msg::Submit)),
    );
    run.run(&mut a, SOON, |a| a.screens.unlock.wrong);
    assert!(a.screens.unlock.wrong && a.screens.unlock.password.is_empty() && a.cx.locked());

    // the right one: open, the items listed
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Unlock(unlock::Msg::Input(Secret::new(
            MASTER.into(),
        )))),
    );
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Unlock(unlock::Msg::Submit)),
    );
    run.run(&mut a, SOON, |a| !a.cx.locked() && !a.cx.items.is_empty());
    assert_eq!(a.cx.items.len(), 1);
    assert_eq!(a.cx.items[0].title, "Bank");

    // the item: its notes read, then its password shown
    run.run(&mut a, SOON, |a| !a.screens.items.detail.notes.is_empty());
    assert_eq!(a.screens.items.detail.id.as_deref(), Some(id.as_str()));
    assert_eq!(a.screens.items.detail.notes.expose(), BANK_NOTES);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Detail(D::Reveal(
            "password".into(),
        )))),
    );
    run.run(&mut a, SOON, |a| !a.screens.items.detail.shown.is_empty());
    assert_eq!(a.screens.items.detail.shown.expose(), BANK_PW);

    // lock: every secret gone from the window, the safe locked
    run.send(&mut a, Message::Lock);
    run.run(&mut a, SOON, |a| a.cx.locked() && a.cx.busy.is_empty());
    let d = &a.screens.items.detail;
    assert!(d.shown.is_empty() && d.notes.is_empty() && d.id.is_none());
    assert!(a.cx.items.is_empty());
    let dump = format!("{:?} {:?}", a.screens, run.log);
    assert!(
        !dump.contains(BANK_PW) && !dump.contains(BANK_NOTES) && !dump.contains(MASTER),
        "a secret printed"
    );
    let st = s.call("status", json!({}));
    assert_eq!(st["locked"], true);
}
