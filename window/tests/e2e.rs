//! One session end to end against a real sandboxed `ewe-safed` (phase 3):
//! Setup creates the safe → a login and a card are added → the login is
//! edited → the safe locks → it unlocks → the password is revealed → an SSH
//! key is made → a `[safe]` setting is written through a fake `ewe-conf`.
//! The daemon's own events drive the window, as they do live (a thread
//! pumps them in). Then, in a headless cage (`--ignored`: needs cage and
//! wtype), the prompts as their own processes against the same kind of
//! daemon: `--unlock` opens it, `--approve` answers no to Esc and yes (with
//! `allow` printed) to Allow.
//!
//! The sandbox: its own HOME and XDG directories, a short runtime dir, no
//! logind (`EWE_SAFE_NO_LOGIND`), a cheap key derivation, a fake `op`,
//! fake ewe tools (`EWE_REPO`: `ewe-conf` writes its argv to a file,
//! `ewe-cloud` says signed out; `ewe-remote`, `ewe-plugin` refuse), and an
//! empty environment otherwise — the test runs itself in a child process
//! with `env -i` (no session bus, no Wayland display, no `SSH_AUTH_SOCK`),
//! so nothing reaches the person's safe, keyring, ewe.conf, agent or
//! desktop. Test values only, never a real secret.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use common::*;
use safe_window::back::events::{self, Event};
use safe_window::back::{Api, Daemon, Kind, PlaceArgs, Transport};
use safe_window::cx::{Filter, View};
use safe_window::launch::Launch;
use safe_window::parts::detail::Msg as D;
use safe_window::screens::edit::Msg as E;
use safe_window::screens::ssh::{Msg as S, key_new};
use safe_window::screens::{ScreenMsg, Showing, items, settings, setup, showing, unlock};
use safe_window::secret::Secret;
use safe_window::{Message, Safe};
use serde_json::{Value, json};

const MASTER: &str = "e2e-master-correct-horse";
const BANK_PW: &str = "e2e-bank-pw-Zq9!";
const NEW_PW: &str = "e2e-bank-pw-changed-7x";
const CARD: &str = "4242424242424242";
const CODE: &str = "731";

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
            "no {}: run `cargo build -p ewe-safed`",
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
    fn new(tag: &str) -> Sandbox {
        let root = std::env::temp_dir().join(format!("safe-e2e-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // the socket path must stay short (sun_path)
        let run = PathBuf::from(format!("/tmp/se-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&run);
        for d in ["state", "config", "data", "home", "bin", "ewe/bin"] {
            std::fs::create_dir_all(root.join(d)).expect("mkdir");
        }
        std::fs::create_dir_all(&run).expect("mkdir");
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let bin = root.join("bin");
        let r = root.display();
        // the daemon's side: the clipboard into a file, never the real op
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
        write_exec(&bin.join("op"), "#!/bin/sh\necho 'fake op' >&2\nexit 1\n");
        // the daemon's ewe-conf: nothing set
        write_exec(
            &bin.join("ewe-conf"),
            "#!/bin/sh\nif [ \"$1\" = get ]; then echo '{\"error\": \"no-key\"}'; exit 1; fi\necho '{\"ok\": true}'\n",
        );
        // the window's ewe tools (Python, found through EWE_REPO before any
        // installed one): ewe-conf keeps what is set and writes each argv
        let ewe = root.join("ewe/bin");
        std::fs::write(
            ewe.join("ewe-conf"),
            format!(
                "import json, sys\nstore = '{r}/conf.json'\ntry:\n    conf = json.load(open(store))\nexcept Exception:\n    conf = {{}}\nopen('{r}/ewe-conf.argv', 'a').write(json.dumps(sys.argv[1:]) + '\\n')\nif sys.argv[1:2] == ['get']:\n    print(json.dumps(conf))\nelse:\n    conf[sys.argv[2].split('.', 1)[1]] = json.loads(sys.argv[3])\n    json.dump(conf, open(store, 'w'))\n    print(json.dumps({{'ok': True}}))\n"
            ),
        )
        .expect("ewe-conf");
        std::fs::write(
            ewe.join("ewe-cloud"),
            "import json\nprint(json.dumps({'ok': True, 'signed_in': False}))\n",
        )
        .expect("ewe-cloud");
        for refused in ["ewe-remote", "ewe-plugin", "ewe-theme"] {
            std::fs::write(
                ewe.join(refused),
                "import json\nprint(json.dumps({'ok': False, 'error': 'missing', 'message': 'not here'}))\n",
            )
            .expect("tool");
        }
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

    /// A request straight to the sandbox's socket (the test's own checks).
    fn call(&self, verb: &str, args: Value) -> Value {
        match safe_client::Connection::open_at(&self.socket()) {
            Ok(mut c) => c.call(verb, args, safe_client::SLOW),
            Err(v) => v,
        }
    }

    fn conf_writes(&self) -> Vec<Value> {
        std::fs::read_to_string(self.root.join("ewe-conf.argv"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        if let Some(mut c) = self.daemon.take() {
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

/// The window's back end in the sandbox: the daemon's verbs on its socket,
/// the window's own tools for real (they find the sandbox's fakes).
struct Sandboxed(Daemon);

impl Transport for Sandboxed {
    fn call(&self, verb: &str, args: Value, wait: Duration) -> Value {
        self.0.call(verb, args, wait)
    }
    fn tool(&self, name: &str, args: &Value) -> Value {
        safe_window::back::tools::run(name, args)
    }
    fn check_login(&self, password: &Secret) -> Value {
        self.0.check_login(password)
    }
}

/// Run the window's tasks, and the daemon's events into it as they come,
/// until `until` holds (or 15 s: false).
fn wait(
    run: &mut Runner,
    a: &mut Safe,
    rx: &Receiver<Event>,
    until: impl Fn(&Safe) -> bool,
) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        while let Ok(e) = rx.try_recv() {
            run.send(a, Message::Event(e));
        }
        if run.run(a, Duration::from_millis(100), &until) {
            // what the daemon said meanwhile lands too
            std::thread::sleep(Duration::from_millis(50));
            while let Ok(e) = rx.try_recv() {
                run.send(a, Message::Event(e));
            }
            run.settle(a, Duration::from_millis(200));
            return true;
        }
    }
    until(a)
}

fn s(m: setup::Msg) -> Message {
    Message::Screen(ScreenMsg::Setup(m))
}
fn e(m: E) -> Message {
    Message::Screen(ScreenMsg::Edit(m))
}
fn it(m: items::Msg) -> Message {
    Message::Screen(ScreenMsg::Items(m))
}
fn secret(v: &str) -> Secret {
    Secret::new(v.into())
}

fn titled<'a>(a: &'a Safe, title: &str) -> Option<&'a safe_window::back::Item> {
    a.cx.items.iter().find(|i| i.title == title)
}

/// Nothing the window prints holds a secret of this session.
fn quiet(a: &Safe, run: &Runner) {
    let dump = format!(
        "{:?} {:?} {:?} {:?}",
        a.screens, run.log, a.cx.said, a.cx.error
    );
    for s in [MASTER, BANK_PW, NEW_PW, CARD, "4242 4242 4242 4242", CODE] {
        assert!(!dump.contains(s), "{s} printed");
    }
}

#[test]
fn a_session_end_to_end_against_a_real_daemon() {
    daemon_exe();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "e2e_child",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("SAFE_E2E", "1")
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(
        status.success(),
        "the session failed (run e2e_child --ignored --nocapture to see it)"
    );
}

#[test]
#[ignore = "run by a_session_end_to_end_against_a_real_daemon in a process of its own"]
fn e2e_child() {
    if std::env::var_os("SAFE_E2E").is_none() {
        return;
    }
    let mut sb = Sandbox::new("session");
    sb.start();
    // the window's process sees only the sandbox (its tools run here)
    for (k, v) in sb.env() {
        if k != "WAYLAND_DISPLAY" {
            // SAFETY: one thread so far: the test's own, before any other starts
            unsafe { std::env::set_var(k, v) };
        }
    }
    // SAFETY: as above
    unsafe { std::env::set_var("EWE_REPO", sb.root.join("ewe")) };
    assert!(
        std::env::var_os("SSH_AUTH_SOCK").is_none()
            && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none()
    );

    // the daemon's events, as the window's subscription reads them
    let (tx, rx) = std::sync::mpsc::channel::<Event>();
    let sock = sb.socket();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    let pump = std::thread::spawn(move || {
        events::pump(
            Some(&sock),
            |e| tx.send(e).is_ok(),
            || !stop2.load(std::sync::atomic::Ordering::SeqCst),
        );
    });

    let mut run = Runner::new();
    let api = Api::stand_in(Arc::new(Sandboxed(Daemon::sandboxed(sb.socket()))));
    let mut a = Safe::new(api, false, Launch::default());
    let t = a.start();
    run.push(t);
    assert!(wait(&mut run, &mut a, &rx, |a| a.cx.status.is_some()));
    assert_eq!(showing(&a), Showing::Setup);

    // 1. Setup: This computer, the master password twice, Create, the Kit kept
    for m in [
        s(setup::Msg::Choose("local")),
        s(setup::Msg::Go(setup::Step::Password)),
        s(setup::Msg::Pw(secret(MASTER))),
        s(setup::Msg::Pw2(secret(MASTER))),
        s(setup::Msg::Create),
    ] {
        run.send(&mut a, m);
    }
    assert!(
        wait(&mut run, &mut a, &rx, |a| a.screens.setup.step
            == setup::Step::Kit
            && a.cx.set_up()),
        "create: {}",
        a.screens.setup.error
    );
    run.send(&mut a, s(setup::Msg::Kept));
    assert!(wait(&mut run, &mut a, &rx, |a| showing(a)
        == Showing::Open(View::Items)));
    assert_eq!(a.cx.place_kind(), "local");

    // 2. a login
    run.send(&mut a, it(items::Msg::New(Kind::Login)));
    for m in [
        e(E::Title("Bank".into())),
        e(E::Username("sam".into())),
        e(E::Password(secret(BANK_PW))),
        e(E::Save),
    ] {
        run.send(&mut a, m);
    }
    assert!(wait(&mut run, &mut a, &rx, |a| titled(a, "Bank").is_some()
        && a.cx.ui.editing.is_none()));
    let bank = titled(&a, "Bank").unwrap().id.clone();
    assert_eq!(
        sb.call("reveal", json!({"id": bank, "field": "password"}))["value"],
        BANK_PW
    );

    // 3. a card
    run.send(&mut a, it(items::Msg::New(Kind::Card)));
    for m in [
        e(E::Number(secret("4242 4242 4242 4242"))),
        e(E::Expiry("08/29".into())),
        e(E::Code(secret(CODE))),
        e(E::Save),
    ] {
        run.send(&mut a, m);
    }
    assert!(wait(&mut run, &mut a, &rx, |a| a
        .cx
        .items
        .iter()
        .any(|i| i.kind == Kind::Card)));
    let card =
        a.cx.items
            .iter()
            .find(|i| i.kind == Kind::Card)
            .unwrap()
            .clone();
    assert_eq!(card.title, "Visa •• 4242");
    assert_eq!(
        sb.call("reveal", json!({"id": card.id, "field": "number"}))["value"],
        CARD
    );

    // 4. edit the login: its password loaded masked, a new one saved
    run.send(&mut a, Message::Pick(Filter::default()));
    run.send(&mut a, it(items::Msg::Select(bank.clone())));
    run.send(&mut a, it(items::Msg::Detail(D::Edit)));
    assert!(wait(&mut run, &mut a, &rx, |a| a
        .screens
        .edit
        .open
        .is_some()
        && a.screens.edit.loading == 0));
    assert_eq!(a.screens.edit.password.expose(), BANK_PW);
    run.send(&mut a, e(E::Password(secret(NEW_PW))));
    run.send(&mut a, e(E::Save));
    assert!(wait(&mut run, &mut a, &rx, |a| a.cx.ui.editing.is_none()
        && !a.screens.edit.saving));
    assert_eq!(
        sb.call("reveal", json!({"id": bank, "field": "password"}))["value"],
        NEW_PW
    );
    assert!(a.screens.edit.password.is_empty() && a.screens.edit.was_password.is_empty());

    // 5. lock: every secret the window held goes
    run.send(&mut a, Message::Lock);
    assert!(wait(&mut run, &mut a, &rx, |a| a.cx.locked()
        && a.cx.busy.is_empty()));
    assert!(a.cx.items.is_empty() && a.screens.items.detail.shown.is_empty());
    assert_eq!(sb.call("status", json!({}))["locked"], true);

    // 6. unlock in the window (a wrong password first)
    for (pw, open) in [("not-it", false), (MASTER, true)] {
        run.send(
            &mut a,
            Message::Screen(ScreenMsg::Unlock(unlock::Msg::Input(secret(pw)))),
        );
        run.send(
            &mut a,
            Message::Screen(ScreenMsg::Unlock(unlock::Msg::Submit)),
        );
        assert!(wait(&mut run, &mut a, &rx, |a| a.cx.busy.is_empty()
            && (a.screens.unlock.wrong
                || (!a.cx.locked() && !a.cx.items.is_empty()))));
        assert_eq!(!a.cx.locked(), open);
    }

    // 7. reveal the password in the item (the eye)
    run.send(&mut a, it(items::Msg::Select(bank.clone())));
    assert!(wait(&mut run, &mut a, &rx, |a| a
        .screens
        .items
        .detail
        .id
        .as_deref()
        == Some(bank.as_str())));
    run.send(&mut a, it(items::Msg::Detail(D::Reveal("password".into()))));
    assert!(wait(&mut run, &mut a, &rx, |a| !a
        .screens
        .items
        .detail
        .shown
        .is_empty()));
    assert_eq!(a.screens.items.detail.shown.expose(), NEW_PW);

    // 8. an SSH key: SSH keys → New → a title → Make the key
    run.send(&mut a, Message::Pick(Filter::kind(Kind::SshKey)));
    run.send(&mut a, it(items::Msg::New(Kind::SshKey)));
    assert!(wait(&mut run, &mut a, &rx, |a| a
        .screens
        .ssh
        .key_at
        .is_some()));
    for m in [key_new::Msg::Title("Work key".into()), key_new::Msg::Save] {
        run.send(&mut a, Message::Screen(ScreenMsg::Ssh(S::Key(m))));
    }
    assert!(
        wait(&mut run, &mut a, &rx, |a| titled(a, "Work key").is_some()),
        "{:?}",
        a.screens.ssh.key.error
    );
    let key = titled(&a, "Work key").unwrap();
    assert_eq!(key.kind, Kind::SshKey);
    assert!(sb.call("ssh-status", json!({}))["ok"] == true);

    // 9. a [safe] setting, written by the window's own ewe-conf (hooks on)
    run.send(&mut a, Message::Go(View::Settings));
    assert!(wait(&mut run, &mut a, &rx, |a| showing(a)
        == Showing::Open(View::Settings)));
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Settings(settings::Msg::Set(
            "lock_on_sleep",
            json!(true),
        ))),
    );
    assert!(wait(&mut run, &mut a, &rx, |_| sb
        .conf_writes()
        .iter()
        .any(|w| w[0] == "set")));
    let sets: Vec<Value> = sb
        .conf_writes()
        .into_iter()
        .filter(|w| w[0] == "set")
        .collect();
    assert_eq!(sets, vec![json!(["set", "safe.lock_on_sleep", "true"])]);
    assert!(wait(&mut run, &mut a, &rx, |a| a
        .cx
        .setting("lock_on_sleep")
        == &json!(true)));

    // nothing secret printed, all along
    quiet(&a, &run);
    eprintln!("e2e: the session ran to its end");
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    drop(rx);
    let _ = pump.join();
}

// ── the prompts as processes (headless cage) ────────────────────────────

/// `<bin> <args>` in a headless cage under its own session bus, `keys`
/// typed with wtype once it shows; its exit code and stdout. The daemon is
/// the sandbox's (EWE_SAFE_SOCKET), every other path the cage's own.
fn prompt(sb: &Sandbox, args: &[&str], env: &[(&str, &str)], keys: &[&str]) -> (String, String) {
    let out = sb
        .root
        .join(format!("prompt-{}", keys.join("_").replace('/', "")));
    std::fs::create_dir_all(&out).unwrap();
    let rt = PathBuf::from(format!("/tmp/sp-{}-{}", std::process::id(), keys.len()));
    let _ = std::fs::remove_dir_all(&rt);
    std::fs::create_dir_all(&rt).unwrap();
    std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o700)).unwrap();
    let script = r#"
      "$BIN" "$@" > "$OUT/stdout" 2> "$OUT/stderr" & app=$!
      sleep 1.5
      wtype -k Shift_L; sleep 0.3
      IFS="|" read -ra steps <<< "$STEPS"
      for s in "${steps[@]}"; do
        case "$s" in key:*) wtype -k "${s#key:}" ;; *) wtype "$s" ;; esac
        sleep 0.4
      done
      for _ in $(seq 60); do kill -0 $app 2>/dev/null || break; sleep 0.1; done
      if kill -0 $app 2>/dev/null; then echo still > "$OUT/code"; kill $app; else wait $app; echo $? > "$OUT/code"; fi
    "#;
    let mut c = Command::new("env");
    c.arg("-i")
        .arg(format!("HOME={}", sb.root.join("home").display()))
        .arg("PATH=/usr/bin:/bin")
        .arg(format!("XDG_RUNTIME_DIR={}", rt.display()))
        .args([
            "WLR_BACKENDS=headless",
            "WLR_RENDERER=pixman",
            "WLR_LIBINPUT_NO_DEVICES=1",
        ])
        .args(["LANG=C.UTF-8", "LIBEWE_SCHEME=ewe-dark"])
        .arg(format!("EWE_SAFE_SOCKET={}", sb.socket().display()))
        .arg(format!("BIN={}", env!("CARGO_BIN_EXE_ewe-safe-app-next")))
        .arg(format!("OUT={}", out.display()))
        .arg(format!("STEPS={}", keys.join("|")));
    for (k, v) in env {
        c.arg(format!("{k}={v}"));
    }
    let _ = c
        .args([
            "dbus-run-session",
            "--",
            "cage",
            "--",
            "bash",
            "-c",
            script,
            "prompt",
        ])
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let code = std::fs::read_to_string(out.join("code"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let stdout = std::fs::read_to_string(out.join("stdout")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&rt);
    (code, stdout)
}

#[test]
#[ignore = "needs cage and wtype (a headless compositor): cargo test --test e2e -- --ignored prompts"]
fn the_prompts_as_processes_against_a_real_daemon() {
    let mut sb = Sandbox::new("prompts");
    sb.start();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let api = Api::sandboxed(sb.socket(), None);
    let made = rt.block_on(api.init(
        PlaceArgs {
            place: "local".into(),
            ..PlaceArgs::default()
        },
        secret(MASTER),
    ));
    assert!(made.ok(), "init: {made:?}");
    assert!(rt.block_on(api.lock()).ok());

    // --unlock: Esc is a no, the safe stays locked
    assert_eq!(
        prompt(&sb, &["--unlock"], &[], &["key:Escape"]),
        ("1".into(), String::new())
    );
    assert_eq!(sb.call("status", json!({}))["locked"], true);
    // a wrong password then Esc: no
    assert_eq!(
        prompt(
            &sb,
            &["--unlock"],
            &[],
            &["not-it", "key:Return", "key:Escape"]
        ),
        ("1".into(), String::new())
    );
    assert_eq!(sb.call("status", json!({}))["locked"], true);
    // the master password + Enter: the daemon opens the safe, the answer is 0
    assert_eq!(
        prompt(&sb, &["--unlock"], &[], &[MASTER, "key:Return"]),
        ("0".into(), String::new())
    );
    assert_eq!(sb.call("status", json!({}))["locked"], false);

    // --approve (the daemon's question, its environment): Esc → 1, Enter
    // (on Deny) → 1, nothing printed; Tab to Allow, Enter → 0 and `allow`
    let names = [
        ("EWE_SAFE_APPROVE_APP", "ssh (from git)"),
        ("EWE_SAFE_APPROVE_KEY", "Work key"),
        (
            "EWE_SAFE_APPROVE_PATH",
            "/usr/bin/ssh, started by /usr/bin/git",
        ),
        ("EWE_SAFE_APPROVE_SYSTEM", "1"),
    ];
    assert_eq!(
        prompt(&sb, &["--approve"], &names, &["key:Escape"]),
        ("1".into(), String::new())
    );
    assert_eq!(
        prompt(&sb, &["--approve"], &names, &["key:Return"]),
        ("1".into(), String::new())
    );
    assert_eq!(
        prompt(&sb, &["--approve"], &names, &["key:Tab", "key:Return"]),
        ("0".into(), "allow\n".into())
    );
    // --confirm: the master password confirms (0), Esc doesn't (1)
    assert_eq!(
        prompt(
            &sb,
            &["--confirm", "--reason", "Fill a card"],
            &[],
            &[MASTER, "key:Return"]
        ),
        ("0".into(), String::new())
    );
    assert_eq!(
        prompt(&sb, &["--confirm"], &[], &["key:Escape"]),
        ("1".into(), String::new())
    );
}
