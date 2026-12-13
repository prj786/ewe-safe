//! The setup slice: Setup, Import and Settings — on the recording stand-in
//! (the exact verbs and fields; each secret in exactly the one request it
//! belongs to; no secret in `{:?}`; the "type it again" check; the
//! `[safe]` writes through ewe-conf) and against a real sandboxed
//! `ewe-safed` (create a safe through Setup, lock, unlock, change the master
//! password, unlock with the new one, open a safe file, import a CSV of
//! made-up rows). No real secret, no real `op`, no portal, no printing.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use safe_window::back::events::{Event, SafeEvent};
use safe_window::back::{Api, Transport};
use safe_window::cx::View;
use safe_window::demo::Demo;
use safe_window::launch::Launch;
use safe_window::screens::{ScreenMsg, Showing, import, settings, setup, showing, unlock};
use safe_window::secret::Secret;
use safe_window::{Message, Safe};
use serde_json::{Value, json};

/// Test values only, never a real secret.
const MASTER: &str = "amble-crisp-lantern-Zq91";
const NEW: &str = "velvet-harbor-tundra-77Kp";

// ── the recording stand-in, with the tools' arguments ───────────────────

/// The Tap, with every tool's arguments written down too (the ewe-conf
/// writes) and a tool's answer replaceable.
struct Rec {
    tap: Arc<Tap>,
    tools: Mutex<Vec<(String, Value)>>,
    tool_over: Mutex<Vec<(String, Value)>>,
}

impl Rec {
    fn new(scene: &str) -> Arc<Rec> {
        Arc::new(Rec {
            tap: Tap::new(Demo::for_scene(scene, true)),
            tools: Mutex::new(Vec::new()),
            tool_over: Mutex::new(Vec::new()),
        })
    }

    fn tools(&self, name: &str) -> Vec<Value> {
        self.tools
            .lock()
            .unwrap()
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, a)| a.clone())
            .collect()
    }
}

impl Transport for Rec {
    fn call(&self, verb: &str, args: Value, wait: Duration) -> Value {
        self.tap.call(verb, args, wait)
    }

    fn tool(&self, name: &str, args: &Value) -> Value {
        self.tools
            .lock()
            .unwrap()
            .push((name.to_string(), args.clone()));
        let over = self
            .tool_over
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone());
        over.unwrap_or_else(|| self.tap.tool(name, args))
    }

    fn check_login(&self, password: &Secret) -> Value {
        self.tap.check_login(password)
    }

    fn hangs(&self, verb: &str) -> bool {
        self.tap.hangs(verb)
    }
}

fn start(rec: &Arc<Rec>, run: &mut Runner) -> Safe {
    let mut a = Safe::new(Api::stand_in(rec.clone()), true, Launch::default());
    a.cx.clock = Some(safe_window::demo::clock());
    let t = a.start();
    run.push(t);
    run.settle(&mut a, STEP);
    a
}

fn su(m: setup::Msg) -> Message {
    Message::Screen(ScreenMsg::Setup(m))
}

fn st(m: settings::Msg) -> Message {
    Message::Screen(ScreenMsg::Settings(m))
}

fn im(m: import::Msg) -> Message {
    Message::Screen(ScreenMsg::Import(m))
}

fn secret(v: &str) -> Secret {
    Secret::new(v.into())
}

/// Every message in `steps`, each settled.
fn walk(run: &mut Runner, a: &mut Safe, steps: Vec<Message>) {
    for s in steps {
        run.send(a, s);
        run.settle(a, STEP);
    }
}

/// Nothing the window holds or logged shows `needle`.
fn never_printed(a: &Safe, run: &Runner, needle: &str) {
    let dump = format!("{} {} {:?}", debug(&a.screens), debug(&run.log), a.cx.said);
    assert!(!dump.contains(needle), "a secret printed");
}

// ── Setup ───────────────────────────────────────────────────────────────

#[test]
fn setup_creates_a_safe_with_the_password_in_one_request() {
    let rec = Rec::new("setup");
    let mut run = Runner::new();
    let mut a = start(&rec, &mut run);
    assert_eq!(showing(&a), Showing::Setup);
    // the window's start and Setup's mount read [safe] (as 0.5.3's
    // safe.start and Setup's $effect), the mount the account
    assert_eq!(rec.tools("settings_get").len(), 2);
    assert_eq!(rec.tools("cloud_status").len(), 1);
    walk(
        &mut run,
        &mut a,
        vec![
            su(setup::Msg::Go(setup::Step::Place)),
            su(setup::Msg::Choose("local")),
            su(setup::Msg::Go(setup::Step::Password)),
            su(setup::Msg::Pw(secret(MASTER))),
            su(setup::Msg::Pw2(secret(MASTER))),
            su(setup::Msg::Create),
        ],
    );
    assert_eq!(
        rec.tap.of("init"),
        vec![json!({"place": "local", "password": MASTER})]
    );
    assert_eq!(
        rec.tap.holding(MASTER).len(),
        1,
        "the password in its one request"
    );
    let s = &a.screens.setup;
    assert!(
        s.pw.is_empty() && s.pw2.is_empty(),
        "the fields empty once sent"
    );
    assert_eq!(s.step, setup::Step::Kit);
    // the daemon says set up, the kit stays until it is kept
    assert!(a.cx.set_up() && !a.cx.locked() && a.cx.ui.setup);
    assert_eq!(showing(&a), Showing::Setup);
    never_printed(&a, &run, MASTER);
    walk(&mut run, &mut a, vec![su(setup::Msg::Kept)]);
    assert_eq!(showing(&a), Showing::Open(View::Items));
    assert_eq!(
        a.screens.setup.step,
        setup::Step::Welcome,
        "unmounted, afresh"
    );
}

#[test]
fn setup_says_when_the_two_passwords_differ_and_sends_nothing() {
    let rec = Rec::new("setup");
    let mut run = Runner::new();
    let mut a = start(&rec, &mut run);
    walk(
        &mut run,
        &mut a,
        vec![
            su(setup::Msg::Go(setup::Step::Password)),
            su(setup::Msg::Pw(secret(MASTER))),
            su(setup::Msg::Pw2(secret("amble-crisp-lantern-Zq92"))),
            su(setup::Msg::Create),
        ],
    );
    assert_eq!(a.screens.setup.error, "The two passwords are not the same.");
    assert!(rec.tap.of("init").is_empty());
    // nothing typed is ever empty-matched either
    walk(
        &mut run,
        &mut a,
        vec![
            su(setup::Msg::Pw(Secret::default())),
            su(setup::Msg::Pw2(Secret::default())),
            su(setup::Msg::Create),
        ],
    );
    assert!(rec.tap.of("init").is_empty());
    never_printed(&a, &run, MASTER);
}

#[test]
fn setup_sends_create_once_while_the_daemon_works() {
    let rec = Rec::new("setup");
    rec.tap.hang("init");
    let mut run = Runner::new();
    let mut a = start(&rec, &mut run);
    walk(
        &mut run,
        &mut a,
        vec![
            su(setup::Msg::Go(setup::Step::Password)),
            su(setup::Msg::Pw(secret(MASTER))),
            su(setup::Msg::Pw2(secret(MASTER))),
            su(setup::Msg::Create),
            su(setup::Msg::Pw(secret(MASTER))),
            su(setup::Msg::Pw2(secret(MASTER))),
            su(setup::Msg::Create),
        ],
    );
    assert_eq!(a.cx.busy, "init");
    assert_eq!(rec.tap.of("init").len(), 1, "one create in flight");
}

#[test]
fn setup_suggests_a_passphrase_into_both_fields() {
    let rec = Rec::new("setup");
    let mut run = Runner::new();
    let mut a = start(&rec, &mut run);
    walk(
        &mut run,
        &mut a,
        vec![
            su(setup::Msg::Go(setup::Step::Password)),
            su(setup::Msg::Suggest),
        ],
    );
    assert_eq!(rec.tap.of("generate"), vec![json!({"words": 5})]);
    let s = &a.screens.setup;
    assert_eq!(s.pw.expose(), "amble-crisp-lantern-oyster-velvet");
    assert!(safe_window::secret::same(&s.pw, &s.pw2) && s.show);
    never_printed(&a, &run, "amble-crisp-lantern-oyster-velvet");
    walk(&mut run, &mut a, vec![su(setup::Msg::Create)]);
    assert_eq!(
        rec.tap.holding("amble-crisp-lantern-oyster-velvet").len(),
        1,
        "the suggestion went in init only"
    );
}

#[test]
fn setup_opens_the_known_safe_wrong_then_right() {
    let rec = Rec::new("setup-known");
    let mut run = Runner::new();
    let mut a = start(&rec, &mut run);
    walk(
        &mut run,
        &mut a,
        vec![
            su(setup::Msg::OpenKnown),
            su(setup::Msg::OpenPw(secret("nope-not-it-1"))),
            su(setup::Msg::Open),
        ],
    );
    assert!(a.screens.setup.wrong && a.screens.setup.pw.is_empty());
    assert_eq!(a.screens.setup.step, setup::Step::Open);
    walk(
        &mut run,
        &mut a,
        vec![su(setup::Msg::OpenPw(secret("mock"))), su(setup::Msg::Open)],
    );
    let opens = rec.tap.of("open");
    assert_eq!(
        opens,
        vec![
            json!({"place": "nextcloud", "location": "ewe/safe/passwords.kdbx", "password": "nope-not-it-1"}),
            json!({"place": "nextcloud", "location": "ewe/safe/passwords.kdbx", "password": "mock"}),
        ]
    );
    assert_eq!(rec.tap.holding("nope-not-it-1").len(), 1);
    assert_eq!(showing(&a), Showing::Open(View::Items));
    never_printed(&a, &run, "nope-not-it-1");
}

#[test]
fn setup_opens_a_safe_file_picked_from_the_demo() {
    let rec = Rec::new("setup");
    let mut run = Runner::new();
    let mut a = start(&rec, &mut run);
    walk(&mut run, &mut a, vec![su(setup::Msg::OpenFile)]);
    let s = &a.screens.setup;
    assert_eq!(s.step, setup::Step::Open);
    let p = s.open_place.clone().expect("a place");
    assert_eq!(
        (p.place.as_str(), p.location.as_deref()),
        ("local", Some("/home/sam/Downloads/1PasswordExport.kdbx"))
    );
}

#[test]
fn a_lock_wipes_what_setup_and_settings_hold() {
    let rec = Rec::new("setup");
    let mut run = Runner::new();
    let mut a = start(&rec, &mut run);
    walk(
        &mut run,
        &mut a,
        vec![
            su(setup::Msg::Go(setup::Step::Password)),
            su(setup::Msg::Pw(secret(MASTER))),
            su(setup::Msg::Pw2(secret(MASTER))),
        ],
    );
    run.send(
        &mut a,
        Message::Event(Event::Safe(SafeEvent::Locked("user".into()))),
    );
    let s = &a.screens.setup;
    assert!(s.pw.is_empty() && s.pw2.is_empty());

    let rec = Rec::new("settings");
    let mut a = start(&rec, &mut run);
    walk(
        &mut run,
        &mut a,
        vec![
            Message::Go(View::Settings),
            st(settings::Msg::PwOpen),
            st(settings::Msg::PwA(secret(NEW))),
        ],
    );
    assert!(a.screens.settings.pw.is_some());
    run.send(
        &mut a,
        Message::Event(Event::Safe(SafeEvent::Locked("user".into()))),
    );
    assert!(a.screens.settings.pw.is_none() && a.screens.settings.login.is_none());
    never_printed(&a, &run, NEW);
}

#[test]
fn printing_never_runs_in_the_demo_or_a_test() {
    let rec = Rec::new("setup-kit");
    let mut run = Runner::new();
    let mut a = start(&rec, &mut run);
    let t = a.update(su(setup::Msg::Print));
    assert_eq!(t.units(), 0, "no portal call");
    let f = setup::emergency::facts(
        &a.cx,
        &json!({"ok": true, "signed_in": true, "server": "https://cloud.example.org", "user": "sam", "display_name": "Sam"}),
    );
    assert_eq!(f.who, "Sam");
    assert_eq!(f.made, "13 December 2026");
    run.settle(&mut a, STEP);
}

// ── Settings ────────────────────────────────────────────────────────────

fn settings_open(scene: &str) -> (Arc<Rec>, Runner, Safe) {
    let rec = Rec::new(scene);
    let mut run = Runner::new();
    let mut a = start(&rec, &mut run);
    walk(&mut run, &mut a, vec![Message::Go(View::Settings)]);
    assert_eq!(showing(&a), Showing::Open(View::Settings));
    (rec, run, a)
}

#[test]
fn settings_write_through_ewe_conf_as_0_5_3() {
    let (rec, mut run, mut a) = settings_open("settings");
    walk(
        &mut run,
        &mut a,
        vec![
            st(settings::Msg::Set("lock_after_minutes", json!(15))),
            st(settings::Msg::Set("lock_on_screen_lock", json!(true))),
            st(settings::Msg::Set("clipboard_clear_seconds", json!(90))),
        ],
    );
    assert_eq!(
        rec.tools("settings_set"),
        vec![
            json!({"key": "lock_after_minutes", "value": 15}),
            json!({"key": "lock_on_screen_lock", "value": true}),
            json!({"key": "clipboard_clear_seconds", "value": 90}),
        ]
    );
    assert_eq!(a.cx.setting("lock_after_minutes"), &json!(15));
    // ewe-conf says no: the value goes back, and the window says so
    rec.tool_over.lock().unwrap().push((
        "settings_set".into(),
        json!({"ok": false, "error": "failed", "message": "ewe-conf did not answer."}),
    ));
    walk(
        &mut run,
        &mut a,
        vec![st(settings::Msg::Set("lock_after_minutes", json!(60)))],
    );
    assert_eq!(a.cx.setting("lock_after_minutes"), &json!(15));
    assert_eq!(a.cx.said.as_deref(), Some("ewe-conf did not answer."));
}

#[test]
fn change_the_master_password_sends_the_new_one_once() {
    let (rec, mut run, mut a) = settings_open("settings");
    // two different ones: said, nothing sent
    walk(
        &mut run,
        &mut a,
        vec![
            st(settings::Msg::PwOpen),
            st(settings::Msg::PwA(secret(NEW))),
            st(settings::Msg::PwB(secret("velvet-harbor-tundra-77Kq"))),
            st(settings::Msg::PwSubmit),
        ],
    );
    assert_eq!(
        a.screens.settings.pw.as_ref().map(|p| p.error.as_str()),
        Some("The two passwords are not the same.")
    );
    assert!(rec.tap.of("passwd").is_empty());
    walk(
        &mut run,
        &mut a,
        vec![
            st(settings::Msg::PwB(secret(NEW))),
            st(settings::Msg::PwSubmit),
        ],
    );
    assert_eq!(rec.tap.of("passwd"), vec![json!({"new_password": NEW})]);
    assert_eq!(rec.tap.holding(NEW).len(), 1);
    assert!(a.screens.settings.pw.is_none(), "the dialog closed");
    assert_eq!(
        a.cx.said.as_deref(),
        Some("The master password is changed. Your other computers will ask for it once.")
    );
    never_printed(&a, &run, NEW);
}

#[test]
fn change_the_master_password_is_sent_once_while_it_works() {
    let (rec, mut run, mut a) = settings_open("settings");
    rec.tap.hang("passwd");
    walk(
        &mut run,
        &mut a,
        vec![
            st(settings::Msg::PwOpen),
            st(settings::Msg::PwA(secret(NEW))),
            st(settings::Msg::PwB(secret(NEW))),
            st(settings::Msg::PwSubmit),
            st(settings::Msg::PwA(secret(NEW))),
            st(settings::Msg::PwB(secret(NEW))),
            st(settings::Msg::PwSubmit),
        ],
    );
    assert_eq!(rec.tap.of("passwd").len(), 1);
    assert!(a.screens.settings.pw.as_ref().is_some_and(|p| p.busy));
    assert_eq!(a.cx.busy, "passwd");
}

#[test]
fn login_unlock_checks_the_password_then_seals_once() {
    let (rec, mut run, mut a) = settings_open("settings");
    // a wrong login password: checked, never sent to the daemon
    walk(
        &mut run,
        &mut a,
        vec![
            st(settings::Msg::LoginToggle(true)),
            st(settings::Msg::LoginInput(secret("nope-login-55"))),
            st(settings::Msg::LoginSubmit),
        ],
    );
    assert_eq!(*rec.tap.login_checks.lock().unwrap(), 1);
    assert!(rec.tap.of("login-enable").is_empty());
    let l = a.screens.settings.login.as_ref().expect("the dialog stays");
    assert_eq!(l.error, "That isn't your login password.");
    assert!(l.login.is_empty());
    assert!(rec.tap.holding("nope-login-55").is_empty());
    // the right one: checked, then login-enable with it alone (the safe is open)
    walk(
        &mut run,
        &mut a,
        vec![
            st(settings::Msg::LoginInput(secret("login"))),
            st(settings::Msg::LoginSubmit),
        ],
    );
    assert_eq!(*rec.tap.login_checks.lock().unwrap(), 2);
    assert_eq!(
        rec.tap.of("login-enable"),
        vec![json!({"login_password": "login"})]
    );
    assert!(a.screens.settings.login.is_none());
    assert_eq!(
        a.cx.said.as_deref(),
        Some("Login unlock is on. Your login password opens ewe Safe on this computer.")
    );
    // on now (the status refreshed): off goes straight to the daemon
    assert!(a.cx.unlock_methods().iter().any(|m| m == "login"));
    walk(
        &mut run,
        &mut a,
        vec![st(settings::Msg::LoginToggle(false))],
    );
    assert_eq!(rec.tap.of("login-disable"), vec![json!({})]);
    never_printed(&a, &run, "nope-login-55");
}

#[test]
fn the_keyring_repair_says_what_moved_and_reads_it_again() {
    let (rec, mut run, mut a) = settings_open("settings-keyring-broken");
    let kr = a.screens.settings.kr.clone().expect("keyring-status");
    assert_eq!(kr["needs_repair"], json!(true));
    walk(&mut run, &mut a, vec![st(settings::Msg::Repair)]);
    assert_eq!(rec.tap.of("keyring-repair"), vec![json!({})]);
    assert_eq!(
        a.cx.said.as_deref(),
        Some(
            "Fixed. 2 passwords moved into your login keyring. The old keyring stays as a backup."
        )
    );
    assert_eq!(
        a.screens
            .settings
            .kr
            .as_ref()
            .map(|k| k["needs_repair"].clone()),
        Some(json!(false))
    );
}

#[test]
fn convert_checks_first_then_turns_the_notes() {
    let (rec, mut run, mut a) = settings_open("settings-convert");
    walk(&mut run, &mut a, vec![st(settings::Msg::ConvCheck)]);
    assert_eq!(
        rec.tap.of("convert"),
        vec![json!({"from_1password": true, "dry_run": true})]
    );
    assert_eq!(
        a.screens.settings.conv.as_ref().map(|c| c.converted.len()),
        Some(2)
    );
    walk(&mut run, &mut a, vec![st(settings::Msg::ConvRun)]);
    assert_eq!(rec.tap.of("convert")[1], json!({"from_1password": true}));
    assert!(a.screens.settings.conv.is_none());
    assert_eq!(
        a.cx.said.as_deref(),
        Some("2 notes are now cards and addresses.")
    );
}

// ── Import ──────────────────────────────────────────────────────────────

#[test]
fn import_checks_first_then_imports_and_offers_super_p() {
    let rec = Rec::new("import");
    let mut run = Runner::new();
    let mut a = start(&rec, &mut run);
    walk(
        &mut run,
        &mut a,
        vec![
            Message::Go(View::Import),
            im(import::Msg::Format("1password-csv")),
            im(import::Msg::Picked(Some(
                "/home/sam/Downloads/export.csv".into(),
            ))),
            im(import::Msg::Folder("From 1Password".into())),
            im(import::Msg::Run(true)),
        ],
    );
    assert_eq!(
        rec.tap.of("import"),
        vec![
            json!({"format": "1password-csv", "file": "/home/sam/Downloads/export.csv", "dry_run": true, "folder": "From 1Password"})
        ]
    );
    assert!(a.screens.import.report.is_some());
    walk(&mut run, &mut a, vec![im(import::Msg::Run(false))]);
    assert_eq!(
        rec.tap.of("import")[1],
        json!({"format": "1password-csv", "file": "/home/sam/Downloads/export.csv", "folder": "From 1Password"})
    );
    assert!(a.screens.import.done.is_some());
    assert_eq!(a.screens.import.super_p.as_deref(), Some("1password"));
    walk(&mut run, &mut a, vec![im(import::Msg::UseSafe)]);
    assert_eq!(rec.tools("use_safe_for_passwords").len(), 1);
    assert_eq!(a.screens.import.super_p_state, "done");
}

#[test]
fn import_from_op_sends_the_vault_as_a_list_and_no_file() {
    let rec = Rec::new("import");
    rec.tap.hang("import");
    let mut run = Runner::new();
    let mut a = start(&rec, &mut run);
    walk(
        &mut run,
        &mut a,
        vec![
            Message::Go(View::Import),
            im(import::Msg::Format("op")),
            im(import::Msg::Vault(" Personal ".into())),
            im(import::Msg::Run(true)),
            im(import::Msg::Run(true)),
        ],
    );
    // hung: written down without its arguments, and only once
    assert_eq!(rec.tap.of("import").len(), 1);
    assert_eq!(a.cx.busy, "import-check");
    rec.tap.unhang("import");
    let rec2 = Rec::new("import");
    let mut a = start(&rec2, &mut run);
    walk(
        &mut run,
        &mut a,
        vec![
            Message::Go(View::Import),
            im(import::Msg::Format("op")),
            im(import::Msg::Vault(" Personal ".into())),
            im(import::Msg::Run(true)),
        ],
    );
    assert_eq!(
        rec2.tap.of("import"),
        vec![json!({"format": "op", "dry_run": true, "vault": ["Personal"]})]
    );
}

#[test]
fn import_says_the_daemons_failures_in_its_words() {
    let r =
        |e: &str, m: &str| safe_window::back::Reply(json!({"ok": false, "error": e, "message": m}));
    assert_eq!(
        import::explain(&r("bad-request", "There is no verb \"import\"."), "1pux"),
        "This version of ewe Safe’s service can’t import yet. Update ewe Safe and try again."
    );
    assert_eq!(
        import::explain(&r("source-error", "not a zip"), "1pux"),
        "ewe Safe can’t read that file: not a zip"
    );
    assert_eq!(
        import::explain(&r("source-error", "op isn't installed."), "op"),
        "The 1Password app didn’t answer: op isn't installed."
    );
    assert_eq!(import::explain(&r("internal", ""), "op"), "");
}

// ── ewe-conf, the real program path (a fake ewe-conf) ───────────────────

/// `[safe]` writes run `ewe-conf set safe.<key> <json>` — hooks on (no
/// `--no-hooks`), numbers and switches only, the eight keys only — through
/// the window's own tool runner, against a fake `ewe-conf` found by
/// `EWE_REPO` (in a child process: the environment is its own).
#[test]
fn settings_set_runs_ewe_conf_set_with_hooks() {
    let dir = std::env::temp_dir().join(format!("safe-setup-conf-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    let out = dir.join("argv.jsonl");
    std::fs::write(
        dir.join("bin/ewe-conf"),
        "import json, os, sys\nopen(os.environ['SAFE_SETUP_OUT'], 'a').write(json.dumps(sys.argv[1:]) + '\\n')\nprint(json.dumps({'ok': True}))\n",
    )
    .unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "ewe_conf_child",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("EWE_REPO", &dir)
        .env("SAFE_SETUP_OUT", &out)
        .env("HOME", &dir)
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    let lines: Vec<Value> = std::fs::read_to_string(&out)
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        lines,
        vec![
            json!(["set", "safe.lock_after_minutes", "15"]),
            json!(["set", "safe.lock_on_sleep", "true"]),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "run by settings_set_runs_ewe_conf_set_with_hooks in its own process"]
fn ewe_conf_child() {
    if std::env::var_os("SAFE_SETUP_OUT").is_none() {
        return;
    }
    use safe_window::back::tools::run;
    let ok = run(
        "settings_set",
        &json!({"key": "lock_after_minutes", "value": 15}),
    );
    assert_eq!(ok, json!({"ok": true}));
    assert_eq!(
        run(
            "settings_set",
            &json!({"key": "lock_on_sleep", "value": true})
        ),
        json!({"ok": true})
    );
    // a key Safe doesn't own, or a string, never reaches ewe-conf
    assert_eq!(
        run("settings_set", &json!({"key": "place", "value": 1}))["error"],
        "bad-request"
    );
    assert_eq!(
        run(
            "settings_set",
            &json!({"key": "lock_on_sleep", "value": "yes"})
        )["error"],
        "bad-request"
    );
}

// ── a real sandboxed ewe-safed ──────────────────────────────────────────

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

/// The daemon in its own XDG directories, a short runtime dir, no logind,
/// a cheap key derivation, fake `ewe-conf`, `wl-copy` and `op`, and an
/// empty environment otherwise (tests/daemon.rs' sandbox).
struct Sandbox {
    root: PathBuf,
    run: PathBuf,
    daemon: Option<Child>,
}

impl Sandbox {
    fn new() -> Sandbox {
        let n = N.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("safe-setup-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let run = PathBuf::from(format!("/tmp/ss-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&run);
        for d in ["state", "config", "data", "home", "bin"] {
            std::fs::create_dir_all(root.join(d)).expect("mkdir");
        }
        std::fs::create_dir_all(&run).expect("mkdir");
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let bin = root.join("bin");
        write_exec(
            &bin.join("ewe-conf"),
            "#!/bin/sh\nif [ \"$1\" = get ]; then echo '{\"error\": \"no-key\"}'; exit 1; fi\necho '{\"ok\": true}'\n",
        );
        write_exec(&bin.join("wl-copy"), "#!/bin/sh\ncat > /dev/null\n");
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

    fn call(&self, verb: &str, args: Value) -> Value {
        match safe_client::Connection::open_at(&self.socket()) {
            Ok(mut c) => c.call(verb, args, safe_client::SLOW),
            Err(v) => v,
        }
    }

    fn api(&self) -> Api {
        Api::sandboxed(self.socket(), None)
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

fn unlock_with(run: &mut Runner, a: &mut Safe, pw: &str) {
    run.send(
        a,
        Message::Screen(ScreenMsg::Unlock(unlock::Msg::Input(secret(pw)))),
    );
    run.send(a, Message::Screen(ScreenMsg::Unlock(unlock::Msg::Submit)));
    run.run(a, SOON, |a| {
        a.cx.busy.is_empty() && (a.screens.unlock.wrong || !a.cx.locked())
    });
}

fn real_window(s: &Sandbox, run: &mut Runner) -> Safe {
    let mut a = Safe::new(s.api(), false, Launch::default());
    let t = a.start();
    run.push(t);
    run.run(&mut a, SOON, |a| a.cx.status.is_some());
    run.settle(&mut a, STEP);
    a
}

/// Made-up rows in 1Password 8's CSV header (docs/IMPORT.md).
const CSV: &str = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
Example Forum,https://forum.example.com,sam,made-up-forum-pw-1,,false,false,,\n\
Example Shop,https://shop.example.org,sam@example.org,made-up-shop-pw-2,,false,false,shopping,A made-up note\n";

#[test]
fn setup_lock_unlock_passwd_and_import_against_a_real_daemon() {
    let mut s = Sandbox::new();
    s.start();
    let mut run = Runner::new();
    let mut a = real_window(&s, &mut run);
    assert!(!a.cx.set_up());
    assert_eq!(showing(&a), Showing::Setup);
    // the account isn't there (the tools are off): This computer
    assert_eq!(a.screens.setup.choice, "local");

    // create the safe through Setup
    walk(
        &mut run,
        &mut a,
        vec![
            su(setup::Msg::Go(setup::Step::Place)),
            su(setup::Msg::Go(setup::Step::Password)),
            su(setup::Msg::Pw(secret(MASTER))),
            su(setup::Msg::Pw2(secret(MASTER))),
            su(setup::Msg::Create),
        ],
    );
    run.run(&mut a, SOON, |a| {
        a.screens.setup.step == setup::Step::Kit && a.cx.set_up()
    });
    assert_eq!(
        a.screens.setup.step,
        setup::Step::Kit,
        "{:?}",
        a.screens.setup.error
    );
    assert!(a.cx.set_up() && !a.cx.locked());
    assert_eq!(a.cx.place_kind(), "local");
    walk(&mut run, &mut a, vec![su(setup::Msg::Kept)]);
    assert_eq!(showing(&a), Showing::Open(View::Items));

    // lock, then open it with the new password
    run.send(&mut a, Message::Lock);
    run.run(&mut a, SOON, |a| a.cx.locked() && a.cx.busy.is_empty());
    assert_eq!(showing(&a), Showing::Unlock);
    unlock_with(&mut run, &mut a, MASTER);
    assert!(!a.cx.locked());

    // change the master password in Settings
    walk(
        &mut run,
        &mut a,
        vec![
            Message::Go(View::Settings),
            st(settings::Msg::PwOpen),
            st(settings::Msg::PwA(secret(NEW))),
            st(settings::Msg::PwB(secret(NEW))),
            st(settings::Msg::PwSubmit),
        ],
    );
    run.run(&mut a, SOON, |a| a.screens.settings.pw.is_none());
    assert!(a.screens.settings.pw.is_none());
    assert_eq!(
        a.cx.said.as_deref(),
        Some("The master password is changed. Your other computers will ask for it once.")
    );

    // lock: the old password no longer opens it, the changed one does
    run.send(&mut a, Message::Lock);
    run.run(&mut a, SOON, |a| a.cx.locked() && a.cx.busy.is_empty());
    unlock_with(&mut run, &mut a, MASTER);
    assert!(a.screens.unlock.wrong && a.cx.locked());
    unlock_with(&mut run, &mut a, NEW);
    assert!(!a.cx.locked());

    // import a CSV of made-up rows: check first, then import
    let csv = s.root.join("home/export.csv");
    std::fs::write(&csv, CSV).unwrap();
    walk(
        &mut run,
        &mut a,
        vec![
            Message::Go(View::Import),
            im(import::Msg::Format("1password-csv")),
            im(import::Msg::Picked(Some(csv.display().to_string()))),
            im(import::Msg::Run(true)),
        ],
    );
    run.run(&mut a, SOON, |a| {
        a.screens.import.report.is_some() || !a.screens.import.error.is_empty()
    });
    let rep = a
        .screens
        .import
        .report
        .clone()
        .unwrap_or_else(|| panic!("{}", a.screens.import.error));
    assert_eq!(rep["logins"], json!(2));
    walk(&mut run, &mut a, vec![im(import::Msg::Run(false))]);
    run.run(&mut a, SOON, |a| {
        a.screens.import.done.is_some() && a.cx.items.len() == 2
    });
    let mut titles: Vec<&str> = a.cx.items.iter().map(|i| i.title.as_str()).collect();
    titles.sort();
    assert_eq!(titles, ["Example Forum", "Example Shop"]);
    // the report and the summaries carry no value
    let shown = format!("{:?} {:?}", a.screens.import.done, a.cx.items);
    assert!(!shown.contains("made-up-forum-pw-1") && !shown.contains("made-up-shop-pw-2"));

    for needle in [MASTER, NEW, "made-up-forum-pw-1"] {
        never_printed(&a, &run, needle);
    }
    let _ = std::fs::remove_file(&csv);
}

#[test]
fn setup_opens_a_safe_file_against_a_real_daemon() {
    // a safe made elsewhere: its file
    let mut first = Sandbox::new();
    first.start();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let made = rt.block_on(first.api().init(
        safe_window::back::PlaceArgs {
            place: "local".into(),
            ..Default::default()
        },
        secret(MASTER),
    ));
    assert!(made.ok(), "{made:?}");
    let file = first.call("status", json!({}))["place"]["location"]
        .as_str()
        .expect("a location")
        .to_string();
    assert!(rt.block_on(first.api().lock()).ok());

    // a computer with no safe opens a copy of it through Setup's Open
    let mut s = Sandbox::new();
    s.start();
    let copy = s.root.join("home/old.kdbx");
    std::fs::copy(&file, &copy).unwrap();
    let mut run = Runner::new();
    let mut a = real_window(&s, &mut run);
    assert_eq!(showing(&a), Showing::Setup);
    walk(
        &mut run,
        &mut a,
        vec![
            su(setup::Msg::Picked(Some(copy.display().to_string()))),
            su(setup::Msg::OpenPw(secret("not-the-one-3"))),
            su(setup::Msg::Open),
        ],
    );
    run.run(&mut a, SOON, |a| {
        a.cx.busy.is_empty() && (a.screens.setup.wrong || !a.screens.setup.error.is_empty())
    });
    assert!(a.screens.setup.wrong, "{}", a.screens.setup.error);
    walk(
        &mut run,
        &mut a,
        vec![su(setup::Msg::OpenPw(secret(MASTER))), su(setup::Msg::Open)],
    );
    run.run(&mut a, SOON, |a| a.cx.set_up() && !a.cx.locked());
    assert!(a.cx.set_up() && !a.cx.locked(), "{}", a.screens.setup.error);
    assert_eq!(showing(&a), Showing::Open(View::Items));
    never_printed(&a, &run, MASTER);
}
