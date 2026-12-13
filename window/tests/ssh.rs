//! The ssh slice: the SSH page, its sheets, a new key, and `--approve`.
//!
//! - On the recording stand-in (the demo's answers, every call written
//!   down): the exact `ssh-*` verbs and fields, the window's tools by name
//!   (`remote_status`, `remote_terminal`, `ssh_terminal`, `open_page`), each
//!   secret (a key file's text, a passphrase) in exactly the one request it
//!   belongs to and never in `{:?}`, late answers dropped, no double
//!   submission.
//! - `--approve`: every way the prompt ends, and that only Allow is a yes.
//! - Against a real `ewe-safed` in a sandbox: a generated key and a
//!   throwaway key file go in, the list shows them, the agent's status reads.
//!   Never the person's `~/.ssh` or ssh-agent: `SSH_AUTH_SOCK` is taken out of
//!   the environment (the test runs itself again without it when it is set).
//! - A real `--approve` process in a headless cage, typed at with wtype
//!   (`#[ignore]`: needs cage, wtype and dbus-run-session; run it with
//!   `cargo test --test ssh -- --ignored`).

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::*;
use safe_window::Message;
use safe_window::app::{KeyAct, NO_ANSWER, prompt_outcome};
use safe_window::back::events::{Event, SafeEvent};
use safe_window::back::{Api, PlaceArgs, Reply};
use safe_window::cx::{Connect, Editing, Filter, View};
use safe_window::launch::{Approve, Launch, Mode};
use safe_window::screens::ssh::{self, Msg as S, connect, host_edit, key_new, takeover, words};
use safe_window::screens::{ScreenMsg, approve};
use safe_window::secret::Secret;
use serde_json::{Value, json};

/// Test values only — never a real key or passphrase.
const PASS: &str = "throwaway-pass-4417";
const KEY_TEXT: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nTEST-ONLY-NOT-A-KEY-b3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
const GH: &str = safe_window::demo::MOCK_SSH;

fn s(m: S) -> Message {
    Message::Screen(ScreenMsg::Ssh(m))
}

fn k(m: key_new::Msg) -> Message {
    s(S::Key(m))
}

fn c(m: connect::Msg) -> Message {
    s(S::Connect(m))
}

fn t(m: takeover::Msg) -> Message {
    s(S::Takeover(m))
}

/// The window unlocked on the demo's answers, on the SSH page, its facts read.
fn on_page(tap: &std::sync::Arc<Tap>, run: &mut Runner) -> safe_window::Safe {
    let mut a = started(tap, run);
    run.send(&mut a, Message::Go(View::Ssh));
    run.settle(&mut a, STEP);
    a
}

// ── --approve ───────────────────────────────────────────────────────────

fn question() -> Approve {
    Approve {
        app: "ssh (from git)".into(),
        key: "GitHub key".into(),
        path: "/usr/bin/ssh, started by /usr/bin/git".into(),
        system: true,
        host: "github.com".into(),
        forwarded: false,
        once: false,
    }
}

/// The `--approve` prompt, its Allow armed (the question showed a moment ago).
fn approving(tap: &std::sync::Arc<Tap>, run: &mut Runner) -> safe_window::Safe {
    let mut a = unarmed(tap, run);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Approve(approve::Msg::Arm)),
    );
    a
}

/// The `--approve` prompt as it appears: Allow takes no press yet.
fn unarmed(tap: &std::sync::Arc<Tap>, run: &mut Runner) -> safe_window::Safe {
    let launch = Launch {
        approve: Some(question()),
        ..Launch::default()
    };
    started_with(tap, run, launch)
}

#[test]
fn allow_takes_no_press_until_the_question_has_shown_a_moment() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = unarmed(&tap, &mut run);
    // a press that lands as the prompt appears is no Allow
    run.send(&mut a, Message::Allow);
    assert_eq!(a.answer, None);
    assert_eq!(outcome(&a), (1, None));
    // nor the button: it is not live yet (Tab to it, Enter)
    let p = safe_window::Prompt(a);
    let core = ewe::test::core_sized::<safe_window::Prompt>(ewe::iced::Size::new(560.0, 200.0));
    let mut ui = ewe::test::dark().app(&p, &core);
    ui.tab();
    ui.press(ewe::test::Named::Enter);
    assert!(!ui.messages().iter().any(|m| matches!(m, Message::Allow)));
    // the question showed: half a second later Allow is live
    let mut a = p.0;
    a.screens.approve.shown.set(true);
    run.send(&mut a, Message::Painted);
    run.run(&mut a, approve::ARM / 2, |a| a.screens.approve.armed);
    assert!(!a.screens.approve.armed, "armed before {:?}", approve::ARM);
    assert!(run.run(&mut a, approve::ARM * 2, |a| a.screens.approve.armed));
    run.send(&mut a, Message::Allow);
    assert_eq!(outcome(&a), (0, Some("allow")));
}

fn outcome(a: &safe_window::Safe) -> (i32, Option<&'static str>) {
    prompt_outcome(&a.mode, a.answer.unwrap_or(NO_ANSWER), a.allowed)
}

#[test]
fn approve_allow_is_the_one_yes_and_prints_allow() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = approving(&tap, &mut run);
    // the prompt asks the daemon nothing
    assert!(tap.names().is_empty() && tap.tools.lock().unwrap().is_empty());
    assert_eq!(outcome(&a), (1, None), "no answer yet is a no");
    run.send(&mut a, Message::Allow);
    assert_eq!(outcome(&a), (0, Some("allow")));
    // the first answer stays
    run.send(&mut a, s_deny());
    run.settle(&mut a, STEP);
    assert_eq!(outcome(&a), (0, Some("allow")));
}

fn s_deny() -> Message {
    Message::Screen(ScreenMsg::Approve(approve::Msg::Deny))
}

#[test]
fn approve_deny_esc_the_countdown_a_close_and_an_error_are_all_no() {
    // Deny
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = approving(&tap, &mut run);
    run.send(&mut a, s_deny());
    run.settle(&mut a, STEP);
    assert_eq!(outcome(&a), (1, None));
    // an Allow after the Deny changes nothing
    run.send(&mut a, Message::Allow);
    assert_eq!(outcome(&a), (1, None));

    // Esc
    let mut a = approving(&tap, &mut run);
    run.send(&mut a, Message::Key(KeyAct::Escape));
    run.settle(&mut a, STEP);
    assert_eq!(outcome(&a), (1, None));

    // a Quit(0) in --approve is no Allow
    let mut a = approving(&tap, &mut run);
    run.send(&mut a, Message::Quit(0));
    assert_eq!(outcome(&a), (1, None));

    // the countdown: 60 s without an answer is a Deny
    let mut a = approving(&tap, &mut run);
    let tick = Message::Screen(ScreenMsg::Approve(approve::Msg::Tick));
    for _ in 0..(approve::WAIT - 1) {
        run.send(&mut a, tick.clone());
    }
    run.settle(&mut a, STEP);
    assert_eq!(a.answer, None);
    assert_eq!(a.screens.approve.left, 1);
    run.send(&mut a, tick.clone());
    run.settle(&mut a, STEP);
    assert_eq!(outcome(&a), (1, None));
    // a screenshot holds it
    let mut a = approving(&tap, &mut run);
    a.cx.still = true;
    run.send(&mut a, tick);
    assert_eq!(a.screens.approve.left, approve::WAIT);

    // the window closed by the compositor: no answer, exit 1, nothing printed
    use ewe::app::App;
    let a = approving(&tap, &mut run);
    let mut p = safe_window::Prompt(a);
    let core = ewe::test::core_sized::<safe_window::Prompt>(ewe::iced::Size::new(560.0, 200.0));
    let w = core.windows[0].clone();
    let _ = p.window_closed(&core, w);
    assert_eq!(p.0.answer, None);
    assert_eq!(outcome(&p.0), (1, None));

    // the runtime failed (no answer at all), even with Allow's flag set
    let mode = Mode::Approve(question());
    assert_eq!(prompt_outcome(&mode, NO_ANSWER, false), (1, None));
    assert_eq!(prompt_outcome(&mode, NO_ANSWER, true), (1, None));
    assert_eq!(prompt_outcome(&mode, 1, true), (1, None));
}

#[test]
fn enter_on_the_approve_prompt_denies_and_only_tab_then_enter_allows() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let a = approving(&tap, &mut run);
    let p = safe_window::Prompt(a);
    let core = ewe::test::core_sized::<safe_window::Prompt>(ewe::iced::Size::new(560.0, 200.0));
    // Deny has the focus from the first frame: an Enter is a no
    let mut ui = ewe::test::dark().app(&p, &core);
    assert!(ui.has_text("Allow ssh (from git) to use GitHub key for github.com?"));
    assert!(ui.has_text("No answer is a Deny, in 60 s."));
    ui.press(ewe::test::Named::Enter);
    let got = ui.messages();
    assert!(
        got.iter()
            .any(|m| matches!(m, Message::Screen(ScreenMsg::Approve(approve::Msg::Deny)))),
        "{got:?}"
    );
    assert!(!got.iter().any(|m| matches!(m, Message::Allow)), "{got:?}");
    // a Space on Deny is a no too
    let mut ui = ewe::test::dark().app(&p, &core);
    ui.press(ewe::test::Key::Character(" ".into()));
    assert!(!ui.messages().iter().any(|m| matches!(m, Message::Allow)));
    // Tab moves to Allow; Enter there is the yes
    let mut ui = ewe::test::dark().app(&p, &core);
    ui.tab();
    ui.press(ewe::test::Named::Enter);
    let got = ui.messages();
    assert!(got.iter().any(|m| matches!(m, Message::Allow)), "{got:?}");
}

fn focus_deny(m: &Message) -> bool {
    matches!(
        m,
        Message::Screen(ScreenMsg::Approve(approve::Msg::FocusDeny))
    )
}

#[test]
fn in_approve_deny_keeps_the_focus_and_enter_after_startup_exits_1() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = approving(&tap, &mut run);
    // the first frame drew the question: Deny is focused (again, after
    // anything else that asked in that round)
    a.screens.approve.shown.set(true);
    run.send(&mut a, Message::Painted);
    run.settle(&mut a, STEP);
    assert!(run.log.iter().any(focus_deny), "{:?}", run.log);
    // a status in --approve (none is asked; one that came anyway): the
    // unlock screen leaves the focus alone (it focuses only in --unlock),
    // and Deny takes the focus again afterwards all the same
    let before = run.log.len();
    let epoch = a.cx.epoch;
    run.send(
        &mut a,
        Message::Status(
            epoch,
            Reply(json!({"ok": true, "set_up": true, "locked": false})),
        ),
    );
    run.settle(&mut a, STEP);
    assert!(
        !a.screens.unlock.mounted,
        "the unlock screen asked for the focus in --approve"
    );
    let after: Vec<&Message> = run.log[before..].iter().collect();
    assert!(after.iter().any(|m| focus_deny(m)), "{after:?}");
    // and never again (a Tab to Allow stays where it is)
    let before = run.log.len();
    run.send(&mut a, Message::Nothing);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Approve(approve::Msg::Tick)),
    );
    run.settle(&mut a, STEP);
    assert!(!run.log[before..].iter().any(focus_deny));
    assert_eq!(a.answer, None);
    // after startup the focused control is Deny: Enter → Deny → exit 1
    let p = safe_window::Prompt(a);
    let core = ewe::test::core_sized::<safe_window::Prompt>(ewe::iced::Size::new(560.0, 200.0));
    let mut ui = ewe::test::dark().app(&p, &core);
    ui.press(ewe::test::Named::Enter);
    let got = ui.messages();
    assert!(!got.iter().any(|m| matches!(m, Message::Allow)), "{got:?}");
    let mut a = p.0;
    for m in got {
        run.send(&mut a, m);
    }
    run.settle(&mut a, STEP);
    assert_eq!(outcome(&a), (1, None));
}

#[test]
fn the_approve_prompt_names_what_asks_and_warns() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let launch = Launch {
        approve: Some(Approve {
            path: "/home/sam/.local/bin/ssh (not a system program), started by /usr/bin/git".into(),
            system: false,
            forwarded: true,
            ..question()
        }),
        ..Launch::default()
    };
    let a = started_with(&tap, &mut run, launch);
    let p = safe_window::Prompt(a);
    let core = ewe::test::core_sized::<safe_window::Prompt>(ewe::iced::Size::new(560.0, 200.0));
    let mut ui = ewe::test::dark().app(&p, &core);
    assert!(ui.has_text("Through a forwarded connection: the key is used from another computer."));
    assert!(ui.has_text("Not a system app. Allow it only if you started it yourself."));
    assert!(
        ui.has_text("/home/sam/.local/bin/ssh (not a system program), started by /usr/bin/git")
    );
    let once = Approve {
        once: true,
        ..question()
    };
    assert_eq!(
        approve::question(&once),
        "Allow SSH keys until this computer turns off?"
    );
}

#[test]
fn untrusted_names_never_push_the_warnings_or_the_buttons_out_of_view() {
    // the key's title comes from the safe file (an import, a synced file:
    // anyone's), the app's label from process names: a 5 kB title over
    // many lines and an app name with a right-to-left override
    let title = format!(
        "GitHub key\n{}",
        "a very long line of a title\n".repeat(200)
    );
    assert!(title.len() > 5000);
    let raw = vec!["--approve".to_string()];
    let launch = Launch::parse_with(&raw, |k| match k {
        "EWE_SAFE_APPROVE_APP" => "ssh \u{202E}tig morf\u{202C}".into(),
        "EWE_SAFE_APPROVE_KEY" => title.clone(),
        "EWE_SAFE_APPROVE_PATH" => format!("/home/sam/.local/bin/ssh{}", "/x".repeat(500)),
        "EWE_SAFE_APPROVE_HOST" => "github.com".repeat(20),
        "EWE_SAFE_APPROVE_FORWARDED" => "1".into(),
        _ => String::new(),
    });
    let ap = launch.approve.clone().unwrap();
    // no override, no line break reaches the window
    let q = approve::question(&ap);
    assert!(!q.contains('\u{202E}') && !q.contains('\n'), "{q:?}");
    assert!(q.contains('\u{FFFD}') && q.contains('…'), "{q:?}");
    assert!(
        q.chars().count() <= 2 * 38 + 2,
        "{} chars: {q}",
        q.chars().count()
    );
    in_view(launch, &q);
    // an Approve made by hand, the names raw: the view holds the line too
    let raw = Approve {
        app: "ssh \u{202E}tig morf\u{202C}".into(),
        key: title,
        path: format!("/home/sam/.local/bin/ssh{}", "/x\n".repeat(500)),
        host: "github.com\n".repeat(20),
        system: false,
        forwarded: true,
        once: false,
    };
    let q = approve::question(&raw);
    assert!(!q.contains('\u{202E}') && !q.contains('\n'), "{q:?}");
    in_view(
        Launch {
            approve: Some(raw),
            ..Launch::default()
        },
        &q,
    );
}

/// The `--approve` prompt for `launch` at 560 × 200: the question `q`, the
/// warnings, the countdown and the buttons each whole and in the window.
fn in_view(launch: Launch, q: &str) {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let a = started_with(&tap, &mut run, launch);
    let p = safe_window::Prompt(a);
    let core = ewe::test::core_sized::<safe_window::Prompt>(ewe::iced::Size::new(560.0, 200.0));
    let mut ui = ewe::test::dark().app(&p, &core);
    let whole = |t: &ewe::iced::Rectangle, v: Option<ewe::iced::Rectangle>| {
        v.is_some_and(|v| (v.height - t.height).abs() < 0.5 && (v.y - t.y).abs() < 0.5)
    };
    // the question, whole and in the window (its top too)
    let qt = ui.raw().find(q).expect("the question");
    let qb = qt.bounds();
    assert!(
        qb.y >= 0.0 && whole(&qb, qt.visible_bounds()),
        "the question runs out of view: {qb:?}"
    );
    // then each line under it, whole, one under the other (none squeezed
    // away), the buttons last, all inside the 200 px
    let mut below = qb.y + qb.height;
    for words in [
        "Through a forwarded connection: the key is used from another computer.",
        "Not a system app. Allow it only if you started it yourself.",
        "No answer is a Deny, in 60 s.",
        "Deny",
    ] {
        let t = ui
            .raw()
            .find(words)
            .unwrap_or_else(|e| panic!("{words}: {e:?}"));
        let b = t.bounds();
        assert!(
            b.height >= 10.0
                && whole(&b, t.visible_bounds())
                && b.y >= below
                && b.y + b.height <= 200.0
                && b.x + b.width <= 560.0,
            "{words} is out of view: {b:?} (visible {:?}, below {below})",
            t.visible_bounds()
        );
        below = b.y + b.height;
    }
    let allow = ui.raw().find("Allow").expect("Allow");
    assert!(whole(&allow.bounds(), allow.visible_bounds()));
}

// ── the page ────────────────────────────────────────────────────────────

#[test]
fn the_page_reads_the_agent_the_hosts_the_places_and_your_computers() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    tap.take();
    tap.tools.lock().unwrap().clear();
    run.send(&mut a, Message::Go(View::Ssh));
    run.settle(&mut a, STEP);
    assert_eq!(tap.names(), ["ssh-status", "ssh-hosts", "ssh-services"]);
    // ssh-status names this window's own agent socket, nothing else
    let st = &tap.of("ssh-status")[0];
    assert!(
        st.as_object().unwrap().keys().all(|k| k == "ssh_auth_sock"),
        "{st}"
    );
    assert_eq!(tap.of("ssh-hosts")[0], json!({}));
    assert_eq!(*tap.tools.lock().unwrap(), ["remote_status"]);
    assert!(a.cx.ssh.services.as_array().is_some_and(|v| v.len() == 12));
    assert_eq!(
        words::gate_of(&a.cx.ssh.status, &a.cx.ssh.hosts).map(|g| g.kind),
        Some(words::GateKind::Off)
    );
    // an item changed: read again, the catalogue not
    tap.take();
    run.send(&mut a, Message::Event(Event::Safe(SafeEvent::Changed)));
    run.settle(&mut a, STEP);
    let names = tap.names();
    assert!(
        names.contains(&"ssh-status".to_string()) && !names.contains(&"ssh-services".to_string()),
        "{names:?}"
    );
    // the page draws
    let w = safe_window::Window(a);
    let core = ewe::test::core_sized::<safe_window::Window>(ewe::iced::Size::new(1040.0, 680.0));
    let mut ui = ewe::test::app(&w, &core);
    assert!(ui.has_text("Make ewe Safe your SSH agent"));
    assert!(ui.has_text("Turn on"));
}

#[test]
fn turn_on_sends_the_choice_once_while_it_runs() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = on_page(&tap, &mut run);
    tap.take();
    run.send(&mut a, s(S::Choice("first-use".into())));
    tap.hang("ssh-enable");
    run.send(&mut a, s(S::TurnOn));
    run.send(&mut a, s(S::TurnOn));
    run.send(&mut a, s(S::SetConfirm("never".into())));
    run.settle(&mut a, STEP);
    assert_eq!(tap.names(), ["ssh-enable"], "one at a time");
    assert_eq!(a.cx.busy, "ssh-enable");
    // the answer: on, the page read again
    let mut a = on_page(&tap, &mut run);
    tap.unhang("ssh-enable");
    a.cx.busy = "";
    tap.take();
    run.send(&mut a, s(S::Choice("first-use".into())));
    run.send(&mut a, s(S::TurnOn));
    run.settle(&mut a, STEP);
    assert_eq!(tap.of("ssh-enable"), [json!({"confirm": "first-use"})]);
    assert!(tap.names().contains(&"ssh-status".to_string()));
    assert_eq!(
        a.cx.said.as_deref(),
        Some("ewe Safe is your SSH agent now.")
    );
    assert_eq!(a.cx.ssh.status["enabled"], true);
    // the same choice again asks nothing; another one does
    tap.take();
    run.send(&mut a, s(S::SetConfirm("first-use".into())));
    run.send(&mut a, s(S::SetConfirm("never".into())));
    run.settle(&mut a, STEP);
    assert_eq!(tap.of("ssh-enable"), [json!({"confirm": "never"})]);
}

#[test]
fn turning_the_agent_off_asks_in_a_dialog_first() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = on_page(&tap, &mut run);
    run.send(&mut a, s(S::Menu(Some(ssh::MenuOf::Gate))));
    run.send(&mut a, s(S::TurnOffAsk));
    assert!(a.screens.ssh.turning_off && a.screens.ssh.menu.is_none());
    assert!(tap.of("ssh-disable").is_empty());
    run.send(&mut a, s(S::CloseDialog));
    assert!(!a.screens.ssh.turning_off);
    run.send(&mut a, s(S::TurnOffAsk));
    run.send(&mut a, s(S::TurnOff));
    run.settle(&mut a, STEP);
    assert_eq!(tap.of("ssh-disable"), [json!({})]);
    assert_eq!(a.cx.said.as_deref(), Some("ewe Safe’s SSH agent is off."));
}

#[test]
fn a_hosts_check_its_terminal_and_a_late_answer() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = on_page(&tap, &mut run);
    tap.take();
    run.send(&mut a, s(S::Check("github.com".into())));
    run.settle(&mut a, STEP);
    assert_eq!(tap.of("ssh-test"), [json!({"target": "github.com"})]);
    match a.screens.ssh.checks.get("github.com") {
        Some(ssh::Check::Done(r)) => assert_eq!(r["message"], "Connected to GitHub as sam."),
        other => panic!("{other:?}"),
    }
    // an answer to an earlier check lands nowhere
    run.send(
        &mut a,
        s(S::Checked(
            "github.com".into(),
            1,
            Reply(json!({"ok": true, "message": "old"})),
        )),
    );
    assert!(
        matches!(a.screens.ssh.checks.get("github.com"), Some(ssh::Check::Done(r)) if r["message"] != "old")
    );
    // a second Check while one runs asks once
    tap.take();
    tap.hang("ssh-test");
    run.send(&mut a, s(S::Check("work".into())));
    run.send(&mut a, s(S::Check("work".into())));
    run.settle(&mut a, STEP);
    assert_eq!(tap.names(), ["ssh-test"]);
    // Open: the terminal, a tool (never a shell)
    tap.tools.lock().unwrap().clear();
    run.send(&mut a, s(S::Terminal("work".into())));
    run.send(&mut a, s(S::RemoteTerminal("a1b2c3d4e5f60718".into())));
    run.settle(&mut a, STEP);
    // the two run side by side: in either order
    let mut tools = tap.tools.lock().unwrap().clone();
    tools.sort();
    assert_eq!(tools, ["remote_terminal", "ssh_terminal"]);
}

#[test]
fn a_host_added_changed_and_removed_with_its_exact_fields() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = on_page(&tap, &mut run);
    tap.take();
    let h = |m: host_edit::Msg| s(S::Host(m));
    // saved empty: said, nothing sent
    run.send(&mut a, s(S::HostAdd));
    run.send(&mut a, h(host_edit::Msg::Save));
    let he = a.screens.ssh.host_edit.as_ref().unwrap();
    assert_eq!(he.error, "Give the host a name. You type it after ssh.");
    for (alias, port, err) in [
        (
            "my server",
            "",
            "A name can’t have a space, *, ? or !, and can’t start with -.",
        ),
        (
            "github.com",
            "",
            "There is a host called github.com already. Pick another name.",
        ),
        ("box", "70000", "The port is a number from 1 to 65535."),
    ] {
        run.send(&mut a, h(host_edit::Msg::Alias(alias.into())));
        run.send(&mut a, h(host_edit::Msg::Port(port.into())));
        run.send(&mut a, h(host_edit::Msg::Save));
        assert_eq!(a.screens.ssh.host_edit.as_ref().unwrap().error, err);
    }
    assert!(tap.of("ssh-host-set").is_empty());
    run.send(&mut a, h(host_edit::Msg::Alias("box".into())));
    run.send(&mut a, h(host_edit::Msg::Address("box.example.org".into())));
    run.send(&mut a, h(host_edit::Msg::User("sam".into())));
    run.send(&mut a, h(host_edit::Msg::Port("2222".into())));
    run.send(&mut a, h(host_edit::Msg::Save));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("ssh-host-set"),
        [
            json!({"alias": "box", "host": "box.example.org", "user": "sam", "port": 2222, "no_key": true})
        ]
    );
    assert!(a.screens.ssh.host_edit.is_none(), "saved: the sheet closes");
    // Edit dev-vm: the name kept, the key it uses
    tap.take();
    run.send(&mut a, s(S::HostEdit("dev-vm".into())));
    let he = a.screens.ssh.host_edit.as_ref().unwrap();
    assert_eq!(
        (he.alias.as_str(), he.address.as_str(), he.user.as_str()),
        ("dev-vm", "20.61.14.2", "azureuser")
    );
    run.send(&mut a, h(host_edit::Msg::Alias("renamed".into())));
    run.send(&mut a, h(host_edit::Msg::Save));
    run.settle(&mut a, STEP);
    let set = &tap.of("ssh-host-set")[0];
    assert_eq!(set["alias"], "dev-vm");
    assert_eq!(set["key"], "0b6d2a1c-5556-4c3d-8e9f-0a1b2c3d4e01");
    // Remove asks first
    tap.take();
    run.send(&mut a, s(S::RemoveAsk("work".into())));
    assert!(tap.of("ssh-host-remove").is_empty());
    run.send(&mut a, s(S::Remove));
    run.send(&mut a, s(S::Remove));
    run.settle(&mut a, STEP);
    assert_eq!(tap.of("ssh-host-remove"), [json!({"alias": "work"})]);
    assert_eq!(a.cx.said.as_deref(), Some("Removed work."));
}

#[test]
fn signing_asks_for_the_git_email_when_git_has_none() {
    let mut demo = safe_window::demo::Demo::for_scene("main", true);
    safe_window::screens::ssh::demo_scene(&mut demo, "ssh-sign-email");
    let tap = Tap::new(demo);
    let mut run = Runner::new();
    let mut a = on_page(&tap, &mut run);
    tap.take();
    run.send(&mut a, s(S::Sign(GH.into(), "GitHub key".into(), true)));
    run.settle(&mut a, STEP);
    assert_eq!(tap.of("ssh-sign"), [json!({"item_id": GH})]);
    assert!(a.screens.ssh.sign_ask.is_some());
    run.send(&mut a, s(S::SignSubmit));
    assert_eq!(
        a.screens.ssh.sign_ask.as_ref().unwrap().error,
        "Type the email you use in Git."
    );
    run.send(&mut a, s(S::SignEmail("sam@example.org".into())));
    run.send(&mut a, s(S::SignSubmit));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("ssh-sign")[1],
        json!({"item_id": GH, "email": "sam@example.org"})
    );
    assert!(a.screens.ssh.sign_ask.is_none());
    assert_eq!(
        a.cx.said.as_deref(),
        Some("Git signs your commits with GitHub key now.")
    );
    // copy a public key: the daemon's copy, kept on the clipboard
    tap.take();
    run.send(&mut a, s(S::CopyKey(GH.into(), "GitHub key".into())));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("copy"),
        [json!({"id": GH, "field": "public_key", "clear_after": 0})]
    );
    assert_eq!(
        a.cx.said.as_deref(),
        Some("Copied the public key of GitHub key.")
    );
}

// ── a new key ───────────────────────────────────────────────────────────

/// A throwaway file outside any `~/.ssh`, holding `text`.
fn temp_file(name: &str, text: &[u8]) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "safe-ssh-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    p
}

#[test]
fn make_a_new_key_sends_its_title_and_type() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Pick(Filter::kind(safe_window::back::Kind::SshKey)),
    );
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(
            safe_window::screens::items::Msg::NewPressed,
        )),
    );
    run.settle(&mut a, STEP);
    assert_eq!(a.screens.ssh.key.way, "new");
    tap.take();
    run.send(&mut a, k(key_new::Msg::Save));
    assert_eq!(a.screens.ssh.key.error, "A title is needed.");
    run.send(&mut a, k(key_new::Msg::Title("Laptop key".into())));
    run.send(&mut a, k(key_new::Msg::Type("ecdsa".into())));
    tap.hang("ssh-new");
    run.send(&mut a, k(key_new::Msg::Save));
    run.send(&mut a, k(key_new::Msg::Save));
    run.settle(&mut a, STEP);
    assert_eq!(tap.names(), ["ssh-new"], "one Save at a time");
    // answered: the key is chosen, the editor closes
    tap.unhang("ssh-new");
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Pick(Filter::kind(safe_window::back::Kind::SshKey)),
    );
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(
            safe_window::screens::items::Msg::NewPressed,
        )),
    );
    run.settle(&mut a, STEP);
    tap.take();
    run.send(&mut a, k(key_new::Msg::Title("Laptop key".into())));
    run.send(&mut a, k(key_new::Msg::Type("ecdsa".into())));
    run.send(&mut a, k(key_new::Msg::Save));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("ssh-new")[0],
        json!({"title": "Laptop key", "type": "ecdsa"})
    );
    assert!(a.cx.ui.editing.is_none());
    assert_eq!(a.cx.said.as_deref(), Some("Made a new SSH key."));
    let id = a.cx.ui.selected.clone().unwrap();
    assert!(
        a.cx.items
            .iter()
            .any(|i| i.id == id && i.title == "Laptop key"),
        "the list read again"
    );
}

#[test]
fn a_key_file_and_its_passphrase_go_in_exactly_their_one_request() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = on_page(&tap, &mut run);
    let file = temp_file("id_test", KEY_TEXT.as_bytes());
    run.send(&mut a, s(S::NewKey("file".into())));
    run.settle(&mut a, STEP);
    assert_eq!(a.screens.ssh.key.way, "file");
    assert!(a.screens.ssh.key_at.as_ref().is_some_and(|m| m.sheet));
    tap.take();
    run.send(&mut a, k(key_new::Msg::Save));
    assert_eq!(
        a.screens.ssh.key.error,
        "Choose the private key file first."
    );
    // the file chooser in a test is the dev mock's answer, never the portal
    run.send(&mut a, k(key_new::Msg::Choose));
    run.settle(&mut a, STEP);
    assert_eq!(a.screens.ssh.key.file, key_new::DEMO_FILE);
    run.send(&mut a, k(key_new::Msg::File(file.display().to_string())));
    // the daemon wants the passphrase
    tap.answer(
        "ssh-add",
        json!({"ok": false, "error": "bad-request", "message": "This key has a passphrase: give it too."}),
    );
    run.send(&mut a, k(key_new::Msg::Save));
    run.settle(&mut a, STEP);
    assert!(a.screens.ssh.key.needs_pass);
    assert_eq!(
        a.screens.ssh.key.error,
        "This key has a passphrase: give it too."
    );
    let first = tap.of("ssh-add");
    assert_eq!(first.len(), 1);
    assert_eq!(first[0]["private_key"], KEY_TEXT);
    assert_eq!(first[0]["file_name"], "id_test");
    assert!(first[0].get("passphrase").is_none());
    // now with it
    tap.take();
    tap.answer(
        "ssh-add",
        json!({"ok": true, "item_id": "0b6d2a1c-0099-4c3d-8e9f-0a1b2c3d4e0a"}),
    );
    run.send(&mut a, k(key_new::Msg::Pass(Secret::new(PASS.into()))));
    run.send(&mut a, k(key_new::Msg::Title("Test key".into())));
    run.send(&mut a, k(key_new::Msg::Save));
    // the field is empty the moment it is sent
    assert!(a.screens.ssh.key.passphrase.is_empty());
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.holding(PASS).len(),
        1,
        "the passphrase in exactly one request"
    );
    let (verb, args) = &tap.holding(PASS)[0];
    assert_eq!(verb, "ssh-add");
    assert_eq!(
        args,
        &json!({"file_name": "id_test", "title": "Test key", "private_key": KEY_TEXT, "passphrase": PASS})
    );
    assert!(tap.holding(KEY_TEXT).iter().all(|(v, _)| v == "ssh-add"));
    assert_eq!(a.cx.said.as_deref(), Some("Added the SSH key."));
    assert!(a.cx.ui.editing.is_none());
    let dump = format!("{} {}", debug(&a.screens), debug(&run.log));
    assert!(
        !dump.contains(PASS) && !dump.contains("TEST-ONLY-NOT-A-KEY"),
        "a secret printed"
    );
    let _ = std::fs::remove_dir_all(file.parent().unwrap());
}

#[test]
fn a_file_bigger_than_a_key_is_not_read_and_your_own_keys_never_in_a_demo() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = on_page(&tap, &mut run);
    let big = temp_file("big", &vec![b'k'; 1024 * 1024 + 1]);
    run.send(&mut a, s(S::NewKey("file".into())));
    run.settle(&mut a, STEP);
    tap.take();
    run.send(&mut a, k(key_new::Msg::File(big.display().to_string())));
    run.send(&mut a, k(key_new::Msg::Save));
    run.settle(&mut a, STEP);
    assert!(tap.of("ssh-add").is_empty());
    assert!(
        a.screens
            .ssh
            .key
            .error
            .ends_with("is too big to be a private key."),
        "{}",
        a.screens.ssh.key.error
    );
    let _ = std::fs::remove_dir_all(big.parent().unwrap());
    // the demo (and every test) never reads the person's ~/.ssh
    run.send(&mut a, k(key_new::Msg::File("~/.ssh/id_ed25519".into())));
    run.send(&mut a, k(key_new::Msg::Save));
    run.settle(&mut a, STEP);
    assert!(tap.of("ssh-add").is_empty());
    assert_eq!(
        a.screens.ssh.key.error,
        "The demo doesn’t read your key files."
    );
}

// ── Move SSH to ewe Safe ────────────────────────────────────────────────

fn gate_tap(scene: &str) -> std::sync::Arc<Tap> {
    let mut demo = safe_window::demo::Demo::for_scene("main", true);
    safe_window::screens::ssh::demo_scene(&mut demo, scene);
    Tap::new(demo)
}

#[test]
fn the_takeover_runs_dry_then_moves_with_each_passphrase_once() {
    let tap = gate_tap("ssh-takeover");
    let mut run = Runner::new();
    let mut a = on_page(&tap, &mut run);
    tap.take();
    run.send(&mut a, s(S::OpenTakeover));
    run.settle(&mut a, STEP);
    assert_eq!(tap.of("ssh-takeover"), [json!({"dry_run": true})]);
    let tk = a.screens.ssh.takeover.as_ref().unwrap();
    assert_eq!(tk.phase, takeover::Phase::Plan);
    assert_eq!(
        tk.plan.as_ref().unwrap()["needs_passphrase"],
        json!(["/home/sam/.ssh/id_rsa_work"])
    );
    run.send(
        &mut a,
        t(takeover::Msg::Pass(
            "/home/sam/.ssh/id_rsa_work".into(),
            Secret::new(PASS.into()),
        )),
    );
    // an empty one is left out
    run.send(
        &mut a,
        t(takeover::Msg::Pass(
            "/home/sam/.ssh/other".into(),
            Secret::new(String::new()),
        )),
    );
    tap.take();
    tap.hang("ssh-takeover");
    run.send(&mut a, t(takeover::Msg::Move));
    run.send(&mut a, t(takeover::Msg::Move));
    run.settle(&mut a, STEP);
    assert_eq!(tap.names(), ["ssh-takeover"], "one move");
    assert!(a.screens.ssh.takeover.as_ref().unwrap().pass.is_empty());
    // again, answered
    tap.unhang("ssh-takeover");
    let mut a = on_page(&tap, &mut run);
    run.send(&mut a, s(S::OpenTakeover));
    run.settle(&mut a, STEP);
    run.send(
        &mut a,
        t(takeover::Msg::Pass(
            "/home/sam/.ssh/id_rsa_work".into(),
            Secret::new(PASS.into()),
        )),
    );
    tap.take();
    run.send(&mut a, t(takeover::Msg::Move));
    run.settle(&mut a, STEP);
    let moved = tap.of("ssh-takeover");
    assert_eq!(
        moved,
        [json!({"passphrases": {"/home/sam/.ssh/id_rsa_work": PASS}})]
    );
    assert_eq!(tap.holding(PASS).len(), 1);
    let tk = a.screens.ssh.takeover.as_ref().unwrap();
    assert_eq!(tk.phase, takeover::Phase::Done);
    // the demo's key file wants "mock": this one stays out, said why
    let done = tk.done.as_ref().unwrap();
    assert_eq!(done["imported"].as_array().unwrap().len(), 1);
    assert_eq!(done["skipped"][0]["reason"], "That passphrase is wrong.");
    let dump = format!("{} {}", debug(&a.screens), debug(&run.log));
    assert!(!dump.contains(PASS), "a passphrase printed");
    // Done closes
    run.send(&mut a, t(takeover::Msg::Close));
    run.settle(&mut a, STEP);
    assert!(a.screens.ssh.takeover.is_none() && !a.cx.ui.takeover);
}

#[test]
fn a_failed_dry_run_says_so_and_tries_again() {
    let tap = gate_tap("ssh-takeover-error");
    let mut run = Runner::new();
    let mut a = on_page(&tap, &mut run);
    run.send(&mut a, s(S::OpenTakeover));
    run.settle(&mut a, STEP);
    let tk = a.screens.ssh.takeover.as_ref().unwrap();
    assert_eq!(tk.error, "ewe-conf didn't answer.");
    assert!(tk.plan.is_none());
    tap.take();
    run.send(&mut a, t(takeover::Msg::Retry));
    run.settle(&mut a, STEP);
    assert_eq!(tap.of("ssh-takeover"), [json!({"dry_run": true})]);
}

#[test]
fn the_lock_wipes_every_passphrase_and_closes_the_sheets() {
    let tap = gate_tap("ssh-takeover");
    let mut run = Runner::new();
    let mut a = on_page(&tap, &mut run);
    run.send(&mut a, s(S::OpenTakeover));
    run.settle(&mut a, STEP);
    run.send(
        &mut a,
        t(takeover::Msg::Pass(
            "/home/sam/.ssh/id_rsa_work".into(),
            Secret::new(PASS.into()),
        )),
    );
    a.cx.ui.editing = Some(Editing {
        new: true,
        id: None,
        kind: safe_window::back::Kind::SshKey,
        way: Some("file".into()),
    });
    run.send(&mut a, Message::Nothing);
    run.send(&mut a, k(key_new::Msg::Pass(Secret::new(PASS.into()))));
    assert_eq!(a.screens.ssh.key.passphrase.expose(), PASS);
    // the lock (the window's own, the demo locks too)
    run.send(&mut a, Message::Lock);
    run.settle(&mut a, STEP);
    assert!(a.cx.locked());
    assert!(a.screens.ssh.key.passphrase.is_empty());
    assert!(a.screens.ssh.takeover.is_none() && a.screens.ssh.connect.is_none());
    assert!(!format!("{:?}", a.screens).contains(PASS));
}

// ── Connect ─────────────────────────────────────────────────────────────

#[test]
fn connect_github_a_new_key_a_second_account_copy_open_and_check() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = on_page(&tap, &mut run);
    tap.take();
    run.send(
        &mut a,
        s(S::OpenConnect(Connect {
            service: Some("github".into()),
            key: None,
        })),
    );
    run.settle(&mut a, STEP);
    let cs = a.screens.ssh.connect.as_ref().unwrap();
    assert_eq!(
        (cs.step, cs.way.as_str(), cs.title.as_str()),
        (1, "new", "GitHub")
    );
    // a new key for github.com, which uses another key: the conflict
    run.send(&mut a, c(connect::Msg::Next));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("ssh-connect"),
        [json!({"service": "github", "title": "GitHub", "no_open": true})]
    );
    let cs = a.screens.ssh.connect.as_ref().unwrap();
    let k = cs.conflict.as_ref().unwrap();
    assert_eq!(
        (k.alias.as_str(), k.title.as_str(), k.yours),
        ("github.com", "GitHub key", false)
    );
    assert_eq!(cs.second, "github-2");
    // a bad name is said, nothing sent
    tap.take();
    run.send(&mut a, c(connect::Msg::Second("my account".into())));
    run.send(&mut a, c(connect::Msg::UseName));
    assert!(tap.of("ssh-connect").is_empty());
    run.send(&mut a, c(connect::Msg::Second("github-2".into())));
    run.send(&mut a, c(connect::Msg::UseName));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("ssh-connect"),
        [json!({"service": "github", "title": "GitHub", "alias": "github-2", "no_open": true})]
    );
    let cs = a.screens.ssh.connect.as_ref().unwrap();
    assert_eq!(cs.step, 2);
    let made = cs.done.as_ref().unwrap()["item_id"]
        .as_str()
        .unwrap()
        .to_string();
    // Copy: the daemon's copy of the public key; Open: the page (a tool)
    tap.take();
    tap.tools.lock().unwrap().clear();
    run.send(&mut a, c(connect::Msg::Copy));
    run.send(&mut a, c(connect::Msg::OpenPage));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("copy")[0],
        json!({"id": made, "field": "public_key", "clear_after": 0})
    );
    assert_eq!(*tap.tools.lock().unwrap(), ["open_page"]);
    assert!(a.screens.ssh.connect.as_ref().unwrap().copied);
    // step 3: the check on the name connect gave
    run.send(&mut a, c(connect::Msg::Next));
    tap.take();
    run.send(&mut a, c(connect::Msg::Check));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("ssh-test"),
        [json!({"target": "github-2", "key": made})]
    );
    run.send(&mut a, c(connect::Msg::Close));
    run.settle(&mut a, STEP);
    assert!(a.cx.ui.connect.is_none() && a.screens.ssh.connect.is_none());
}

#[test]
fn connect_a_server_opens_a_terminal_once_it_has_an_address() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = on_page(&tap, &mut run);
    run.send(
        &mut a,
        s(S::OpenConnect(Connect {
            service: Some("server".into()),
            key: None,
        })),
    );
    run.settle(&mut a, STEP);
    run.send(&mut a, c(connect::Msg::Next));
    tap.take();
    run.send(&mut a, c(connect::Msg::OpenTerminal));
    assert_eq!(
        a.screens.ssh.connect.as_ref().unwrap().err,
        "Type the server’s address and your user name on it."
    );
    run.send(
        &mut a,
        c(connect::Msg::Field("host", "server.example.org".into())),
    );
    run.send(&mut a, c(connect::Msg::Field("user", "sam".into())));
    run.send(&mut a, c(connect::Msg::Field("port", "99999".into())));
    run.send(&mut a, c(connect::Msg::OpenTerminal));
    assert_eq!(
        a.screens.ssh.connect.as_ref().unwrap().err,
        "The port is a number from 1 to 65535."
    );
    run.send(&mut a, c(connect::Msg::Field("port", "2222".into())));
    run.send(&mut a, c(connect::Msg::OpenTerminal));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("ssh-connect"),
        [
            json!({"service": "server", "title": "My server", "host": "server.example.org", "user": "sam", "port": 2222, "no_open": false})
        ]
    );
    assert!(a.screens.ssh.connect.as_ref().unwrap().terminal);
}

#[test]
fn a_closed_sheets_late_answer_lands_nowhere() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = on_page(&tap, &mut run);
    let open = || {
        s(S::OpenConnect(Connect {
            service: Some("gitlab".into()),
            key: None,
        }))
    };
    run.send(&mut a, open());
    run.settle(&mut a, STEP);
    let old = a.screens.ssh.connect.as_ref().unwrap().id;
    run.send(&mut a, c(connect::Msg::Close));
    run.send(&mut a, open());
    run.settle(&mut a, STEP);
    run.send(
        &mut a,
        c(connect::Msg::Connected(
            old,
            connect::After::Next,
            Reply(json!({"ok": true, "item_id": "x", "alias": "gitlab.com"})),
        )),
    );
    let cs = a.screens.ssh.connect.as_ref().unwrap();
    assert!(cs.done.is_none() && cs.step == 1);
}

#[test]
fn connect_from_an_ssh_keys_detail_starts_on_that_key() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    a.cx.ui.connect = Some(Connect {
        service: None,
        key: Some(GH.into()),
    });
    run.send(&mut a, Message::Nothing);
    run.settle(&mut a, STEP);
    let cs = a.screens.ssh.connect.as_ref().unwrap();
    assert_eq!(
        (cs.way.as_str(), cs.key_id.as_str(), cs.svc.as_str()),
        ("mine", GH, "")
    );
    // the catalogue was read for the sheet
    assert!(a.cx.ssh.services.as_array().is_some_and(|v| !v.is_empty()));
    run.send(&mut a, c(connect::Msg::Choose("github".into())));
    let cs = a.screens.ssh.connect.as_ref().unwrap();
    assert_eq!(
        (cs.svc.as_str(), cs.way.as_str(), cs.key_id.as_str()),
        ("github", "mine", GH)
    );
}

// ── a real daemon, sandboxed ────────────────────────────────────────────

const MASTER: &str = "correct horse battery";

static SB: AtomicUsize = AtomicUsize::new(0);

fn write_exec(path: &Path, body: &str) {
    std::fs::write(path, body).expect("script");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// A sandbox like tests/daemon.rs': its own HOME and XDG directories, a short
/// runtime dir, no logind, a cheap key derivation, a fake `ewe-conf` and
/// `op`, an otherwise empty environment.
struct Sandbox {
    root: PathBuf,
    run: PathBuf,
    daemon: Option<Child>,
}

impl Sandbox {
    fn new() -> Sandbox {
        let n = SB.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("safe-ssh-{}-{n}", std::process::id()));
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
        let exe = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/debug/ewe-safed");
        if !exe.exists() {
            let ok = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
                .args(["build", "-q", "-p", "ewe-safed"])
                .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            assert!(ok && exe.exists(), "no {}", exe.display());
        }
        let log = std::fs::File::create(self.root.join("daemon.log")).expect("log");
        let child = Command::new(exe)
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
            if let Ok(mut c) = safe_client::Connection::open_at(&self.socket())
                && c.call("ping", json!({}), safe_client::FAST)["ok"] == true
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the daemon didn't answer");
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

/// Run the test body in a process without `SSH_AUTH_SOCK` (the window's
/// `ssh-status` names its own agent socket: never the person's).
fn without_the_persons_agent(name: &str, body: impl FnOnce()) {
    if std::env::var_os("SSH_AUTH_SOCK").is_none() {
        body();
        return;
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env_remove("SSH_AUTH_SOCK")
        .output()
        .expect("the test again");
    assert!(
        out.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
}

#[test]
fn ssh_keys_against_a_real_sandboxed_daemon() {
    without_the_persons_agent("ssh_keys_against_a_real_sandboxed_daemon", || {
        assert!(std::env::var_os("SSH_AUTH_SOCK").is_none());
        let mut sb = Sandbox::new();
        sb.start();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let api = sb.api();
        let made = rt.block_on(api.init(
            PlaceArgs {
                place: "local".into(),
                ..PlaceArgs::default()
            },
            Secret::new(MASTER.into()),
        ));
        assert!(made.ok(), "init: {made:?}");

        // a generated key, in the safe
        let new = rt.block_on(api.ssh_new("Test key".into(), Some("ed25519".into()), None, None));
        assert!(new.ok(), "ssh-new: {new:?}");
        assert!(
            new.get("ssh")["public_key"]
                .as_str()
                .unwrap()
                .starts_with("ssh-ed25519 ")
        );

        // a throwaway key file with a passphrase, made in the sandbox
        let key = sb.root.join("home/throwaway");
        let made = Command::new("ssh-keygen")
            .env_clear()
            .env("HOME", sb.root.join("home"))
            .args(["-q", "-t", "ed25519", "-N", PASS, "-C", "throwaway", "-f"])
            .arg(&key)
            .status();
        // ssh-keygen is part of openssh (every ewe system has it): when it
        // is there the key file is tested, not skipped
        let keygen = made.is_ok_and(|s| s.success());
        assert!(keygen || !Path::new("/usr/bin/ssh-keygen").exists());
        if keygen {
            let file = key.display().to_string();
            let without = rt.block_on(api.ssh_add(file.clone(), None, None, None));
            assert!(!without.ok());
            assert!(
                without
                    .message()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains("passphrase"),
                "{without:?}"
            );
            let with = rt.block_on(api.ssh_add(
                file,
                Some("Throwaway".into()),
                None,
                Some(Secret::new(PASS.into())),
            ));
            assert!(with.ok(), "ssh-add: {with:?}");
            assert!(!with.0.to_string().contains(PASS));
        }

        // the window on that daemon: the keys listed, the SSH page read
        let mut run = Runner::new();
        let mut a = safe_window::Safe::new(sb.api(), false, Launch::default());
        let t0 = a.start();
        run.push(t0);
        run.run(&mut a, SOON, |a| !a.cx.items.is_empty());
        let keys: Vec<&str> = ssh::keys(&a.cx).iter().map(|i| i.title.as_str()).collect();
        assert!(keys.contains(&"Test key"), "{keys:?}");
        assert!(!keygen || keys.contains(&"Throwaway"), "{keys:?}");
        run.send(&mut a, Message::Go(View::Ssh));
        run.run(&mut a, SOON, |a| {
            a.cx.ssh.status.is_object() && a.cx.ssh.services.is_array()
        });
        let st = &a.cx.ssh.status;
        assert_eq!(st["ok"], true, "{st}");
        assert_eq!(st["enabled"], false);
        assert_eq!(
            st["ssh_auth_sock"],
            Value::Null,
            "no agent of the person's asked"
        );
        assert_eq!(
            words::gate_of(&a.cx.ssh.status, &a.cx.ssh.hosts).map(|g| g.kind),
            Some(words::GateKind::Off)
        );
        assert!(
            a.cx.ssh
                .services
                .as_array()
                .is_some_and(|v| v.iter().any(|s| s["service"] == "github"))
        );
        // the dry run of Move SSH to ewe Safe, in the sandbox's own ~/.ssh
        let dry = rt.block_on(api.ssh_takeover(true, Vec::new()));
        assert!(dry.ok(), "{dry:?}");
        assert_eq!(dry.get("dry_run"), &json!(true));
    });
}

// ── the real --approve process ──────────────────────────────────────────

/// The approve prompt as its own process in a headless cage (nothing on the
/// screen, its own session bus, a throwaway HOME and runtime dir, `env -i`),
/// typed at with wtype: its exit code and what it printed.
fn approve_process(keys: &[&str]) -> (String, String) {
    let bin = env!("CARGO_BIN_EXE_ewe-safe-app-next");
    let work = std::env::temp_dir().join(format!(
        "safe-approve-{}-{}",
        std::process::id(),
        keys.join("_")
    ));
    let _ = std::fs::remove_dir_all(&work);
    let rt = PathBuf::from(format!("/tmp/sa-{}-{}", std::process::id(), keys.len()));
    let _ = std::fs::remove_dir_all(&rt);
    std::fs::create_dir_all(work.join("home")).unwrap();
    std::fs::create_dir_all(&rt).unwrap();
    std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o700)).unwrap();
    let steps = keys.join(" ");
    let script = r#"
      "$BIN" --approve > "$OUT/stdout" 2> "$OUT/stderr" & app=$!
      sleep 1.2
      wtype -k Shift_L; sleep 0.3
      for k in $STEPS; do wtype -k "$k"; sleep 0.4; done
      for _ in $(seq 50); do kill -0 $app 2>/dev/null || break; sleep 0.1; done
      if kill -0 $app 2>/dev/null; then echo still > "$OUT/code"; kill $app; else wait $app; echo $? > "$OUT/code"; fi
    "#;
    let _ = Command::new("env")
        .arg("-i")
        .arg(format!("HOME={}", work.join("home").display()))
        .arg("PATH=/usr/bin:/bin")
        .arg(format!("XDG_RUNTIME_DIR={}", rt.display()))
        .args([
            "WLR_BACKENDS=headless",
            "WLR_RENDERER=pixman",
            "WLR_LIBINPUT_NO_DEVICES=1",
        ])
        .args(["LANG=C.UTF-8", "LIBEWE_SCHEME=ewe-dark"])
        .arg(format!("EWE_SAFE_SOCKET={}/none.sock", rt.display()))
        .args([
            "EWE_SAFE_APPROVE_APP=ssh (from git)",
            "EWE_SAFE_APPROVE_KEY=Test key",
            "EWE_SAFE_APPROVE_SYSTEM=1",
        ])
        .arg(format!("BIN={bin}"))
        .arg(format!("OUT={}", work.display()))
        .arg(format!("STEPS={steps}"))
        .args(["dbus-run-session", "--", "cage", "--", "bash", "-c", script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let code = std::fs::read_to_string(work.join("code"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let out = std::fs::read_to_string(work.join("stdout")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&work);
    let _ = std::fs::remove_dir_all(&rt);
    (code, out)
}

#[test]
#[ignore = "needs cage, wtype and dbus-run-session: cargo test --test ssh -- --ignored"]
fn the_real_approve_process_exits_as_it_answered() {
    // Esc: 1, nothing printed
    assert_eq!(approve_process(&["Escape"]), ("1".into(), String::new()));
    // Enter lands on Deny (it has the focus): 1, nothing printed
    assert_eq!(approve_process(&["Return"]), ("1".into(), String::new()));
    // Tab to Allow, Enter: 0 and `allow`
    assert_eq!(
        approve_process(&["Tab", "Return"]),
        ("0".into(), "allow\n".into())
    );
}
