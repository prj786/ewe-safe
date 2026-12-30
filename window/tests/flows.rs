//! What each step of the window asks of the daemon, on the recording
//! stand-in: the exact verbs and fields, in order; each secret in the one
//! request it belongs to and nowhere else; what the window keeps afterwards.

mod common;

use common::*;
use safe_window::Message;
use safe_window::app::{KeyAct, NO_ANSWER, prompt_outcome};
use safe_window::back::events::{DaemonState, Event, SafeEvent};
use safe_window::back::{Kind, Reply};
use safe_window::cx::{Filter, View};
use safe_window::launch::Launch;
use safe_window::parts::detail::Msg as D;
use safe_window::screens::{ScreenMsg, items, unlock};
use safe_window::secret::Secret;
use serde_json::json;

const GITHUB: &str = "0b6d2a1c-3333-4c3d-8e9f-0a1b2c3d4e03";
const DISCORD: &str = "0b6d2a1c-1111-4c3d-8e9f-0a1b2c3d4e01";

fn typed(pw: &str) -> Message {
    Message::Screen(ScreenMsg::Unlock(unlock::Msg::Input(Secret::new(
        pw.into(),
    ))))
}

fn submit() -> Message {
    Message::Screen(ScreenMsg::Unlock(unlock::Msg::Submit))
}

fn detail(m: D) -> Message {
    Message::Screen(ScreenMsg::Items(items::Msg::Detail(m)))
}

#[test]
fn a_start_asks_status_then_the_items_and_reads_the_settings() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let a = started(&tap, &mut run);
    let names = tap.names();
    assert_eq!(&names[..3], ["status", "list", "list"], "{names:?}");
    assert_eq!(tap.of("list"), vec![json!({}), json!({"deleted": true})]);
    assert_eq!(*tap.tools.lock().unwrap(), vec!["settings_get".to_string()]);
    assert!(
        !a.cx.locked() && a.cx.items.len() == 19,
        "{}",
        a.cx.items.len()
    );
    assert_eq!(a.cx.deleted.len(), 2);
}

#[test]
fn a_locked_start_asks_status_only_and_lists_nothing() {
    let tap = Tap::locked();
    let mut run = Runner::new();
    let a = started(&tap, &mut run);
    assert_eq!(tap.names(), ["status"]);
    assert!(a.cx.locked());
    assert!(a.cx.items.is_empty());
}

#[test]
fn unlock_sends_the_password_once_clears_the_field_and_loads_the_items() {
    let tap = Tap::locked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    tap.take();
    run.send(&mut a, typed("mock"));
    assert_eq!(a.screens.unlock.password.expose(), "mock");
    run.send(&mut a, submit());
    // moved out of the field at once, before the daemon answers
    assert!(a.screens.unlock.password.is_empty());
    run.settle(&mut a, STEP);
    let calls = tap.calls();
    assert_eq!(calls[0], ("unlock".into(), json!({"password": "mock"})));
    // the password went in that one request and nowhere else
    assert_eq!(tap.holding("mock").len(), 1);
    // then the state, the items
    let names: Vec<&str> = calls.iter().map(|(v, _)| v.as_str()).collect();
    assert_eq!(&names[1..4], ["status", "list", "list"], "{names:?}");
    assert!(!a.cx.locked() && a.cx.items.len() == 19);
    assert!(!debug(&a.screens).contains("mock"));
}

#[test]
fn a_wrong_password_is_said_and_the_field_stays_empty() {
    let tap = Tap::locked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    tap.take();
    run.send(&mut a, typed("nope"));
    run.send(&mut a, submit());
    run.settle(&mut a, STEP);
    assert_eq!(tap.names(), ["unlock"]);
    assert!(a.screens.unlock.wrong);
    assert!(a.screens.unlock.password.is_empty());
    assert!(a.cx.locked());
    // an empty field sends nothing
    run.send(&mut a, submit());
    run.settle(&mut a, STEP);
    assert_eq!(tap.names(), ["unlock"]);
}

#[test]
fn login_unlock_sends_the_login_password_under_its_own_key() {
    let tap = Tap::new(safe_window::demo::Demo::for_scene("unlock-login", true));
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    tap.take();
    assert!(unlock::login_mode(&a.screens.unlock, &a.cx));
    run.send(&mut a, typed("login"));
    run.send(&mut a, submit());
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.calls()[0],
        ("unlock".into(), json!({"login_password": "login"}))
    );
    assert!(!a.cx.locked());
}

#[test]
fn too_many_login_tries_go_back_to_the_master_password() {
    let tap = Tap::new(safe_window::demo::Demo::for_scene("unlock-too-many", true));
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(&mut a, typed("nope"));
    run.send(&mut a, submit());
    run.settle(&mut a, STEP);
    assert_eq!(a.screens.unlock.use_login, Some(false));
    assert!(
        a.screens
            .unlock
            .error
            .starts_with("Too many wrong login passwords")
    );
    assert!(!unlock::login_mode(&a.screens.unlock, &a.cx));
}

#[test]
fn a_changed_master_key_asks_for_the_new_one() {
    let tap = Tap::new(safe_window::demo::Demo::for_scene(
        "unlock-key-changed",
        true,
    ));
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(&mut a, typed("mock"));
    run.send(&mut a, submit());
    run.settle(&mut a, STEP);
    assert!(a.cx.key_changed);
    // the next try (the dialog's) opens it
    run.send(&mut a, typed("mock"));
    run.send(&mut a, submit());
    run.settle(&mut a, STEP);
    assert!(!a.cx.key_changed && !a.cx.locked());
}

#[test]
fn opening_an_item_reads_its_notes_and_its_code_and_nothing_else() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    tap.take();
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(GITHUB.into()))),
    );
    run.settle(&mut a, STEP);
    // the two run side by side: in either order
    let mut calls = tap.calls();
    calls.sort_by(|x, y| y.0.cmp(&x.0));
    assert_eq!(
        calls,
        vec![
            ("show".into(), json!({"id": GITHUB})),
            ("reveal".into(), json!({"id": GITHUB, "field": "otp"})),
        ]
    );
    let d = &a.screens.items.detail;
    assert_eq!(d.id.as_deref(), Some(GITHUB));
    assert!(d.notes.expose().starts_with("Recovery codes"));
    assert_eq!(d.otp.as_ref().map(|o| o.code.expose()), Some("284 957"));
    // the password is not asked for until the eye is pressed
    assert!(d.shown.is_empty());
}

#[test]
fn a_note_is_shown_with_its_notes_asked_for() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    let wifi = "0b6d2a1c-5555-4c3d-8e9f-0a1b2c3d4e05";
    tap.take();
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(wifi.into()))),
    );
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.calls(),
        vec![("show".into(), json!({"id": wifi, "reveal_notes": true}))]
    );
    assert!(
        a.screens
            .items
            .detail
            .notes
            .expose()
            .contains("amble-crisp")
    );
}

#[test]
fn reveal_asks_for_one_field_and_hiding_it_drops_it() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(GITHUB.into()))),
    );
    run.settle(&mut a, STEP);
    tap.take();
    run.send(&mut a, detail(D::Reveal("password".into())));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.calls(),
        vec![("reveal".into(), json!({"id": GITHUB, "field": "password"}))]
    );
    assert_eq!(
        a.screens.items.detail.shown.expose(),
        "Tq7!vR2#mZp9wL4@xK8s"
    );
    // the eye again: hidden, gone, nothing asked
    run.send(&mut a, detail(D::Reveal("password".into())));
    assert!(a.screens.items.detail.shown.is_empty());
    run.settle(&mut a, STEP);
    assert_eq!(tap.names(), ["reveal"]);
}

#[test]
fn a_revealed_value_goes_after_30_seconds_and_an_older_timer_does_nothing() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(GITHUB.into()))),
    );
    run.settle(&mut a, STEP);
    run.send(&mut a, detail(D::Reveal("password".into())));
    run.settle(&mut a, STEP);
    let hs = a.screens.items.detail.hide_seq;
    // an older reveal's timer: nothing
    run.send(&mut a, detail(D::Hide(hs - 1)));
    assert!(!a.screens.items.detail.shown.is_empty());
    // this one's: hidden
    run.send(&mut a, detail(D::Hide(hs)));
    assert!(a.screens.items.detail.shown.is_empty());
}

#[test]
fn a_card_shows_one_revealed_field_at_a_time_in_its_groups() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    let card = safe_window::demo::MOCK_CARD;
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(card.into()))),
    );
    run.settle(&mut a, STEP);
    run.send(&mut a, detail(D::Reveal("number".into())));
    run.settle(&mut a, STEP);
    let r = a.screens.items.detail.revealed.as_ref().unwrap();
    assert_eq!(
        (r.0.as_str(), r.1.expose()),
        ("number", "4242 4242 4242 4242")
    );
    run.send(&mut a, detail(D::Reveal("pin".into())));
    run.settle(&mut a, STEP);
    let r = a.screens.items.detail.revealed.as_ref().unwrap();
    assert_eq!((r.0.as_str(), r.1.expose()), ("pin", "4321"));
}

#[test]
fn copy_goes_through_the_daemon_and_says_when_it_clears() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(GITHUB.into()))),
    );
    run.settle(&mut a, STEP);
    tap.take();
    run.send(&mut a, detail(D::Copy("password".into())));
    run.settle(&mut a, STEP);
    // no value leaves the window: the daemon copies by id and field
    assert_eq!(
        tap.calls(),
        vec![("copy".into(), json!({"id": GITHUB, "field": "password"}))]
    );
    assert_eq!(
        a.cx.said.as_deref(),
        Some("Copied the password. It clears in 30 s.")
    );
    // a public key stays on the clipboard (clear_after 0)
    let key = safe_window::demo::MOCK_SSH;
    run.send(&mut a, Message::Pick(Filter::kind(Kind::SshKey)));
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(key.into()))),
    );
    run.settle(&mut a, STEP);
    tap.take();
    run.send(&mut a, detail(D::Copy("public_key".into())));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("copy"),
        vec![json!({"id": key, "field": "public_key", "clear_after": 0})]
    );
    assert_eq!(a.cx.said.as_deref(), Some("Copied the public key."));
}

#[test]
fn ctrl_c_copies_the_password_and_ctrl_shift_c_the_username() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(DISCORD.into()))),
    );
    run.settle(&mut a, STEP);
    tap.take();
    run.send(&mut a, Message::Key(KeyAct::CopyPassword));
    run.send(&mut a, Message::Key(KeyAct::CopyUsername));
    run.settle(&mut a, STEP);
    let fields: Vec<String> = tap
        .of("copy")
        .iter()
        .map(|a| a["field"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(fields, ["password", "username"]);
}

#[test]
fn a_failed_copy_says_the_daemons_sentence() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(DISCORD.into()))),
    );
    run.settle(&mut a, STEP);
    tap.answer(
        "copy",
        json!({"ok": false, "error": "locked", "message": "Safe is locked."}),
    );
    run.send(&mut a, detail(D::Copy("password".into())));
    run.settle(&mut a, STEP);
    assert_eq!(a.cx.said.as_deref(), Some("Safe is locked."));
}

#[test]
fn lock_asks_lock_then_status_and_drops_every_secret_shown() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(GITHUB.into()))),
    );
    run.settle(&mut a, STEP);
    run.send(&mut a, detail(D::Reveal("password".into())));
    run.settle(&mut a, STEP);
    assert!(!a.screens.items.detail.shown.is_empty());
    tap.take();
    run.send(&mut a, Message::Key(KeyAct::Lock));
    run.settle(&mut a, STEP);
    assert_eq!(tap.names(), ["lock", "status"]);
    let d = &a.screens.items.detail;
    assert!(d.shown.is_empty() && d.notes.is_empty() && d.otp.is_none() && d.id.is_none());
    assert!(a.cx.items.is_empty() && a.cx.deleted.is_empty() && a.cx.locked());
    let dump = debug(&a.screens);
    assert!(!dump.contains("Tq7!") && !dump.contains("Recovery codes") && !dump.contains("284"));
}

#[test]
fn the_daemons_lock_event_drops_every_secret_at_once() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(GITHUB.into()))),
    );
    run.settle(&mut a, STEP);
    run.send(&mut a, detail(D::Reveal("password".into())));
    run.settle(&mut a, STEP);
    // the event alone, before any answer
    let t = a.update(Message::Event(Event::Safe(SafeEvent::Locked(
        "screen".into(),
    ))));
    assert!(a.screens.items.detail.shown.is_empty() && a.screens.items.detail.notes.is_empty());
    assert!(a.cx.items.is_empty());
    run.push(t);
    run.settle(&mut a, STEP);
}

#[test]
fn an_answer_asked_before_a_lock_never_lands_after_it() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    let before = a.cx.epoch;
    let late = Reply(json!({"ok": true, "items": [{"id": "x", "kind": "login", "title": "Late"}]}));
    let _ = a.update(Message::Event(Event::Safe(SafeEvent::Locked(
        "idle".into(),
    ))));
    let _ = a.update(Message::Listed(before, late.clone(), late));
    assert!(a.cx.items.is_empty());
    // a reveal asked for an earlier opening is dropped unread too
    let seq = a.screens.items.detail.seq;
    let _ = a.update(detail(D::Revealed(
        seq.wrapping_sub(1),
        0,
        "password".into(),
        Ok(safe_window::back::Revealed {
            value: Secret::new("late-secret".into()),
            expires_in: None,
        }),
    )));
    assert!(a.screens.items.detail.shown.is_empty());
}

#[test]
fn changed_reads_the_items_again_and_the_shown_item_too() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(DISCORD.into()))),
    );
    run.settle(&mut a, STEP);
    tap.take();
    run.send(&mut a, Message::Event(Event::Safe(SafeEvent::Changed)));
    run.settle(&mut a, STEP);
    // refresh() asks status and the open item is read again, side by side: in
    // either order; the items come once status has answered
    let names = tap.names();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(sorted, ["list", "list", "show", "status"]);
    let first = |verb: &str| names.iter().position(|n| n == verb);
    assert!(first("status") < first("list"), "{names:?}");
}

#[test]
fn the_daemon_going_away_is_shown_and_coming_back_refreshes() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    let gone =
        json!({"error": "daemon-unavailable", "message": "Safe’s service stopped. Trying again…"});
    let _ = a.update(Message::Event(Event::Daemon(DaemonState::down(&gone))));
    assert!(!a.cx.daemon.available);
    assert_eq!(
        safe_window::screens::showing(&a),
        safe_window::screens::Showing::Down
    );
    tap.take();
    run.send(&mut a, Message::Event(Event::Daemon(DaemonState::up())));
    run.settle(&mut a, STEP);
    assert_eq!(&tap.names()[..1], ["status"]);
    assert!(a.cx.daemon.available);
}

#[test]
fn trash_and_restore_ask_rm_and_restore_by_id() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(DISCORD.into()))),
    );
    run.settle(&mut a, STEP);
    tap.take();
    run.send(&mut a, detail(D::Trash));
    run.settle(&mut a, STEP);
    assert_eq!(tap.of("rm"), vec![json!({"id": DISCORD})]);
    assert_eq!(a.cx.said.as_deref(), Some("Moved “Discord” to Trash."));
    assert_eq!(a.cx.deleted.len(), 3);
    run.send(&mut a, Message::Pick(Filter::trash()));
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(DISCORD.into()))),
    );
    run.send(&mut a, detail(D::Restore));
    run.settle(&mut a, STEP);
    assert_eq!(tap.of("restore"), vec![json!({"id": DISCORD})]);
    assert_eq!(a.cx.said.as_deref(), Some("Restored “Discord”."));
}

#[test]
fn removing_a_passkey_sends_remove_passkey_only() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(GITHUB.into()))),
    );
    run.settle(&mut a, STEP);
    tap.take();
    run.send(&mut a, detail(D::Unkey(true)));
    run.send(&mut a, detail(D::RemovePasskey));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("edit"),
        vec![json!({"id": GITHUB, "remove_passkey": true})]
    );
    assert!(!a.screens.items.detail.unkey);
}

#[test]
fn a_website_opens_through_the_tool_only_as_http() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(GITHUB.into()))),
    );
    run.send(&mut a, detail(D::OpenUrl("github.com/login".into())));
    run.settle(&mut a, STEP);
    assert!(tap.tools.lock().unwrap().contains(&"open_url".to_string()));
    // the tool itself refuses anything but a web address
    let r = safe_window::back::tools::run("open_url", &json!({"url": "file:///etc/passwd"}));
    assert_eq!(r["error"], "bad-request");
}

#[test]
fn a_second_launch_shows_what_it_asks_for() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    let show = Launch::parse(&["--show".into(), DISCORD.into()]);
    run.send(&mut a, Message::Activated(Box::new(show)));
    run.settle(&mut a, STEP);
    assert_eq!(a.cx.ui.selected.as_deref(), Some(DISCORD));
    assert!(a.cx.ui.detail);
    run.send(
        &mut a,
        Message::Activated(Box::new(Launch::parse(&["--ssh".into()]))),
    );
    assert_eq!(a.cx.ui.view, View::Ssh);
    run.send(
        &mut a,
        Message::Activated(Box::new(Launch::parse(&["--import".into()]))),
    );
    assert_eq!(a.cx.ui.view, View::Import);
    run.send(
        &mut a,
        Message::Activated(Box::new(Launch::parse(&["--new".into()]))),
    );
    assert_eq!(a.cx.ui.view, View::Items);
    assert!(
        a.cx.ui
            .editing
            .as_ref()
            .is_some_and(|e| e.new && e.kind == Kind::Login)
    );
}

#[test]
fn the_search_and_the_filters_narrow_the_list_as_main_svelte() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Query("git".into()))),
    );
    let shown: Vec<String> = items::shown(&a.cx)
        .iter()
        .map(|i| i.title.clone())
        .collect();
    assert_eq!(shown, ["GitHub", "GitHub key", "GitHub recovery codes"]);
    // a filter keeps the search (ui.pick leaves the query)
    run.send(&mut a, Message::Pick(Filter::kind(Kind::Note)));
    let shown: Vec<String> = items::shown(&a.cx)
        .iter()
        .map(|i| i.title.clone())
        .collect();
    assert_eq!(shown, ["GitHub recovery codes"]);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::ClearQuery)),
    );
    run.send(
        &mut a,
        Message::Pick(Filter {
            folder: "From KeePass".into(),
            ..Filter::default()
        }),
    );
    assert_eq!(items::shown(&a.cx).len(), 3);
}

#[test]
fn the_unlock_prompt_answers_0_once_open_and_esc_answers_1() {
    let tap = Tap::locked();
    let mut run = Runner::new();
    let mut a = started_with(&tap, &mut run, Launch::parse(&["--unlock".into()]));
    assert!(a.compact());
    run.send(&mut a, typed("mock"));
    run.send(&mut a, submit());
    run.run(&mut a, SOON, |a| a.answer.is_some());
    assert_eq!(a.answer, Some(0));
    assert_eq!(prompt_outcome(&a.mode, 0, false), (0, None));
    assert!(a.screens.unlock.password.is_empty());
    // Esc: the answer is no, the half-typed password gone
    let tap = Tap::locked();
    let mut run = Runner::new();
    let mut a = started_with(&tap, &mut run, Launch::parse(&["--unlock".into()]));
    run.send(&mut a, typed("half-typed"));
    run.send(&mut a, Message::Key(KeyAct::Escape));
    assert!(a.screens.unlock.password.is_empty());
    run.run(&mut a, SOON, |a| a.answer.is_some());
    assert_eq!(a.answer, Some(1));
}

#[test]
fn a_wrong_password_in_the_prompt_is_no_answer_yet() {
    let tap = Tap::locked();
    let mut run = Runner::new();
    let mut a = started_with(&tap, &mut run, Launch::parse(&["--unlock".into()]));
    run.send(&mut a, typed("nope"));
    run.send(&mut a, submit());
    run.settle(&mut a, STEP);
    assert!(a.screens.unlock.wrong);
    assert_eq!(a.answer, None);
    // closed now: no answer is a no
    assert_eq!(prompt_outcome(&a.mode, NO_ANSWER, false), (1, None));
}

#[test]
fn a_prompt_closed_by_the_compositor_answers_1() {
    use ewe::app::App;
    for args in [
        vec!["--unlock"],
        vec!["--confirm", "--reason", "Fill a card"],
        vec!["--approve"],
    ] {
        // the unlock prompt on a locked safe (an open one answers 0 at once)
        let tap = if args[0] == "--unlock" {
            Tap::locked()
        } else {
            Tap::unlocked()
        };
        let mut run = Runner::new();
        let launch = Launch::parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let a = started_with(&tap, &mut run, launch);
        let mut p = safe_window::Prompt(a);
        let core = ewe::test::core_sized::<safe_window::Prompt>(ewe::iced::Size::new(560.0, 200.0));
        let w = core.windows[0].clone();
        let _ = p.window_closed(&core, w);
        assert_eq!(p.0.answer, None, "{args:?}");
        // what main exits with: 1, nothing printed
        assert_eq!(
            prompt_outcome(&p.0.mode, NO_ANSWER, false),
            (1, None),
            "{args:?}"
        );
    }
}

#[test]
fn approve_exits_0_only_through_allow_which_prints_allow() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started_with(&tap, &mut run, Launch::parse(&["--approve".into()]));
    // a Quit(0) is no Allow
    run.send(&mut a, Message::Quit(0));
    assert_eq!(
        prompt_outcome(&a.mode, a.answer.unwrap(), a.allowed),
        (1, None)
    );
    let mut a = started_with(&tap, &mut run, Launch::parse(&["--approve".into()]));
    // Allow takes a press once the question has shown a moment (approve::ARM)
    run.send(&mut a, Message::Allow);
    assert_eq!(a.answer, None);
    run.send(
        &mut a,
        Message::Screen(safe_window::screens::ScreenMsg::Approve(
            safe_window::screens::approve::Msg::Arm,
        )),
    );
    run.send(&mut a, Message::Allow);
    assert_eq!(a.answer, Some(0));
    assert_eq!(prompt_outcome(&a.mode, 0, a.allowed), (0, Some("allow")));
    // Allow means nothing to another prompt (a locked one: no answer yet)
    let tap = Tap::locked();
    let mut run = Runner::new();
    let mut a = started_with(&tap, &mut run, Launch::parse(&["--unlock".into()]));
    run.send(&mut a, Message::Allow);
    assert!(a.answer.is_none() && !a.allowed);
    // the outcome table
    let approve = safe_window::launch::Mode::Approve(Default::default());
    assert_eq!(prompt_outcome(&approve, 1, true), (1, None));
    assert_eq!(prompt_outcome(&approve, NO_ANSWER, true), (1, None));
    let confirm = safe_window::launch::Mode::Confirm(String::new());
    assert_eq!(prompt_outcome(&confirm, 0, false), (0, None));
    assert_eq!(prompt_outcome(&confirm, 1, false), (1, None));
    assert_eq!(prompt_outcome(&confirm, NO_ANSWER, false), (1, None));
}

#[test]
fn the_prompts_ask_only_for_what_they_show() {
    // an open safe: 0.5.3's prompts listed every item twice
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let a = started_with(&tap, &mut run, Launch::parse(&["--unlock".into()]));
    assert_eq!(tap.names(), ["status"]);
    assert!(tap.tools.lock().unwrap().is_empty());
    // already open: the unlock prompt is done at once
    assert_eq!(a.answer, Some(0));
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let _ = started_with(&tap, &mut run, Launch::parse(&["--confirm".into()]));
    assert_eq!(tap.names(), ["status"]);
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let _ = started_with(&tap, &mut run, Launch::parse(&["--approve".into()]));
    assert!(tap.names().is_empty() && tap.tools.lock().unwrap().is_empty());
}

#[test]
fn the_view_never_draws_a_hidden_secret() {
    use ewe::app::App;
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(GITHUB.into()))),
    );
    run.settle(&mut a, STEP);
    let w = safe_window::Window(a);
    let core = ewe::test::core_sized::<safe_window::Window>(ewe::iced::Size::new(1040.0, 680.0));
    let mut ui = ewe::test::app(&w, &core);
    assert!(ui.has_text("GitHub"));
    assert!(ui.has_text("sam-shepherd"));
    assert!(!ui.has_text("Tq7!vR2#mZp9wL4@xK8s"));
    let _ = w.title();
}

#[test]
fn a_long_list_is_virtual_and_picks_and_copies_as_the_short_one() {
    let demo = safe_window::demo::Demo::for_scene("main", true);
    {
        let mut st = demo.state.lock().unwrap();
        for n in 0..300 {
            st.items.push(json!({
                "id": format!("0b6d2a1c-f{n:03}-4c3d-8e9f-0a1b2c3d4e0f"), "kind": "login",
                "title": format!("Site {n:03}"), "username": "sam", "urls": [], "apps": [], "tags": [],
                "folder": "", "has_password": true, "has_otp": false, "_password": "fake-pw", "_notes": "",
            }));
        }
    }
    let tap = Tap::new(demo);
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    assert!(items::shown(&a.cx).len() >= items::VIRTUAL_FROM);
    // a login far down the list
    let n = items::shown(&a.cx)
        .iter()
        .position(|i| i.title == "Site 150")
        .unwrap();
    let id = items::shown(&a.cx)[n].id.clone();
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Picked(
            ewe::selection::Pick::Click(n, Default::default()),
        ))),
    );
    run.settle(&mut a, STEP);
    assert_eq!(a.cx.ui.selected.as_deref(), Some(id.as_str()));
    assert_eq!(a.screens.items.sel.focus(), Some(n));
    tap.take();
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Activated(n))),
    );
    run.settle(&mut a, STEP);
    assert_eq!(tap.of("copy").len(), 1, "{:?} {:?}", tap.names(), a.cx.said);
}

#[test]
fn a_status_that_says_locked_keeps_what_is_being_typed_in_the_lock_screen() {
    let tap = Tap::locked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(&mut a, typed("half"));
    // the daemon came back: status again, still locked
    run.send(&mut a, Message::Event(Event::Daemon(DaemonState::up())));
    run.settle(&mut a, STEP);
    assert_eq!(a.screens.unlock.password.expose(), "half");
    // a lock event too (nothing open to forget)
    run.send(
        &mut a,
        Message::Event(Event::Safe(SafeEvent::Locked("idle".into()))),
    );
    run.settle(&mut a, STEP);
    assert_eq!(a.screens.unlock.password.expose(), "half");
}
